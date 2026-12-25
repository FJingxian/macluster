//! Bounded asynchronous reconciliation used by the long-running controller.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs, io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

use macluster_core::{
    config::{ClusterConfig, Transport},
    maintenance::ResetBarrierPolicy,
    nfs_reconcile::{
        DeferredShareCleanupState, DeferredShareClientCleanup, DeferredShareExportCleanup,
        DeferredShareMarkerCleanup, DeferredSmbCredentialCleanup,
    },
    scheduler::{NodeEligibility, next_dispatch},
    smb_credential_cleanup::GlobalSmbCredentialCleanup,
    storage::{ReadOnlyJobStore, Storage, SubmitError},
};
use macluster_protocol::control::{ControllerHello, ControllerLifecycle};
use macluster_protocol::{
    control::MaintenanceScope,
    identifiers::{Id128, NodeId},
    nfs_admin::{NfsAlias, NfsExportCleanup, NfsMount, NfsMountProfile},
    types::{
        ControllerEpoch, INTERACTIVE_PTY_FEATURE, JobMode, JobRecord, JobSnapshotUpload, JobState,
        MAX_INLINE_JOB_SNAPSHOT_BYTES, NfsShareMarker, Operation, ProtocolError, ResponseBody,
        SNAPSHOT_UPLOAD_CHUNK_BYTES, SnapshotUpload,
    },
};

use crate::{
    ControllerError, ControllerService,
    events::RuntimeSignal,
    smb_credential::{CredentialHelperClient, load_available_smb_credential_provisions},
    transport::{NodeTransport, TransportError},
    wake::{ControllerWake, WakeError, notify_controller},
};

const PROBE_WORKERS: usize = 16;
const CONTROL_WORKERS: usize = 16;
const FAN_CONTROL_WORKERS: usize = 2;
const FAN_CONTROL_NODE_WORKERS: usize = 32;
const SMB_CLEANUP_RETRY_INTERVAL: Duration = Duration::from_secs(15);
const LEGACY_SMB_DISCOVERY_INTERVAL: Duration = Duration::from_secs(300);
const FAN_CONTROL_ENDPOINT_TIMEOUT: Duration = Duration::from_millis(350);
const SHARE_WORKERS: usize = 1;
const SNAPSHOT_WORKERS: usize = 8;
const NFS_RECONCILE_WORKERS: usize = 2;
const SMB_RECONCILE_WORKERS: usize = 2;
const WORK_QUEUE_FACTOR: usize = 1;
const NODE_STATUS_TTL: Duration = Duration::from_secs(15);
const IDLE_NODE_PROBE_INTERVAL: Duration = Duration::from_secs(5);
const NODE_HEALTH_TTL: Duration = Duration::from_secs(60);
const NODE_HEALTH_RETRY: Duration = Duration::from_secs(5);
const NODE_STALE_AGENT_RETRY: Duration = Duration::from_secs(30);
const MAINTENANCE_HOST_UNREACHABLE_TTL: Duration = Duration::from_secs(30);
const NFS_RECONCILE_LOG_INTERVAL: Duration = Duration::from_secs(300);
const SMB_RECONCILE_INTERVAL: Duration = Duration::from_secs(300);
const SHARE_HEALTH_TTL: Duration = Duration::from_secs(30);
const SHARE_HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(25);
const SHARE_HEALTH_REFRESH_GRACE: Duration = Duration::from_secs(5);
const SHARE_HEALTH_RETRY: Duration = Duration::from_secs(5);
const MAX_WORK_RESULT_AGE: Duration = Duration::from_secs(12);
const MAX_NFS_RECONCILE_RESULT_AGE: Duration = Duration::from_secs(180);
const MAX_IDLE_RECONCILE_INTERVAL: Duration = Duration::from_secs(2);
const JOB_STORAGE_LIMIT_BYTES: u64 = 1024 * 1024 * 1024;
const JOB_STORAGE_SWEEP_INTERVAL: Duration = Duration::from_secs(300);

static SMB_CLEANUP_RETRY_ACTIVE: AtomicBool = AtomicBool::new(false);
static LEGACY_SMB_DISCOVERY_ACTIVE: AtomicBool = AtomicBool::new(false);

type WorkerTask<R> = Box<dyn FnOnce() -> R + Send + 'static>;

struct WorkerPool<R: Send + 'static> {
    sender: SyncSender<WorkerTask<R>>,
    receiver: Receiver<R>,
    pending: usize,
    max_pending: usize,
}

impl<R: Send + 'static> WorkerPool<R> {
    fn new(
        worker_count: usize,
        queue_capacity: usize,
        signal: Option<RuntimeSignal>,
    ) -> io::Result<Self> {
        let worker_count = worker_count.max(1);
        let (sender, tasks) = mpsc::sync_channel::<WorkerTask<R>>(queue_capacity);
        let tasks = Arc::new(Mutex::new(tasks));
        let (results, receiver) = mpsc::channel();
        for index in 0..worker_count {
            let tasks = Arc::clone(&tasks);
            let results = results.clone();
            let signal = signal.clone();
            thread::Builder::new()
                .name(format!("macluster-worker-{index}"))
                .spawn(move || {
                    loop {
                        let task = match tasks.lock() {
                            Ok(receiver) => receiver.recv(),
                            Err(_) => return,
                        };
                        let Ok(task) = task else { return };
                        if results.send(task()).is_err() {
                            return;
                        }
                        if let Some(signal) = &signal {
                            signal.notify();
                        }
                    }
                })?;
        }
        drop(results);
        Ok(Self {
            sender,
            receiver,
            pending: 0,
            max_pending: worker_count + queue_capacity,
        })
    }

    fn try_spawn(&mut self, task: impl FnOnce() -> R + Send + 'static) -> bool {
        if self.pending >= self.max_pending {
            return false;
        }
        match self.sender.try_send(Box::new(task)) {
            Ok(()) => {
                self.pending += 1;
                true
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    fn poll(&mut self) -> Vec<R> {
        let mut results = Vec::new();
        while let Ok(result) = self.receiver.try_recv() {
            self.pending = self.pending.saturating_sub(1);
            results.push(result);
        }
        results
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkKind {
    Probe,
    Health,
    ReconcileNfs,
    ReconcileSmb,
    Start,
    Cancel,
    ShareHealth,
    PublishSnapshot,
    StorageUsage,
}

#[derive(Clone, Debug)]
struct WorkTag {
    epoch: ControllerEpoch,
    config_digest: String,
    node_id: Option<String>,
    generation: u64,
    operation_id: u64,
    kind: WorkKind,
    job_id: Option<u64>,
    started_at: Instant,
}

struct WorkerCompletion {
    tag: WorkTag,
    received_at: Instant,
    result: WorkerResult,
}

enum WorkerResult {
    Probe(ProbeResult),
    Control(Result<ResponseBody, TransportError>),
    ReconcileNfs {
        result: Result<(), String>,
        acknowledged: NfsCleanupAck,
    },
    ReconcileSmb {
        result: Result<(), String>,
        acknowledged: NfsCleanupAck,
    },
    ShareHealth(bool),
    PublishSnapshot(Result<(), String>),
    StorageUsage(Result<u64, String>),
}

#[derive(Clone, Debug, Default)]
struct NfsCleanupAck {
    clients: Vec<DeferredShareClientCleanup>,
    markers: Vec<DeferredShareMarkerCleanup>,
    exports: Vec<DeferredShareExportCleanup>,
    credentials: Vec<DeferredSmbCredentialCleanup>,
}

struct ProbeResult {
    fence_error: Option<String>,
    host_reachable: Option<bool>,
    agent_responding: bool,
    status: Option<Result<ResponseBody, ProbeError>>,
    health: Option<Result<ResponseBody, String>>,
}

enum ProbeError {
    NotFound,
    Failed {
        detail: String,
        agent_responded: bool,
    },
    MissingExecution {
        job_id: u64,
        detail: String,
    },
}

#[derive(Clone, Copy, Debug)]
struct InFlightNodeOperation {
    id: u64,
    kind: WorkKind,
}

struct NodeStatusCache {
    online: bool,
    occupied: bool,
    sampled_at: Instant,
}

struct NodeHealthCache {
    valid: bool,
    /// True only when the primary share and every configured named share are
    /// ready; reconciliation uses this to retry partially mounted nodes.
    ready: bool,
    /// Job metadata uses the primary shared root. Auxiliary named shares are
    /// checked separately against each job's inferred requirements.
    job_storage_ready: bool,
    ready_shares: BTreeSet<String>,
    agent_current: bool,
    interactive_pty: bool,
    namespaced_jobs: bool,
    logical_cpus: Option<u32>,
    sampled_at: Instant,
    retry_at: Instant,
}

struct NodeRuntime {
    generation: u64,
    storage_only: bool,
    in_flight: Option<InFlightNodeOperation>,
    fenced: bool,
    status: Option<NodeStatusCache>,
    health: Option<NodeHealthCache>,
    next_probe_at: Instant,
    probe_after_inflight_for_job: Option<u64>,
    probe_failures: u8,
    last_probe_error: Option<String>,
    last_host_reachable: Option<(bool, Instant)>,
    next_control_at: Instant,
    control_failures: u8,
    nfs_reconcile_attempts: u8,
    next_nfs_reconcile_at: Instant,
    nfs_reconcile_in_flight: Option<u64>,
    last_nfs_reconcile_log: Option<(String, Instant)>,
    smb_reconcile_attempts: u8,
    next_smb_reconcile_at: Instant,
    smb_reconcile_in_flight: Option<u64>,
    last_smb_reconcile_log: Option<(String, Instant)>,
    pending_start: Option<JobRecord>,
}

impl NodeRuntime {
    fn new(now: Instant) -> Self {
        Self {
            generation: 0,
            storage_only: false,
            in_flight: None,
            fenced: false,
            status: None,
            health: None,
            next_probe_at: now,
            probe_after_inflight_for_job: None,
            probe_failures: 0,
            last_probe_error: None,
            last_host_reachable: None,
            next_control_at: now,
            control_failures: 0,
            nfs_reconcile_attempts: 0,
            next_nfs_reconcile_at: now,
            nfs_reconcile_in_flight: None,
            last_nfs_reconcile_log: None,
            smb_reconcile_attempts: 0,
            next_smb_reconcile_at: now,
            smb_reconcile_in_flight: None,
            last_smb_reconcile_log: None,
            pending_start: None,
        }
    }

    fn status_fresh(&self, now: Instant) -> bool {
        self.status.as_ref().is_some_and(|status| {
            now.saturating_duration_since(status.sampled_at) < NODE_STATUS_TTL
        })
    }

    fn health_fresh(&self, now: Instant) -> bool {
        self.health.as_ref().is_some_and(|health| {
            health.valid && now.saturating_duration_since(health.sampled_at) < NODE_HEALTH_TTL
        })
    }

    fn health_probe_due(&self, now: Instant) -> bool {
        self.health.as_ref().is_none_or(|health| {
            if health.valid && health.ready && health.agent_current {
                now.saturating_duration_since(health.sampled_at) >= NODE_HEALTH_TTL
            } else {
                now >= health.retry_at
            }
        })
    }

    fn management_unavailable(&self) -> bool {
        self.probe_failures >= crate::liveness::OFFLINE_AFTER_FAILURES
    }

    fn recently_host_unreachable(&self, now: Instant) -> bool {
        self.last_host_reachable
            .is_some_and(|(reachable, sampled_at)| {
                !reachable
                    && now.saturating_duration_since(sampled_at) < MAINTENANCE_HOST_UNREACHABLE_TTL
            })
    }

    fn should_log_nfs_reconcile(&mut self, error: &str, now: Instant) -> bool {
        let current = error.chars().take(512).collect::<String>();
        if let Some((previous, logged_at)) = &self.last_nfs_reconcile_log
            && previous == &current
            && now.saturating_duration_since(*logged_at) < NFS_RECONCILE_LOG_INTERVAL
        {
            return false;
        }
        self.last_nfs_reconcile_log = Some((current, now));
        true
    }

    fn clear_nfs_reconcile_log(&mut self) {
        self.last_nfs_reconcile_log = None;
    }

    fn should_log_smb_reconcile(&mut self, error: &str, now: Instant) -> bool {
        let current = error.chars().take(512).collect::<String>();
        if let Some((previous, logged_at)) = &self.last_smb_reconcile_log
            && previous == &current
            && now.saturating_duration_since(*logged_at) < NFS_RECONCILE_LOG_INTERVAL
        {
            return false;
        }
        self.last_smb_reconcile_log = Some((current, now));
        true
    }

    fn clear_smb_reconcile_log(&mut self) {
        self.last_smb_reconcile_log = None;
    }
}

fn probe_delay(configured_interval: Duration, occupied: bool) -> Duration {
    if occupied {
        configured_interval
    } else {
        IDLE_NODE_PROBE_INTERVAL
    }
}

fn health_retry_delay(identity_matches: bool, ready: bool, agent_current: bool) -> Duration {
    if identity_matches && !agent_current {
        NODE_STALE_AGENT_RETRY
    } else if ready && agent_current {
        NODE_HEALTH_TTL
    } else {
        NODE_HEALTH_RETRY
    }
}

#[cfg(test)]
fn node_probe_retry_delay() -> Duration {
    Duration::from_secs(5)
}

fn node_probe_retry_delay_for_failures(failures: u8) -> Duration {
    // Retry quickly while confirming a disconnect. Keep a bounded 10-second
    // recovery cadence after the node is hidden so cable/Wi-Fi rejoin is
    // reflected promptly; the probe pool caps aggregate work for large pools.
    if failures < crate::liveness::OFFLINE_AFTER_FAILURES {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(10)
    }
}

fn persist_node_liveness<T: NodeTransport>(
    service: &ControllerService<T>,
    node_id: &str,
    reachable: Option<bool>,
    agent_responding: Option<bool>,
    observed_unix_ms: u64,
) -> Option<crate::liveness::NodeLiveness> {
    let Some(node) = service.config.nodes.get(node_id) else {
        return None;
    };
    let observation = crate::liveness::NodeObservation {
        node_id: node_id.to_owned(),
        identity_key: node
            .machine_uuid
            .as_deref()
            .unwrap_or(node.host.as_str())
            .to_ascii_lowercase(),
        reachable,
        agent_responding,
    };
    match crate::liveness::observe_many(
        service.storage.root(),
        &service.config.share_uuid,
        &[observation],
        observed_unix_ms,
    ) {
        Ok(records) => records.get(node_id).cloned(),
        Err(error) => {
            eprintln!("macluster: could not persist node liveness for {node_id}: {error}");
            None
        }
    }
}

fn observed_agent_status(agent_responding: bool, host_reachable: Option<bool>) -> Option<bool> {
    if agent_responding {
        Some(true)
    } else if host_reachable == Some(true) {
        Some(false)
    } else {
        // A failed Agent/SSH probe cannot distinguish a quiet host from a
        // host that is unreachable. Keep this separate from host liveness.
        None
    }
}

fn persist_node_health<T: NodeTransport>(
    service: &ControllerService<T>,
    node_id: &str,
    health: macluster_protocol::types::NodeHealth,
    sampled_unix_ms: u64,
) {
    let Some(node) = service.config.nodes.get(node_id) else {
        return;
    };
    let identity_key = node
        .machine_uuid
        .as_deref()
        .unwrap_or(node.host.as_str())
        .to_ascii_lowercase();
    if let Err(error) = crate::liveness::update_health(
        service.storage.root(),
        &service.config.share_uuid,
        node_id,
        &identity_key,
        health,
        sampled_unix_ms,
    ) {
        eprintln!("macluster: could not persist node health for {node_id}: {error}");
    }
}

fn pending_queue_heads(jobs: &[JobRecord]) -> HashMap<String, usize> {
    let mut heads = HashMap::new();
    for (index, job) in jobs
        .iter()
        .enumerate()
        .filter(|(_, job)| job.state == JobState::Pending)
    {
        let queue = job.spec.queue.to_string();
        match heads.entry(queue) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(index);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if job.id < jobs[*entry.get()].id {
                    entry.insert(index);
                }
            }
        }
    }
    heads
}

fn dispatch_pause_reason(
    share_ready: bool,
    cleanup_journal_blocked: bool,
    dispatch_allowed: bool,
    queues_empty: bool,
) -> Option<&'static str> {
    if !share_ready {
        Some("waiting for a fresh shared-storage health check; controller dispatch is paused")
    } else if cleanup_journal_blocked {
        Some("waiting for the NFS cleanup journal; controller dispatch is paused")
    } else if !dispatch_allowed {
        Some("controller maintenance is draining; this job remains queued")
    } else if queues_empty {
        Some("no queue is configured; this job remains queued")
    } else {
        None
    }
}

fn share_health_sample_usable(
    sample: Option<(bool, Instant)>,
    refresh_in_flight: bool,
    now: Instant,
) -> bool {
    let Some((ready, sampled_at)) = sample else {
        return false;
    };
    if !ready {
        return false;
    }
    let maximum_age = if refresh_in_flight {
        SHARE_HEALTH_TTL + SHARE_HEALTH_REFRESH_GRACE
    } else {
        SHARE_HEALTH_TTL
    };
    now.saturating_duration_since(sampled_at) < maximum_age
}

fn storage_health_with_transport<T: NodeTransport>(config: &ClusterConfig, transport: &T) -> bool {
    let node_id =
        NodeId::new(config.storage_server.to_string()).expect("validated storage server node ID");
    let Some(node) = config.nodes.get(config.storage_server.as_str()) else {
        return false;
    };
    if node.transport == Transport::Local {
        return crate::verify_shared_storage(config);
    }
    matches!(
        transport.call(&node_id, node, Operation::CheckStorage),
        Ok(ResponseBody::Ack)
    )
}

fn publish_local_snapshot_direct(
    source: &std::path::Path,
    job_dir: &std::path::Path,
    snapshot: &macluster_protocol::types::SnapshotRef,
) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let bytes = fs::read(source).map_err(|error| format!("cannot read local snapshot: {error}"))?;
    if bytes.len() as u64 != snapshot.size_bytes
        || macluster_protocol::framing::sha256_hex(&bytes).map_err(|error| error.to_string())?
            != snapshot.sha256
    {
        return Err("local snapshot does not match its recorded digest".into());
    }
    fs::create_dir_all(job_dir).map_err(|error| error.to_string())?;
    let destination = job_dir.join("script.sh");
    if destination.exists() {
        let existing = fs::read(&destination)
            .map_err(|error| format!("cannot verify shared snapshot: {error}"))?;
        if existing.len() as u64 == snapshot.size_bytes
            && macluster_protocol::framing::sha256_hex(&existing)
                .map_err(|error| error.to_string())?
                == snapshot.sha256
        {
            fs::File::open(&destination)
                .and_then(|file| file.sync_all())
                .map_err(|error| format!("cannot sync shared snapshot: {error}"))?;
            fs::File::open(job_dir)
                .and_then(|dir| dir.sync_all())
                .map_err(|error| format!("cannot sync shared snapshot directory: {error}"))?;
            return Ok(());
        }
        return Err("existing shared snapshot does not match its recorded digest".into());
    }
    let temp = job_dir.join(format!(".script-{}.tmp", Id128::random()));
    let write_result = (|| -> io::Result<()> {
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        drop(output);
        fs::rename(&temp, &destination)?;
        fs::File::open(job_dir)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result.map_err(|error| error.to_string())
}

fn publish_snapshot_with_transport<T: NodeTransport>(
    config: &ClusterConfig,
    transport: &T,
    controller: ControllerEpoch,
    upload: SnapshotUpload,
    bytes: &[u8],
) -> Result<(), String> {
    let node_id =
        NodeId::new(config.storage_server.to_string()).expect("validated storage server node ID");
    let node = config
        .nodes
        .get(config.storage_server.as_str())
        .ok_or_else(|| "storage server is not configured".to_owned())?;
    let mut offset = 0_u64;
    let mut sent_begin = false;
    while offset < bytes.len() as u64 {
        if !sent_begin {
            match transport.call(
                &node_id,
                node,
                Operation::BeginSnapshot {
                    controller,
                    upload: upload.clone(),
                },
            ) {
                Ok(ResponseBody::Ack) => sent_begin = true,
                Ok(other) => return Err(format!("storage Agent returned {other:?}")),
                Err(error) => return Err(error.to_string()),
            }
        }
        let start = offset as usize;
        let end = (start + SNAPSHOT_UPLOAD_CHUNK_BYTES).min(bytes.len());
        let data_hex = hex_encode(&bytes[start..end]);
        match transport.call(
            &node_id,
            node,
            Operation::WriteSnapshotChunk {
                controller,
                upload: upload.clone(),
                offset,
                data_hex,
            },
        ) {
            Ok(ResponseBody::Ack) => offset = end as u64,
            Ok(other) => return Err(format!("storage Agent returned {other:?}")),
            Err(error) => return Err(error.to_string()),
        }
    }
    if !sent_begin {
        match transport.call(
            &node_id,
            node,
            Operation::BeginSnapshot {
                controller,
                upload: upload.clone(),
            },
        ) {
            Ok(ResponseBody::Ack) => {}
            Ok(other) => return Err(format!("storage Agent returned {other:?}")),
            Err(error) => return Err(error.to_string()),
        }
    }
    match transport.call(
        &node_id,
        node,
        Operation::CommitSnapshot { controller, upload },
    ) {
        Ok(ResponseBody::Ack) => Ok(()),
        Ok(other) => Err(format!("storage Agent returned {other:?}")),
        Err(error) => Err(error.to_string()),
    }
}

fn stage_job_snapshot_with_transport<T: NodeTransport>(
    transport: &T,
    node_id: &NodeId,
    node: &macluster_core::config::NodeConfig,
    controller: ControllerEpoch,
    upload: JobSnapshotUpload,
    bytes: &[u8],
) -> Result<(), String> {
    if upload.snapshot.size_bytes != bytes.len() as u64
        || macluster_protocol::framing::sha256_hex(bytes).map_err(|error| error.to_string())?
            != upload.snapshot.sha256
    {
        return Err("local job snapshot does not match its recorded digest".into());
    }
    match transport.call(
        node_id,
        node,
        Operation::BeginJobSnapshot {
            controller,
            upload: upload.clone(),
        },
    ) {
        Ok(ResponseBody::Ack) => {}
        Ok(other) => return Err(format!("compute Agent returned {other:?}")),
        Err(error) => return Err(error.to_string()),
    }
    let mut offset = 0_u64;
    while offset < bytes.len() as u64 {
        let start = offset as usize;
        let end = (start + SNAPSHOT_UPLOAD_CHUNK_BYTES).min(bytes.len());
        match transport.call(
            node_id,
            node,
            Operation::WriteJobSnapshotChunk {
                controller,
                upload: upload.clone(),
                offset,
                data_hex: hex_encode(&bytes[start..end]),
            },
        ) {
            Ok(ResponseBody::Ack) => offset = end as u64,
            Ok(other) => return Err(format!("compute Agent returned {other:?}")),
            Err(error) => return Err(error.to_string()),
        }
    }
    match transport.call(
        node_id,
        node,
        Operation::CommitJobSnapshot { controller, upload },
    ) {
        Ok(ResponseBody::Ack) => Ok(()),
        Ok(other) => Err(format!("compute Agent returned {other:?}")),
        Err(error) => Err(error.to_string()),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

struct SnapshotRetry {
    attempts: u8,
    retry_at: Instant,
}

struct RuntimeState {
    digest: String,
    previous_digest: Option<String>,
    reloaded_affected_nodes: std::collections::HashSet<String>,
    nodes: HashMap<String, NodeRuntime>,
    node_probe_pool: WorkerPool<WorkerCompletion>,
    control_pool: WorkerPool<WorkerCompletion>,
    fan_control_pool: WorkerPool<()>,
    nfs_reconcile_pool: WorkerPool<WorkerCompletion>,
    smb_reconcile_pool: WorkerPool<WorkerCompletion>,
    share_pool: WorkerPool<WorkerCompletion>,
    snapshot_pool: WorkerPool<WorkerCompletion>,
    storage_usage_pool: WorkerPool<WorkerCompletion>,
    storage_usage_result: Option<Result<u64, String>>,
    nfs_cleanup_journal_blocked: bool,
    share_in_flight: Option<u64>,
    share_ready: Option<(bool, Instant)>,
    next_share_probe: Instant,
    snapshot_in_flight: HashMap<u64, u64>,
    snapshot_retry: HashMap<u64, SnapshotRetry>,
    next_operation_id: u64,
    node_cursor: usize,
    queue_cursor: usize,
    probe_interval: Duration,
}

impl RuntimeState {
    #[cfg(test)]
    fn new<T: NodeTransport>(
        service: &ControllerService<T>,
        probe_interval: Duration,
    ) -> Result<Self, ControllerError> {
        Self::new_with_signal(service, probe_interval, None)
    }

    fn new_with_signal<T: NodeTransport>(
        service: &ControllerService<T>,
        probe_interval: Duration,
        signal: Option<RuntimeSignal>,
    ) -> Result<Self, ControllerError> {
        let now = Instant::now();
        let configured_nodes = service.config.nodes.len().max(1);
        let probe_workers = PROBE_WORKERS.min(configured_nodes);
        let control_workers = CONTROL_WORKERS.min(configured_nodes);
        let snapshot_workers = SNAPSHOT_WORKERS.min(configured_nodes.max(2));
        let smb_reconcile_workers = if service
            .config
            .shares
            .values()
            .any(|share| share.protocol == macluster_core::storage_uri::StorageProtocol::Smb)
        {
            SMB_RECONCILE_WORKERS
        } else {
            1
        };
        let persisted_liveness =
            match crate::liveness::read(service.storage.root(), &service.config.share_uuid) {
                Ok(records) => records,
                Err(error) => {
                    eprintln!("macluster: could not read node liveness state: {error}");
                    Default::default()
                }
            };
        let nfs_cleanup_journal_blocked = match DeferredShareCleanupState::load_from_dir(
            service.storage.root(),
        ) {
            Ok(_) => false,
            Err(error) => {
                eprintln!(
                    "macluster: both NFS cleanup journal copies are unavailable; job dispatch is paused until the journal is restored: {error}"
                );
                true
            }
        };
        Ok(Self {
            digest: service.config.execution_digest().unwrap_or_default(),
            previous_digest: None,
            reloaded_affected_nodes: std::collections::HashSet::new(),
            nodes: service
                .config
                .nodes
                .iter()
                .map(|(id, config)| {
                    let mut runtime = NodeRuntime::new(now);
                    runtime.storage_only = config.transport == Transport::Storage;
                    if let Some(record) = persisted_liveness.get(id)
                        && record.identity_key.eq_ignore_ascii_case(
                            config
                                .machine_uuid
                                .as_deref()
                                .unwrap_or(config.host.as_str()),
                        )
                    {
                        runtime.probe_failures = record.consecutive_failures;
                    }
                    (id.clone(), runtime)
                })
                .collect(),
            node_probe_pool: WorkerPool::new(
                probe_workers,
                probe_workers * WORK_QUEUE_FACTOR,
                signal.clone(),
            )?,
            control_pool: WorkerPool::new(
                control_workers,
                control_workers * WORK_QUEUE_FACTOR,
                signal.clone(),
            )?,
            fan_control_pool: WorkerPool::new(FAN_CONTROL_WORKERS, 0, signal.clone())?,
            nfs_reconcile_pool: WorkerPool::new(
                NFS_RECONCILE_WORKERS,
                NFS_RECONCILE_WORKERS * WORK_QUEUE_FACTOR,
                signal.clone(),
            )?,
            smb_reconcile_pool: WorkerPool::new(
                smb_reconcile_workers,
                smb_reconcile_workers * WORK_QUEUE_FACTOR,
                signal.clone(),
            )?,
            share_pool: WorkerPool::new(
                SHARE_WORKERS,
                SHARE_WORKERS * WORK_QUEUE_FACTOR,
                signal.clone(),
            )?,
            snapshot_pool: WorkerPool::new(
                snapshot_workers,
                snapshot_workers * WORK_QUEUE_FACTOR,
                signal.clone(),
            )?,
            storage_usage_pool: WorkerPool::new(1, 1, signal)?,
            storage_usage_result: None,
            nfs_cleanup_journal_blocked,
            share_in_flight: None,
            share_ready: None,
            next_share_probe: now,
            snapshot_in_flight: HashMap::new(),
            snapshot_retry: HashMap::new(),
            next_operation_id: 1,
            node_cursor: 0,
            queue_cursor: 0,
            probe_interval,
        })
    }

    fn next_deadline(&self, now: Instant) -> Instant {
        let fallback = now + MAX_IDLE_RECONCILE_INTERVAL;
        let mut deadline = fallback;
        if self.share_in_flight.is_none() {
            deadline = deadline.min(self.next_share_probe);
        }
        for node in self.nodes.values() {
            if node.storage_only || node.in_flight.is_some() {
                continue;
            }
            deadline = deadline.min(node.next_probe_at);
            if node.status_fresh(now)
                && let Some(health) = &node.health
            {
                deadline = deadline.min(if health.valid && health.ready && health.agent_current {
                    health.sampled_at + NODE_HEALTH_TTL
                } else {
                    health.retry_at
                });
            }
            if node.pending_start.is_some() {
                deadline = deadline.min(node.next_control_at);
            }
        }
        if deadline <= now {
            now + Duration::from_millis(25)
        } else {
            deadline
        }
    }

    fn operation_id(&mut self) -> u64 {
        let id = self.next_operation_id;
        self.next_operation_id = self.next_operation_id.wrapping_add(1).max(1);
        id
    }

    fn pending_work(&self) -> usize {
        self.node_probe_pool.pending
            + self.control_pool.pending
            + self.fan_control_pool.pending
            + self.nfs_reconcile_pool.pending
            + self.smb_reconcile_pool.pending
            + self.share_pool.pending
            + self.snapshot_pool.pending
    }

    fn maintenance_blockers<T: NodeTransport>(
        &self,
        service: &ControllerService<T>,
        scope: &MaintenanceScope,
    ) -> Result<Vec<String>, ControllerError> {
        let mut blockers = Vec::new();
        if !matches!(
            scope,
            MaintenanceScope::NamedShare(_) | MaintenanceScope::StorageProvider(_)
        ) && self.fan_control_pool.pending > 0
        {
            blockers.push("a fan-control operation is still in flight".into());
        }
        for (node_id, node) in &self.nodes {
            if node.nfs_reconcile_in_flight.is_some() {
                blockers.push(format!(
                    "node {node_id} has an NFS configuration reconciliation in flight"
                ));
            }
            if node.smb_reconcile_in_flight.is_some() {
                blockers.push(format!(
                    "node {node_id} has an SMB configuration reconciliation in flight"
                ));
            }
        }
        let deferred_nodes = scope
            .deferred_unreachable_nodes()
            .iter()
            .map(NodeId::as_str)
            .collect::<HashSet<_>>();
        let in_scope = |node: Option<&NodeId>| {
            scope.is_cluster_wide()
                || matches!(scope, MaintenanceScope::Nodes(nodes) if node.is_some_and(|node| nodes.contains(node)))
        };
        for job in service.storage.list_active_jobs()? {
            let scoped = in_scope(job.node.as_ref())
                || service.share_maintenance_blocks_job(scope, &job.spec);
            let job_node_unavailable = job.node.as_ref().is_some_and(|node_id| {
                deferred_nodes.contains(node_id.as_str())
                    || self.nodes.get(node_id.as_str()).is_some_and(|node| {
                        node.management_unavailable()
                            || (scope.is_cluster_wide()
                                && node.recently_host_unreachable(Instant::now()))
                    })
            });
            let label = match job.state {
                JobState::Starting | JobState::Running | JobState::Cancelling if scoped => {
                    Some(format!(
                        "job {} is {:?} on {}",
                        job.id,
                        job.state,
                        job.node.as_ref().map_or("unknown", NodeId::as_str)
                    ))
                }
                _ if (scoped || scope.is_cluster_wide())
                    && ((job.snapshot_sync_pending && job.state != JobState::Pending)
                        || job.log_sync_pending)
                    && !job_node_unavailable =>
                {
                    Some(format!("job {} output synchronization is pending", job.id))
                }
                _ => None,
            };
            if let Some(label) = label {
                blockers.push(label);
            }
            if blockers.len() >= 32 {
                return Ok(blockers);
            }
        }

        for (node_id, node) in &self.nodes {
            if node.storage_only
                || !service.node_is_maintenance_scoped(node_id)
                || deferred_nodes.contains(node_id.as_str())
            {
                continue;
            }
            let management_unavailable = node.management_unavailable()
                || (scope.is_cluster_wide() && node.recently_host_unreachable(Instant::now()));
            let has_mutating_operation = node.in_flight.is_some_and(|operation| {
                matches!(operation.kind, WorkKind::Start | WorkKind::Cancel)
            });
            if has_mutating_operation {
                blockers.push(format!(
                    "node {node_id} has a start or cancel operation in flight"
                ));
            } else if node.pending_start.is_some() {
                blockers.push(format!("node {node_id} has a pending start operation"));
            } else if node.status_fresh(Instant::now())
                && node.status.as_ref().is_some_and(|status| status.occupied)
            {
                blockers.push(format!("node {node_id} still reports an active execution"));
            } else if !node.status_fresh(Instant::now()) && !management_unavailable {
                if node.in_flight.is_some() {
                    blockers.push(format!(
                        "node {node_id} has a controller operation in flight"
                    ));
                } else {
                    blockers.push(match &node.last_probe_error {
                        Some(error) => {
                            format!("node {node_id} execution verification failed: {error}")
                        }
                        None => format!("node {node_id} execution state is not freshly verified"),
                    });
                }
            }
            if blockers.len() >= 32 {
                break;
            }
        }
        Ok(blockers)
    }

    fn apply_config_reload<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
        old_digest: String,
        scope: &MaintenanceScope,
    ) {
        let mut affected = match scope {
            MaintenanceScope::Cluster | MaintenanceScope::ClusterExceptUnreachable(_) => self
                .nodes
                .keys()
                .cloned()
                .collect::<std::collections::HashSet<_>>(),
            MaintenanceScope::Nodes(nodes) => nodes.iter().map(ToString::to_string).collect(),
            MaintenanceScope::NamedShare(_) | MaintenanceScope::StorageProvider(_) => {
                HashSet::new()
            }
        };
        self.nodes.retain(|node_id, _| {
            service.config.nodes.contains_key(node_id) && !affected.contains(node_id)
        });
        let now = Instant::now();
        for (node_id, config) in &service.config.nodes {
            if let Some(existing) = self.nodes.get_mut(node_id) {
                existing.storage_only = config.transport == Transport::Storage;
            } else {
                let mut runtime = NodeRuntime::new(now);
                runtime.storage_only = config.transport == Transport::Storage;
                self.nodes.insert(node_id.clone(), runtime);
                affected.insert(node_id.clone());
            }
        }
        self.previous_digest = Some(old_digest);
        self.reloaded_affected_nodes = affected;
        self.digest = service.config.execution_digest().unwrap_or_default();
        service.transport.invalidate_sessions();
        if scope.is_cluster_wide() {
            self.share_ready = None;
            self.next_share_probe = now;
        }
    }

    fn tag_identity_current(&self, tag: &WorkTag, now: Instant) -> bool {
        if tag.config_digest == self.digest {
            return true;
        }
        tag.node_id.as_ref().is_some_and(|node_id| {
            self.previous_digest.as_deref() == Some(tag.config_digest.as_str())
                && !self.reloaded_affected_nodes.contains(node_id)
                && now.saturating_duration_since(tag.started_at) <= MAX_WORK_RESULT_AGE
        })
    }

    fn tag<T: NodeTransport>(
        &self,
        service: &ControllerService<T>,
        node_id: Option<String>,
        generation: u64,
        operation_id: u64,
        kind: WorkKind,
        job_id: Option<u64>,
    ) -> WorkTag {
        WorkTag {
            epoch: service.epoch,
            config_digest: self.digest.clone(),
            node_id,
            generation,
            operation_id,
            kind,
            job_id,
            started_at: Instant::now(),
        }
    }

    fn share_ready(&self, now: Instant) -> bool {
        share_health_sample_usable(self.share_ready, self.share_in_flight.is_some(), now)
    }

    fn poll_workers<T: NodeTransport>(
        &mut self,
        service: &mut ControllerService<T>,
    ) -> Result<(), ControllerError> {
        let _ = self.fan_control_pool.poll();
        let completions = self
            .node_probe_pool
            .poll()
            .into_iter()
            .chain(self.control_pool.poll())
            .chain(self.nfs_reconcile_pool.poll())
            .chain(self.smb_reconcile_pool.poll())
            .chain(self.share_pool.poll())
            .chain(self.snapshot_pool.poll())
            .chain(self.storage_usage_pool.poll())
            .collect::<Vec<_>>();
        for completion in completions {
            self.handle_completion(service, completion)?;
        }
        Ok(())
    }

    fn handle_completion<T: NodeTransport>(
        &mut self,
        service: &mut ControllerService<T>,
        completion: WorkerCompletion,
    ) -> Result<(), ControllerError> {
        let now = Instant::now();
        let tag = completion.tag;
        let identity_current = tag.epoch == service.epoch && self.tag_identity_current(&tag, now);
        match tag.kind {
            WorkKind::ShareHealth => {
                if self.share_in_flight == Some(tag.operation_id) {
                    self.share_in_flight = None;
                }
                if !identity_current
                    || now.saturating_duration_since(tag.started_at) > MAX_WORK_RESULT_AGE
                {
                    self.next_share_probe = now + Duration::from_secs(1);
                    return Ok(());
                }
                if let WorkerResult::ShareHealth(ready) = completion.result {
                    self.share_ready = Some((ready, tag.started_at));
                    self.next_share_probe = now
                        + if ready {
                            SHARE_HEALTH_REFRESH_INTERVAL
                        } else {
                            SHARE_HEALTH_RETRY
                        };
                }
            }
            WorkKind::PublishSnapshot => {
                let Some(job_id) = tag.job_id else {
                    return Ok(());
                };
                if self.snapshot_in_flight.get(&job_id) == Some(&tag.operation_id) {
                    self.snapshot_in_flight.remove(&job_id);
                }
                if !identity_current
                    || now.saturating_duration_since(tag.started_at) > MAX_WORK_RESULT_AGE
                {
                    return Ok(());
                }
                match completion.result {
                    WorkerResult::PublishSnapshot(Ok(())) => {
                        service.storage.mark_snapshot_synced(job_id)?;
                        self.snapshot_retry.remove(&job_id);
                    }
                    WorkerResult::PublishSnapshot(Err(_)) => {
                        let attempts = self
                            .snapshot_retry
                            .get(&job_id)
                            .map_or(1, |retry| retry.attempts.saturating_add(1));
                        self.snapshot_retry.insert(
                            job_id,
                            SnapshotRetry {
                                attempts,
                                retry_at: now + retry_delay(attempts),
                            },
                        );
                    }
                    _ => {}
                }
            }
            WorkKind::StorageUsage => {
                if !identity_current {
                    return Ok(());
                }
                if let WorkerResult::StorageUsage(result) = completion.result {
                    self.storage_usage_result = Some(result);
                }
            }
            WorkKind::ReconcileNfs => {
                let Some(node_id) = tag.node_id.as_deref() else {
                    return Ok(());
                };
                let Some(runtime) = self.nodes.get_mut(node_id) else {
                    return Ok(());
                };
                if runtime.nfs_reconcile_in_flight != Some(tag.operation_id) {
                    return Ok(());
                }
                runtime.nfs_reconcile_in_flight = None;
                if !identity_current
                    || !node_result_is_current(
                        &tag,
                        service.epoch,
                        &tag.config_digest,
                        runtime.generation,
                        now,
                    )
                {
                    runtime.health = None;
                    runtime.next_probe_at = now;
                    return Ok(());
                }
                let WorkerResult::ReconcileNfs {
                    result,
                    acknowledged,
                } = completion.result
                else {
                    return Ok(());
                };
                match result {
                    Ok(()) => {
                        if let Err(error) =
                            remove_acknowledged_nfs_cleanup(service.storage.root(), &acknowledged)
                        {
                            self.nfs_cleanup_journal_blocked = true;
                            eprintln!(
                                "macluster: NFS reconciliation completed on {node_id}, but its cleanup journal could not be updated; job dispatch is paused until the journal is readable: {error}"
                            );
                            runtime.nfs_reconcile_attempts =
                                runtime.nfs_reconcile_attempts.saturating_add(1);
                            runtime.next_nfs_reconcile_at =
                                now + retry_delay(runtime.nfs_reconcile_attempts);
                        } else {
                            runtime.nfs_reconcile_attempts = 0;
                            runtime.next_nfs_reconcile_at = now;
                        }
                        runtime.health = None;
                        runtime.next_probe_at = now;
                        runtime.last_probe_error = None;
                        runtime.clear_nfs_reconcile_log();
                    }
                    Err(error) => {
                        runtime.nfs_reconcile_attempts =
                            runtime.nfs_reconcile_attempts.saturating_add(1);
                        runtime.next_nfs_reconcile_at =
                            now + retry_delay(runtime.nfs_reconcile_attempts);
                        if let Some(health) = runtime.health.as_mut() {
                            health.ready = false;
                            health.retry_at = runtime.next_nfs_reconcile_at;
                        }
                        runtime.last_probe_error = Some(
                            format!("NFS reconciliation failed: {error}")
                                .chars()
                                .take(256)
                                .collect(),
                        );
                        if runtime.should_log_nfs_reconcile(&error, now) {
                            eprintln!(
                                "macluster: NFS reconciliation on {node_id} will retry: {error}"
                            );
                        }
                    }
                }
            }
            WorkKind::ReconcileSmb => {
                let Some(node_id) = tag.node_id.as_deref() else {
                    return Ok(());
                };
                let Some(runtime) = self.nodes.get_mut(node_id) else {
                    return Ok(());
                };
                if runtime.smb_reconcile_in_flight != Some(tag.operation_id) {
                    return Ok(());
                }
                runtime.smb_reconcile_in_flight = None;
                if !identity_current
                    || !node_result_is_current(
                        &tag,
                        service.epoch,
                        &tag.config_digest,
                        runtime.generation,
                        now,
                    )
                {
                    runtime.next_probe_at = now;
                    return Ok(());
                }
                let WorkerResult::ReconcileSmb {
                    result,
                    acknowledged,
                } = completion.result
                else {
                    return Ok(());
                };
                match result {
                    Ok(()) => {
                        if let Err(error) =
                            remove_acknowledged_nfs_cleanup(service.storage.root(), &acknowledged)
                        {
                            runtime.smb_reconcile_attempts =
                                runtime.smb_reconcile_attempts.saturating_add(1);
                            runtime.next_smb_reconcile_at =
                                now + retry_delay(runtime.smb_reconcile_attempts);
                            if runtime.should_log_smb_reconcile(&error.to_string(), now) {
                                eprintln!(
                                    "macluster: SMB reconciliation completed on {node_id}, but its cleanup journal could not be updated: {error}"
                                );
                            }
                        } else {
                            runtime.smb_reconcile_attempts = 0;
                            runtime.next_smb_reconcile_at = now + SMB_RECONCILE_INTERVAL;
                            runtime.clear_smb_reconcile_log();
                        }
                    }
                    Err(error) => {
                        runtime.smb_reconcile_attempts =
                            runtime.smb_reconcile_attempts.saturating_add(1);
                        runtime.next_smb_reconcile_at =
                            now + retry_delay(runtime.smb_reconcile_attempts);
                        if runtime.should_log_smb_reconcile(&error, now) {
                            eprintln!(
                                "macluster: SMB reconciliation on {node_id} will retry independently: {error}"
                            );
                        }
                    }
                }
            }
            WorkKind::Probe | WorkKind::Health | WorkKind::Start | WorkKind::Cancel => {
                let Some(node_id) = tag.node_id.as_deref() else {
                    return Ok(());
                };
                let probe_after_inflight_for_job = {
                    let Some(runtime) = self.nodes.get_mut(node_id) else {
                        return Ok(());
                    };
                    if runtime
                        .in_flight
                        .is_none_or(|in_flight| in_flight.id != tag.operation_id)
                    {
                        return Ok(());
                    }
                    runtime.in_flight = None;
                    if !identity_current {
                        runtime.status = None;
                        runtime.next_probe_at = now;
                        return Ok(());
                    }
                    if !node_result_is_current(
                        &tag,
                        service.epoch,
                        &tag.config_digest,
                        runtime.generation,
                        now,
                    ) {
                        runtime.status = None;
                        runtime.next_probe_at = now;
                        return Ok(());
                    }
                    runtime.probe_after_inflight_for_job.take()
                };
                match tag.kind {
                    WorkKind::Probe => {
                        if let WorkerResult::Probe(probe) = completion.result {
                            self.apply_probe(
                                service,
                                node_id,
                                &tag,
                                completion.received_at,
                                probe,
                            )?;
                        }
                    }
                    WorkKind::Health => {
                        if let WorkerResult::Probe(probe) = completion.result {
                            self.apply_health(
                                service,
                                node_id,
                                &tag,
                                completion.received_at,
                                probe.health,
                                probe.host_reachable,
                                probe.agent_responding,
                            );
                            self.schedule_nfs_reconciliation(service, node_id)?;
                            self.schedule_smb_reconciliation(service, node_id)?;
                        }
                    }
                    WorkKind::Start | WorkKind::Cancel => {
                        let Some(runtime) = self.nodes.get_mut(node_id) else {
                            return Ok(());
                        };
                        runtime.next_probe_at = now;
                        runtime.status = None;
                        let mut next_control_delay = Duration::ZERO;
                        match completion.result {
                            WorkerResult::Control(Ok(response)) => {
                                runtime.control_failures = 0;
                                if tag.kind == WorkKind::Cancel {
                                    // Yield to Status probes after CancelJob is acknowledged so
                                    // the controller can observe terminal state instead of
                                    // spinning on CancelJob and starving probes.
                                    next_control_delay = Duration::from_secs(1);
                                }
                                if tag.kind == WorkKind::Start
                                    && let ResponseBody::Started(start) = response
                                    && start.accepted
                                    && let Some(job_id) = tag.job_id
                                    && let Some(job) = service.storage.get_job(job_id)?
                                    && job.state == JobState::Starting
                                    && job.spec.mode == JobMode::Interactive
                                    && job
                                        .node
                                        .as_ref()
                                        .is_some_and(|node| node.as_str() == node_id)
                                    && job.start_token.as_ref() == Some(&start.start_token)
                                {
                                    // Interactive runners wait for the terminal before
                                    // launching user code. Treat the accepted Start
                                    // receipt as allocation readiness so the client can
                                    // attach; waiting for RuntimePhase::Running here
                                    // would create a circular wait (the runner only
                                    // enters Running after it receives the attachment).
                                    service.storage.mark_running(job_id)?;
                                }
                            }
                            WorkerResult::Control(Err(error)) => {
                                if tag.kind == WorkKind::Cancel
                                    && matches!(
                                        error,
                                        TransportError::Remote(ProtocolError::NotFound)
                                    )
                                {
                                    if let Some(job_id) = tag.job_id
                                        && let Some(job) = service.storage.get_job(job_id)?
                                        && job.state == JobState::Cancelling
                                    {
                                        service.storage.finish_job(
                                            job_id,
                                            JobState::Cancelled,
                                            Some(130),
                                            Some(
                                                "cancelled before the node recorded an execution"
                                                    .into(),
                                            ),
                                        )?;
                                    }
                                    runtime.control_failures = 0;
                                    runtime.status = None;
                                    runtime.next_probe_at = now;
                                } else {
                                    let is_busy = matches!(
                                        error,
                                        TransportError::Remote(ProtocolError::Busy)
                                    );
                                    runtime.control_failures =
                                        runtime.control_failures.saturating_add(1);
                                    next_control_delay = if is_busy {
                                        Duration::from_millis(50)
                                    } else {
                                        retry_delay(runtime.control_failures)
                                    };
                                    if tag.kind == WorkKind::Start
                                        && let Some(job_id) = tag.job_id
                                        && let Some(job) = service.storage.get_job(job_id)?
                                        && job.state == JobState::Starting
                                        && job
                                            .node
                                            .as_ref()
                                            .is_some_and(|node| node.as_str() == node_id)
                                    {
                                        // Keep the stable reservation and token. If the
                                        // remote accepted Start but its reply was lost,
                                        // the retry is idempotent; if it rejected Start,
                                        // the same job can recover when the node returns.
                                        runtime.pending_start = Some(job);
                                    }
                                }
                            }
                            _ => {}
                        }
                        runtime.next_control_at = now + next_control_delay;
                    }
                    _ => {}
                }
                if let Some(job_id) = probe_after_inflight_for_job
                    && service
                        .storage
                        .get_job(job_id)?
                        .is_some_and(|job| !job.state.is_terminal())
                {
                    // A status request already in flight when an interactive
                    // task exits may have sampled the node before it became
                    // idle. Preserve the completion request across that probe.
                    if let Some(runtime) = self.nodes.get_mut(node_id) {
                        runtime.next_probe_at = Instant::now();
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_probe<T: NodeTransport>(
        &mut self,
        service: &mut ControllerService<T>,
        node_id: &str,
        tag: &WorkTag,
        received_at: Instant,
        probe: ProbeResult,
    ) -> Result<(), ControllerError> {
        let probe_interval = self.probe_interval;
        let Some(runtime) = self.nodes.get_mut(node_id) else {
            return Ok(());
        };
        runtime.last_host_reachable = probe
            .host_reachable
            .map(|reachable| (reachable, received_at));
        if let Some(error) = probe.fence_error {
            runtime.last_probe_error = Some(error.chars().take(256).collect());
            service.fenced_nodes.remove(node_id);
            runtime.fenced = false;
            runtime.status = None;
            runtime.probe_failures = runtime.probe_failures.saturating_add(1);
            persist_node_liveness(
                service,
                node_id,
                probe.host_reachable,
                observed_agent_status(probe.agent_responding, probe.host_reachable),
                super::now_ms(),
            );
            if probe.agent_responding {
                runtime.probe_failures = 0;
            }
            runtime.next_probe_at =
                received_at + node_probe_retry_delay_for_failures(runtime.probe_failures);
            service.idle_since.remove(node_id);
            return Ok(());
        }
        persist_node_liveness(
            service,
            node_id,
            probe.host_reachable,
            observed_agent_status(probe.agent_responding, probe.host_reachable),
            super::now_ms(),
        );
        runtime.fenced = true;
        service.fenced_nodes.insert(node_id.to_owned());

        match probe.status {
            Some(Ok(ResponseBody::Execution(status))) => {
                let id = NodeId::new(node_id.to_owned()).expect("validated node ID");
                let terminal_log_sync = status.terminal_state.is_some() && status.log_sync_pending;
                let (online, occupied) = service.reconcile_status(&id, status)?;
                runtime.status = Some(NodeStatusCache {
                    online,
                    occupied,
                    sampled_at: tag.started_at,
                });
                runtime.probe_failures = 0;
                runtime.last_probe_error = None;
                runtime.next_probe_at = received_at
                    + if terminal_log_sync {
                        Duration::from_millis(50)
                    } else {
                        probe_delay(probe_interval, occupied)
                    };
                if online && !occupied {
                    service
                        .idle_since
                        .entry(node_id.to_owned())
                        .or_insert_with(now_ms);
                } else {
                    service.idle_since.remove(node_id);
                }
            }
            Some(Err(ProbeError::NotFound)) => {
                runtime.status = Some(NodeStatusCache {
                    online: true,
                    occupied: false,
                    sampled_at: tag.started_at,
                });
                runtime.probe_failures = 0;
                runtime.last_probe_error = None;
                runtime.next_probe_at = received_at + probe_delay(probe_interval, false);
                service
                    .idle_since
                    .entry(node_id.to_owned())
                    .or_insert_with(now_ms);
            }
            Some(Err(ProbeError::MissingExecution { job_id, detail, .. })) => {
                let id = NodeId::new(node_id.to_owned()).expect("validated node ID");
                service.missing_execution(&id, job_id, &detail)?;
                runtime.status = Some(NodeStatusCache {
                    online: true,
                    occupied: true,
                    sampled_at: tag.started_at,
                });
                runtime.probe_failures = 0;
                runtime.last_probe_error = None;
                runtime.next_probe_at = received_at + probe_delay(probe_interval, true);
                service.idle_since.remove(node_id);
            }
            Some(Err(ProbeError::Failed { detail, .. })) => {
                runtime.last_probe_error = Some(detail.chars().take(256).collect());
                runtime.status = None;
                runtime.probe_failures = runtime.probe_failures.saturating_add(1);
                runtime.next_probe_at =
                    received_at + node_probe_retry_delay_for_failures(runtime.probe_failures);
                service.idle_since.remove(node_id);
            }
            None => {
                runtime.status = None;
                runtime.probe_failures = runtime.probe_failures.saturating_add(1);
                runtime.next_probe_at =
                    received_at + node_probe_retry_delay_for_failures(runtime.probe_failures);
                service.idle_since.remove(node_id);
            }
            Some(Ok(_)) => {
                runtime.status = None;
                runtime.probe_failures = runtime.probe_failures.saturating_add(1);
                runtime.next_probe_at =
                    received_at + node_probe_retry_delay_for_failures(runtime.probe_failures);
                service.idle_since.remove(node_id);
            }
        }

        Ok(())
    }

    fn apply_health<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
        node_id: &str,
        tag: &WorkTag,
        received_at: Instant,
        health_result: Option<Result<ResponseBody, String>>,
        host_reachable: Option<bool>,
        agent_responding: bool,
    ) {
        if let Some(runtime) = self.nodes.get_mut(node_id) {
            runtime.last_host_reachable = host_reachable.map(|reachable| (reachable, received_at));
        }
        persist_node_liveness(
            service,
            node_id,
            host_reachable,
            observed_agent_status(agent_responding, host_reachable),
            super::now_ms(),
        );
        let response_identity_matches =
            health_result
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .and_then(|response| match response {
                    ResponseBody::Health(health) => Some(health),
                    _ => None,
                })
                .is_some_and(|health| {
                    service.config.nodes.get(node_id).is_some_and(|registered| {
                        registered.machine_uuid.as_deref().is_none_or(|expected| {
                            expected.eq_ignore_ascii_case(&health.machine_uuid)
                        }) && registered
                            .execution_uid
                            .is_none_or(|expected| expected == health.execution_uid)
                    })
                });
        if response_identity_matches
            && let Some(Ok(ResponseBody::Health(health))) = health_result.as_ref()
        {
            persist_node_health(service, node_id, health.clone(), super::now_ms());
        } else if matches!(health_result.as_ref(), Some(Ok(ResponseBody::Health(_)))) {
            eprintln!(
                "macluster: registered machine identity mismatch reported by {node_id}; automatic NFS reconciliation is disabled for this response"
            );
        }
        let Some(runtime) = self.nodes.get_mut(node_id) else {
            return;
        };
        if matches!(health_result.as_ref(), Some(Ok(ResponseBody::Health(_)))) {
            // A successful authenticated health response proves the Agent has
            // returned even if its execution-status probe has not completed.
            runtime.probe_failures = 0;
            runtime.next_probe_at = received_at;
        } else if !agent_responding {
            // Health-only probes are read-only, but repeated transport failures
            // still prove this controller cannot manage the node right now.
            // Feed them into the maintenance drain threshold instead of leaving
            // the node permanently "in flight" from the maintenance view.
            runtime.probe_failures = runtime.probe_failures.saturating_add(1);
        }
        runtime.health = Some(match health_result {
            Some(Ok(ResponseBody::Health(health))) => {
                let expected_digest = service.config.execution_digest().unwrap_or_default();
                let ready = response_identity_matches
                    && health.execution_digest == expected_digest
                    && health.primary_share_ready
                    && service
                        .config
                        .shares
                        .keys()
                        .all(|share_id| health.shares.get(share_id).copied().unwrap_or(false));
                let job_storage_ready = response_identity_matches
                    && health.execution_digest == expected_digest
                    && health.primary_share_ready;
                let ready_shares = health
                    .shares
                    .iter()
                    .filter_map(|(share_id, ready)| ready.then(|| share_id.clone()))
                    .collect();
                let agent_current =
                    health.build_id.as_deref() == Some(macluster_protocol::BUILD_ID);
                NodeHealthCache {
                    valid: response_identity_matches,
                    ready,
                    job_storage_ready,
                    ready_shares,
                    agent_current,
                    namespaced_jobs: health.features.iter().any(|feature| {
                        feature == macluster_protocol::types::NAMESPACED_JOBS_FEATURE
                    }),
                    logical_cpus: health.logical_cpus,
                    interactive_pty: health
                        .features
                        .iter()
                        .any(|feature| feature == INTERACTIVE_PTY_FEATURE),
                    sampled_at: tag.started_at,
                    retry_at: received_at
                        + health_retry_delay(response_identity_matches, ready, agent_current),
                }
            }
            _ => NodeHealthCache {
                valid: false,
                ready: false,
                job_storage_ready: false,
                ready_shares: BTreeSet::new(),
                agent_current: false,
                interactive_pty: false,
                namespaced_jobs: false,
                logical_cpus: None,
                sampled_at: tag.started_at,
                retry_at: received_at + NODE_HEALTH_RETRY,
            },
        });
    }

    fn schedule_nfs_reconciliation<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
        node_id: &str,
    ) -> Result<(), ControllerError> {
        let now = Instant::now();
        let Some(runtime) = self.nodes.get(node_id) else {
            return Ok(());
        };
        let Some(health) = runtime.health.as_ref() else {
            return Ok(());
        };
        let Some(status) = runtime.status.as_ref() else {
            return Ok(());
        };
        let Some(node_config) = service.config.nodes.get(node_id) else {
            return Ok(());
        };
        if !service.dispatch_allowed()
            || service.maintenance_scope.is_some()
            || service.node_is_maintenance_scoped(node_id)
            || runtime.in_flight.is_some()
            || runtime.nfs_reconcile_in_flight.is_some()
            || runtime.pending_start.is_some()
            || !runtime.status_fresh(now)
            || !status.online
            || status.occupied
            || !health.valid
            || !health.agent_current
            || node_config.machine_uuid.is_none()
        {
            return Ok(());
        }
        let health_ready = health.ready;
        let reconcile_retry_at = runtime.next_nfs_reconcile_at;
        let generation = runtime.generation;

        let has_node_activity = service.storage.list_active_jobs()?.iter().any(|job| {
            job.node
                .as_ref()
                .is_some_and(|assigned| assigned.as_str() == node_id)
                && (!job.state.is_terminal() || job.snapshot_sync_pending || job.log_sync_pending)
        });
        if has_node_activity {
            return Ok(());
        }

        let Some(config_toml) = service.config_toml_snapshot.clone() else {
            return Ok(());
        };
        let cleanup_state = match DeferredShareCleanupState::load_from_dir(service.storage.root()) {
            Ok(state) => {
                if self.nfs_cleanup_journal_blocked {
                    eprintln!(
                        "macluster: NFS cleanup journal is readable again; controller reconciliation may resume"
                    );
                }
                self.nfs_cleanup_journal_blocked = false;
                state
            }
            Err(error) => {
                if !self.nfs_cleanup_journal_blocked {
                    eprintln!(
                        "macluster: both NFS cleanup journal copies are unreadable; job dispatch is paused until the journal is restored: {error}"
                    );
                }
                self.nfs_cleanup_journal_blocked = true;
                if let Some(runtime) = self.nodes.get_mut(node_id) {
                    runtime.nfs_reconcile_attempts =
                        runtime.nfs_reconcile_attempts.saturating_add(1);
                    runtime.next_nfs_reconcile_at =
                        now + retry_delay(runtime.nfs_reconcile_attempts);
                }
                return Ok(());
            }
        };
        let has_deferred_cleanup = cleanup_state
            .entries
            .values()
            .any(|entry| entry.node_id == node_id)
            || cleanup_state
                .marker_entries
                .values()
                .any(|entry| entry.node_id == node_id)
            || cleanup_state
                .exports
                .values()
                .any(|entry| entry.node_id == node_id);
        if has_deferred_cleanup && health_ready {
            if let Some(runtime) = self.nodes.get_mut(node_id)
                && let Some(health) = runtime.health.as_mut()
            {
                health.ready = false;
                health.retry_at = reconcile_retry_at;
            }
        }
        if now < reconcile_retry_at {
            return Ok(());
        }
        let expected_machine_uuid = node_config.machine_uuid.as_deref().unwrap_or_default();
        let mut cleanup = NfsCleanupAck::default();
        for entry in cleanup_state
            .entries
            .values()
            .filter(|entry| entry.node_id == node_id)
        {
            if entry.machine_uuid.as_deref().is_none_or(|machine_uuid| {
                !machine_uuid.eq_ignore_ascii_case(expected_machine_uuid)
            }) {
                self.defer_nfs_reconciliation(
                    node_id,
                    format!(
                        "deferred share cleanup identity for {} does not match this node",
                        entry.share_id
                    ),
                    now,
                );
                return Ok(());
            }
            cleanup.clients.push(entry.clone());
        }
        for entry in cleanup_state
            .marker_entries
            .values()
            .filter(|entry| entry.node_id == node_id)
        {
            if entry.machine_uuid.as_deref().is_none_or(|machine_uuid| {
                !machine_uuid.eq_ignore_ascii_case(expected_machine_uuid)
            }) {
                self.defer_nfs_reconciliation(
                    node_id,
                    format!(
                        "deferred share marker identity for {} does not match this node",
                        entry.share_id
                    ),
                    now,
                );
                return Ok(());
            }
            cleanup.markers.push(entry.clone());
        }
        for entry in cleanup_state
            .exports
            .values()
            .filter(|entry| entry.node_id == node_id)
        {
            if entry.machine_uuid.as_deref().is_none_or(|machine_uuid| {
                !machine_uuid.eq_ignore_ascii_case(expected_machine_uuid)
            }) {
                self.defer_nfs_reconciliation(
                    node_id,
                    format!(
                        "deferred NFS export cleanup identity for {} does not match this node",
                        entry.share_id
                    ),
                    now,
                );
                return Ok(());
            }
            cleanup.exports.push(entry.clone());
        }
        let obsolete_mounts = cleanup
            .clients
            .iter()
            .map(|entry| NfsMount {
                source: format!("{}:{}", entry.server_host, entry.source_root),
                target: entry.mount_root.clone(),
                share_uuid: entry.share_uuid.clone(),
                alias: None,
                allow_existing_contents: false,
                profile: NfsMountProfile::LowLatency,
            })
            .collect::<Vec<_>>();
        let client_aliases = cleanup
            .clients
            .iter()
            .filter(|entry| entry.remove_source_alias)
            .map(|entry| NfsAlias {
                path: entry.source_root.clone(),
                target: entry.mount_root.clone(),
            })
            .collect::<Vec<_>>();
        let obsolete_markers = cleanup
            .markers
            .iter()
            .map(|entry| NfsShareMarker {
                source_root: entry.source_root.clone(),
                share_uuid: entry.share_uuid.clone(),
                alias_target: entry.alias_target.clone(),
            })
            .collect::<Vec<_>>();
        let mut obsolete_aliases = cleanup
            .markers
            .iter()
            .filter_map(|entry| {
                entry.alias_target.as_ref().map(|target| NfsAlias {
                    path: entry.source_root.clone(),
                    target: target.clone(),
                })
            })
            .chain(client_aliases)
            .collect::<Vec<_>>();
        obsolete_aliases
            .sort_by(|left, right| (&left.path, &left.target).cmp(&(&right.path, &right.target)));
        obsolete_aliases.dedup();
        let obsolete_exports = cleanup
            .exports
            .iter()
            .map(|entry| NfsExportCleanup {
                root: entry.source_root.clone(),
                client_ip: entry.client_ip.clone(),
                share_uuid: entry.share_uuid.clone(),
                node_id: entry.client_node_id.clone(),
            })
            .collect::<Vec<_>>();
        let operation = Operation::ReconcileNfs {
            controller: service.epoch,
            config_toml,
            obsolete_mounts,
            obsolete_aliases,
            obsolete_markers,
            obsolete_exports,
        };
        let node_id_protocol = NodeId::new(node_id.to_owned()).expect("validated node id");
        let node_config = node_config.clone();
        let transport = Arc::clone(&service.transport);
        let operation_id = self.operation_id();
        let tag = self.tag(
            service,
            Some(node_id.to_owned()),
            generation,
            operation_id,
            WorkKind::ReconcileNfs,
            None,
        );
        let worker_tag = tag.clone();
        if self.nfs_reconcile_pool.try_spawn(move || {
            let result = transport
                .call(&node_id_protocol, &node_config, operation)
                .and_then(|response| match response {
                    ResponseBody::Ack => Ok(()),
                    _ => Err(TransportError::Protocol(
                        "NFS reconciliation returned an unexpected response".into(),
                    )),
                })
                .map_err(|error| error.to_string());
            WorkerCompletion {
                tag: worker_tag,
                received_at: Instant::now(),
                result: WorkerResult::ReconcileNfs {
                    result,
                    acknowledged: cleanup,
                },
            }
        }) {
            if let Some(runtime) = self.nodes.get_mut(node_id) {
                runtime.nfs_reconcile_in_flight = Some(operation_id);
            }
        }
        Ok(())
    }

    fn defer_nfs_reconciliation(&mut self, node_id: &str, error: String, now: Instant) {
        let Some(runtime) = self.nodes.get_mut(node_id) else {
            return;
        };
        runtime.nfs_reconcile_attempts = runtime.nfs_reconcile_attempts.saturating_add(1);
        runtime.next_nfs_reconcile_at = now + retry_delay(runtime.nfs_reconcile_attempts);
        if let Some(health) = runtime.health.as_mut() {
            health.ready = false;
            health.retry_at = runtime.next_nfs_reconcile_at;
        }
        runtime.last_probe_error = Some(
            format!("NFS reconciliation deferred: {error}")
                .chars()
                .take(256)
                .collect(),
        );
        if runtime.should_log_nfs_reconcile(&error, now) {
            eprintln!("macluster: NFS reconciliation for {node_id} deferred: {error}");
        }
    }

    fn schedule_smb_reconciliation<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
        node_id: &str,
    ) -> Result<(), ControllerError> {
        let now = Instant::now();
        let Some(status) = self
            .nodes
            .get(node_id)
            .and_then(|runtime| runtime.status.as_ref())
        else {
            return Ok(());
        };
        let status_fresh = self
            .nodes
            .get(node_id)
            .is_some_and(|runtime| runtime.status_fresh(now));
        let reconcile_retry_at = self
            .nodes
            .get(node_id)
            .map_or(now, |runtime| runtime.next_smb_reconcile_at);
        if !status_fresh || !status.online || status.occupied {
            return Ok(());
        }
        if self.nodes.get(node_id).is_some_and(|runtime| {
            runtime.smb_reconcile_in_flight.is_some()
                || runtime.in_flight.is_some()
                || runtime.pending_start.is_some()
        }) || service.maintenance_scope.is_some()
            || service.node_is_maintenance_scoped(node_id)
        {
            return Ok(());
        }
        if service.storage.list_active_jobs()?.iter().any(|job| {
            job.node
                .as_ref()
                .is_some_and(|assigned| assigned.as_str() == node_id)
                && (!job.state.is_terminal() || job.snapshot_sync_pending || job.log_sync_pending)
        }) {
            return Ok(());
        }
        let cleanup_state = match DeferredShareCleanupState::load_from_dir(service.storage.root()) {
            Ok(state) => state,
            Err(error) => {
                self.defer_smb_reconciliation(node_id, error.to_string(), now);
                return Ok(());
            }
        };
        let has_deferred_cleanup = cleanup_state
            .credential_entries
            .values()
            .any(|entry| entry.node_id == node_id);
        let has_smb_share = service.config.shares.values().any(|share| {
            share.protocol == macluster_core::storage_uri::StorageProtocol::Smb
                && share.server.as_str() != node_id
        });
        if !has_smb_share && !has_deferred_cleanup {
            if let Some(runtime) = self.nodes.get_mut(node_id) {
                runtime.smb_reconcile_attempts = 0;
                runtime.next_smb_reconcile_at = now;
                runtime.clear_smb_reconcile_log();
            }
            return Ok(());
        }
        if now < reconcile_retry_at {
            return Ok(());
        }
        let Some(config_toml) = service.config_toml_snapshot.clone() else {
            return Ok(());
        };
        let (smb_credentials, missing_smb_credentials) =
            match load_available_smb_credential_provisions(
                &service.config,
                &CredentialHelperClient::system(),
            ) {
                Ok(credentials) => credentials,
                Err(error) => {
                    self.defer_smb_reconciliation(node_id, error, now);
                    return Ok(());
                }
            };
        if !missing_smb_credentials.is_empty()
            && let Some(runtime) = self.nodes.get_mut(node_id)
            && runtime.should_log_smb_reconcile(
                &missing_smb_credentials
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
                now,
            )
        {
            eprintln!(
                "macluster: SMB reconciliation for {node_id} has unavailable credential server(s): {}",
                missing_smb_credentials
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let mut acknowledged = NfsCleanupAck::default();
        for entry in cleanup_state
            .credential_entries
            .values()
            .filter(|entry| entry.node_id == node_id)
        {
            let expected_machine_uuid = service
                .config
                .nodes
                .get(node_id)
                .and_then(|node| node.machine_uuid.as_deref())
                .unwrap_or_default();
            if entry.machine_uuid.as_deref().is_none_or(|machine_uuid| {
                !machine_uuid.eq_ignore_ascii_case(expected_machine_uuid)
            }) {
                self.defer_smb_reconciliation(
                    node_id,
                    "deferred SMB credential cleanup identity does not match this node".into(),
                    now,
                );
                return Ok(());
            }
            acknowledged.credentials.push(entry.clone());
        }
        let obsolete_smb_credentials = acknowledged
            .credentials
            .iter()
            .flat_map(|entry| entry.endpoints.clone())
            .collect::<Vec<_>>();
        let operation = Operation::ReconcileSmb {
            controller: service.epoch,
            config_toml,
            smb_credentials,
            obsolete_smb_credentials,
        };
        let node = service
            .config
            .nodes
            .get(node_id)
            .cloned()
            .expect("scheduled node is configured");
        let node_id_protocol = NodeId::new(node_id.to_owned()).expect("validated node id");
        let transport = Arc::clone(&service.transport);
        let operation_id = self.operation_id();
        let tag = self.tag(
            service,
            Some(node_id.to_owned()),
            self.nodes
                .get(node_id)
                .map_or(0, |runtime| runtime.generation),
            operation_id,
            WorkKind::ReconcileSmb,
            None,
        );
        let worker_tag = tag.clone();
        if self.smb_reconcile_pool.try_spawn(move || {
            let result = transport
                .call(&node_id_protocol, &node, operation)
                .and_then(|response| match response {
                    ResponseBody::Ack => Ok(()),
                    _ => Err(TransportError::Protocol(
                        "SMB reconciliation returned an unexpected response".into(),
                    )),
                })
                .map_err(|error| error.to_string());
            WorkerCompletion {
                tag: worker_tag,
                received_at: Instant::now(),
                result: WorkerResult::ReconcileSmb {
                    result,
                    acknowledged,
                },
            }
        }) && let Some(runtime) = self.nodes.get_mut(node_id)
        {
            runtime.smb_reconcile_in_flight = Some(operation_id);
        }
        Ok(())
    }

    fn defer_smb_reconciliation(&mut self, node_id: &str, error: String, now: Instant) {
        let Some(runtime) = self.nodes.get_mut(node_id) else {
            return;
        };
        runtime.smb_reconcile_attempts = runtime.smb_reconcile_attempts.saturating_add(1);
        runtime.next_smb_reconcile_at = now + retry_delay(runtime.smb_reconcile_attempts);
        if runtime.should_log_smb_reconcile(&error, now) {
            eprintln!(
                "macluster: SMB reconciliation for {node_id} deferred independently: {error}"
            );
        }
    }

    fn schedule_share_probe<T: NodeTransport>(&mut self, service: &ControllerService<T>) {
        let now = Instant::now();
        if self.share_in_flight.is_some() || now < self.next_share_probe {
            return;
        }
        let operation_id = self.operation_id();
        let tag = self.tag(service, None, 0, operation_id, WorkKind::ShareHealth, None);
        let config = service.config.clone();
        let transport = Arc::clone(&service.transport);
        if self.share_pool.try_spawn(move || {
            let ready = storage_health_with_transport(&config, transport.as_ref());
            WorkerCompletion {
                tag,
                received_at: Instant::now(),
                result: WorkerResult::ShareHealth(ready),
            }
        }) {
            self.share_in_flight = Some(operation_id);
        }
    }

    fn schedule_job_storage_measurement<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
    ) -> bool {
        if self.storage_usage_pool.pending > 0 {
            return false;
        }
        let state_root = service.storage.root().to_path_buf();
        let shared_root = service.config.shared_root.clone();
        let share_uuid = service.config.share_uuid.clone();
        let operation_id = self.operation_id();
        let tag = self.tag(service, None, 0, operation_id, WorkKind::StorageUsage, None);
        let worker_tag = tag.clone();
        self.storage_usage_pool.try_spawn(move || {
            let result = Id128::parse(&share_uuid)
                .map_err(|error| error.to_string())
                .and_then(|namespace| {
                    ReadOnlyJobStore::open(&state_root)
                        .and_then(|store| store.measure_job_storage_usage(&shared_root, namespace))
                        .map_err(|error| error.to_string())
                });
            WorkerCompletion {
                tag: worker_tag,
                received_at: Instant::now(),
                result: WorkerResult::StorageUsage(result),
            }
        })
    }

    fn take_job_storage_measurement(&mut self) -> Option<Result<u64, String>> {
        self.storage_usage_result.take()
    }

    fn accelerate_pending_queue_probes<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
        jobs: &[JobRecord],
        now: Instant,
    ) {
        let mut pending_targets = HashMap::<String, Option<HashSet<String>>>::new();
        for job in jobs.iter().filter(|job| job.state == JobState::Pending) {
            let targets = pending_targets
                .entry(job.spec.queue.to_string())
                .or_insert_with(|| Some(HashSet::new()));
            match (&mut *targets, job.spec.node.as_ref()) {
                (Some(targets), Some(node_id)) => {
                    targets.insert(node_id.to_string());
                }
                (Some(_), None) => *targets = None,
                (None, _) => {}
            }
        }
        for (queue_name, targets) in pending_targets {
            let Some(queue) = service.config.queue_for_dispatch(&queue_name) else {
                continue;
            };
            for node_id in queue.nodes {
                if targets
                    .as_ref()
                    .is_some_and(|targets| !targets.contains(&node_id))
                {
                    continue;
                }
                let Some(runtime) = self.nodes.get_mut(&node_id) else {
                    continue;
                };
                if runtime.probe_failures > 0
                    || runtime.status_fresh(now)
                    || runtime.in_flight.is_some()
                    || runtime.pending_start.is_some()
                    || service.node_is_maintenance_scoped(&node_id)
                {
                    continue;
                }
                runtime.next_probe_at = now;
            }
        }
    }

    fn schedule_probes<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
    ) -> Result<(), ControllerError> {
        let now = Instant::now();
        let deferred_unreachable_nodes = service
            .maintenance_scope
            .as_ref()
            .map(|scope| {
                scope
                    .deferred_unreachable_nodes()
                    .iter()
                    .map(NodeId::as_str)
                    .collect::<HashSet<_>>()
            })
            .unwrap_or_default();
        let ids = service.config.nodes.keys().cloned().collect::<Vec<_>>();
        if ids.is_empty() {
            return Ok(());
        }
        let cursor = self.node_cursor % ids.len();
        for offset in 0..ids.len() {
            let id = &ids[(cursor + offset) % ids.len()];
            if deferred_unreachable_nodes.contains(id.as_str()) {
                continue;
            }
            let Some(config) = service.config.nodes.get(id) else {
                continue;
            };
            if config.transport == Transport::Storage {
                continue;
            }
            let Some(runtime) = self.nodes.get(id) else {
                continue;
            };
            if runtime.in_flight.is_some() || runtime.pending_start.is_some() {
                continue;
            }
            if service.node_is_maintenance_scoped(id)
                && runtime.status_fresh(now)
                && runtime
                    .status
                    .as_ref()
                    .is_some_and(|status| !status.occupied)
            {
                continue;
            }
            let health_due = runtime.health_probe_due(now);
            let health_only = health_due && runtime.status_fresh(now);
            if !health_only && now < runtime.next_probe_at {
                continue;
            }
            let already_fenced = runtime.fenced && service.fenced_nodes.contains(id);
            let check_endpoint_first =
                runtime.probe_failures > 0 || service.node_is_maintenance_scoped(id);
            let generation = runtime.generation;
            let node_id = NodeId::new(id.clone()).expect("validated node ID");
            let expected_execution = service.storage.node_execution_to_reconcile(&node_id)?;
            let node_config = config.clone();
            let transport = Arc::clone(&service.transport);
            let operation_id = self.operation_id();
            let tag = self.tag(
                service,
                Some(id.clone()),
                generation,
                operation_id,
                if health_only {
                    WorkKind::Health
                } else {
                    WorkKind::Probe
                },
                None,
            );
            let worker_tag = tag.clone();
            if self.node_probe_pool.try_spawn(move || {
                let mut endpoint_reachable = if check_endpoint_first {
                    transport.endpoint_reachable(&node_config, Duration::from_millis(350))
                } else {
                    None
                };
                let mut host_reachable = match endpoint_reachable {
                    Some(true) => Some(true),
                    Some(false) => {
                        transport.host_reachable(&node_config, Duration::from_millis(750))
                    }
                    None => None,
                };
                let confirmed_host_down =
                    endpoint_reachable == Some(false) && host_reachable == Some(false);
                let (fence_error, fence_agent_responding) = if confirmed_host_down {
                    (
                        Some("registered SSH endpoint is not reachable".into()),
                        false,
                    )
                } else if already_fenced {
                    (None, false)
                } else {
                    match transport.call(
                        &node_id,
                        &node_config,
                        Operation::Fence {
                            controller: worker_tag.epoch,
                        },
                    ) {
                        Ok(ResponseBody::Ack) => (None, true),
                        Ok(_) => (Some("fence returned an unexpected response".into()), true),
                        Err(TransportError::Remote(error)) => (Some(error.to_string()), true),
                        Err(error) => (Some(error.to_string()), false),
                    }
                };
                if fence_error.is_some() && endpoint_reachable.is_none() {
                    endpoint_reachable =
                        transport.endpoint_reachable(&node_config, Duration::from_millis(350));
                    host_reachable = match endpoint_reachable {
                        Some(true) => Some(true),
                        Some(false) => {
                            transport.host_reachable(&node_config, Duration::from_millis(750))
                        }
                        None => None,
                    };
                }
                let (status, health, health_agent_responding) =
                    if fence_error.is_none() && worker_tag.kind == WorkKind::Health {
                        match transport.call(&node_id, &node_config, Operation::Health) {
                            Ok(response) => (None, Some(Ok(response)), true),
                            Err(TransportError::Remote(error)) => {
                                (None, Some(Err(error.to_string())), true)
                            }
                            Err(error) => (None, Some(Err(error.to_string())), false),
                        }
                    } else if fence_error.is_none() {
                        let status = Some(
                            match transport.call(&node_id, &node_config, Operation::Status) {
                                Err(TransportError::Remote(ProtocolError::NotFound)) => {
                                    match expected_execution {
                                        Some(job) => match job.start_token {
                                            Some(token) => match transport.call(
                                                &node_id,
                                                &node_config,
                                                Operation::RecoverJob {
                                                    controller: worker_tag.epoch,
                                                    start_token: token,
                                                    job_id: job.id,
                                                },
                                            ) {
                                                Ok(ResponseBody::Execution(status)) => {
                                                    Ok(ResponseBody::Execution(status))
                                                }
                                                Ok(_) => Err(ProbeError::MissingExecution {
                                                    job_id: job.id,
                                                    detail: "unexpected recovery response".into(),
                                                }),
                                                Err(error) => Err(ProbeError::MissingExecution {
                                                    job_id: job.id,
                                                    detail: error.to_string(),
                                                }),
                                            },
                                            None => Err(ProbeError::MissingExecution {
                                                job_id: job.id,
                                                detail: "controller has no execution token".into(),
                                            }),
                                        },
                                        None => Err(ProbeError::NotFound),
                                    }
                                }
                                Err(TransportError::Remote(error)) => Err(ProbeError::Failed {
                                    detail: error.to_string(),
                                    agent_responded: true,
                                }),
                                Err(error) => Err(ProbeError::Failed {
                                    detail: error.to_string(),
                                    agent_responded: false,
                                }),
                                Ok(response) => Ok(response),
                            },
                        );
                        (status, None, false)
                    } else {
                        (None, None, false)
                    };
                let status_responded = status.as_ref().is_some_and(|status| {
                    matches!(
                        status,
                        Ok(_)
                            | Err(ProbeError::NotFound)
                            | Err(ProbeError::MissingExecution { .. })
                            | Err(ProbeError::Failed {
                                agent_responded: true,
                                ..
                            })
                    )
                });
                let health_responded = health_agent_responding;
                let agent_responding =
                    fence_agent_responding || status_responded || health_responded;
                if agent_responding {
                    host_reachable = Some(true);
                } else if endpoint_reachable.is_none() {
                    endpoint_reachable =
                        transport.endpoint_reachable(&node_config, Duration::from_millis(350));
                    host_reachable = match endpoint_reachable {
                        Some(true) => Some(true),
                        Some(false) => {
                            transport.host_reachable(&node_config, Duration::from_millis(750))
                        }
                        None => None,
                    };
                }
                WorkerCompletion {
                    tag: worker_tag,
                    received_at: Instant::now(),
                    result: WorkerResult::Probe(ProbeResult {
                        fence_error,
                        host_reachable,
                        agent_responding,
                        status,
                        health,
                    }),
                }
            }) {
                self.nodes
                    .get_mut(id)
                    .expect("node runtime exists")
                    .in_flight = Some(InFlightNodeOperation {
                    id: operation_id,
                    kind: if health_only {
                        WorkKind::Health
                    } else {
                        WorkKind::Probe
                    },
                });
            }
        }
        self.node_cursor = (cursor + 1) % ids.len();
        Ok(())
    }

    fn request_node_probe(&mut self, node_id: &NodeId, job_id: u64) -> bool {
        let Some(runtime) = self.nodes.get_mut(node_id.as_str()) else {
            return false;
        };
        if runtime.in_flight.is_some() {
            runtime.probe_after_inflight_for_job = Some(job_id);
        }
        runtime.next_probe_at = Instant::now();
        true
    }

    fn schedule_controls<T: NodeTransport>(
        &mut self,
        service: &mut ControllerService<T>,
        jobs: &[JobRecord],
    ) -> Result<(), ControllerError> {
        let now = Instant::now();
        let cancel_by_node = jobs
            .iter()
            .filter(|job| job.state == JobState::Cancelling)
            .filter_map(|job| {
                job.node
                    .as_ref()
                    .map(|node| (node.to_string(), job.clone()))
            })
            .collect::<HashMap<_, _>>();

        // Cancellation has priority over Start, including a reservation that
        // has not yet been sent to the agent.
        for (node_id, job) in &cancel_by_node {
            let Some(snapshot) = self.nodes.get(node_id) else {
                continue;
            };
            if snapshot.in_flight.is_none()
                && snapshot
                    .pending_start
                    .as_ref()
                    .is_some_and(|start| start.id == job.id)
            {
                service.storage.finish_job(
                    job.id,
                    JobState::Cancelled,
                    Some(130),
                    Some("cancelled before Start was sent to the node".into()),
                )?;
                if let Some(runtime) = self.nodes.get_mut(node_id) {
                    runtime.pending_start = None;
                    runtime.generation = runtime.generation.wrapping_add(1);
                    runtime.status = None;
                    runtime.next_probe_at = now;
                }
                continue;
            }
            if snapshot.in_flight.is_some() || !snapshot.fenced || now < snapshot.next_control_at {
                continue;
            }
            let (Some(start_token), Some(node_config)) = (
                job.start_token,
                service.config.nodes.get(node_id.as_str()).cloned(),
            ) else {
                continue;
            };
            let Ok(node) = NodeId::new(node_id.clone()) else {
                continue;
            };
            let generation = snapshot.generation.wrapping_add(1);
            let operation_id = self.operation_id();
            let tag = self.tag(
                service,
                Some(node_id.clone()),
                generation,
                operation_id,
                WorkKind::Cancel,
                Some(job.id),
            );
            let worker_tag = tag.clone();
            let transport = Arc::clone(&service.transport);
            let operation = Operation::CancelJob {
                controller: service.epoch,
                start_token,
                job_id: job.id,
                force: job.cancel_force,
            };
            if self.control_pool.try_spawn(move || WorkerCompletion {
                received_at: Instant::now(),
                tag: worker_tag,
                result: WorkerResult::Control(transport.call(&node, &node_config, operation)),
            }) && let Some(runtime) = self.nodes.get_mut(node_id)
            {
                runtime.generation = generation;
                runtime.status = None;
                runtime.in_flight = Some(InFlightNodeOperation {
                    id: operation_id,
                    kind: WorkKind::Cancel,
                });
            }
        }

        let node_ids = self.nodes.keys().cloned().collect::<Vec<_>>();
        for node_id in node_ids {
            if cancel_by_node.contains_key(&node_id) {
                continue;
            }
            let Some(snapshot) = self.nodes.get(&node_id) else {
                continue;
            };
            let Some(pending) = snapshot.pending_start.clone() else {
                continue;
            };
            if snapshot.in_flight.is_some_and(|operation| {
                matches!(operation.kind, WorkKind::Start | WorkKind::Cancel)
            }) || !snapshot.fenced
                || now < snapshot.next_control_at
            {
                continue;
            }
            let Some(current) = service.storage.get_job(pending.id)? else {
                if let Some(runtime) = self.nodes.get_mut(&node_id) {
                    runtime.pending_start = None;
                    runtime.status = None;
                }
                continue;
            };
            if current.state == JobState::Cancelling {
                service.storage.finish_job(
                    current.id,
                    JobState::Cancelled,
                    Some(130),
                    Some("cancelled before Start was sent to the node".into()),
                )?;
                if let Some(runtime) = self.nodes.get_mut(&node_id) {
                    runtime.pending_start = None;
                    runtime.status = None;
                    runtime.next_probe_at = now;
                }
                continue;
            }
            if current.state != JobState::Starting {
                if let Some(runtime) = self.nodes.get_mut(&node_id) {
                    runtime.pending_start = None;
                    runtime.status = None;
                    runtime.next_probe_at = now;
                }
                continue;
            }
            let (Some(start_token), Some(node_config)) = (
                current.start_token,
                service.config.nodes.get(node_id.as_str()).cloned(),
            ) else {
                continue;
            };
            let Ok(node) = NodeId::new(node_id.clone()) else {
                continue;
            };
            let generation = snapshot.generation.wrapping_add(1);
            let operation_id = self.operation_id();
            let tag = self.tag(
                service,
                Some(node_id.clone()),
                generation,
                operation_id,
                WorkKind::Start,
                Some(current.id),
            );
            let worker_tag = tag.clone();
            let transport = Arc::clone(&service.transport);
            let staged_snapshot = current
                .spec
                .snapshot
                .as_ref()
                .map(|snapshot| {
                    fs::read(service.storage.snapshot_path(snapshot))
                        .map_err(|error| format!("cannot read local job snapshot: {error}"))
                        .map(|bytes| {
                            (
                                JobSnapshotUpload {
                                    job_id: current.id,
                                    snapshot: snapshot.clone(),
                                },
                                bytes,
                            )
                        })
                })
                .transpose();
            let staged_snapshot = match staged_snapshot {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    if let Some(runtime) = self.nodes.get_mut(&node_id) {
                        runtime.next_control_at = now + retry_delay(1);
                    }
                    service
                        .storage
                        .set_waiting_reason(current.id, Some(error.clone()))?;
                    eprintln!("macluster: job {} Start is deferred: {error}", current.id);
                    continue;
                }
            };
            let (inline_snapshot_hex, staged_snapshot) = match staged_snapshot {
                Some((upload, bytes)) if bytes.len() <= MAX_INLINE_JOB_SNAPSHOT_BYTES => {
                    if upload.snapshot.size_bytes != bytes.len() as u64
                        || macluster_protocol::framing::sha256_hex(&bytes)
                            .ok()
                            .as_deref()
                            != Some(upload.snapshot.sha256.as_str())
                    {
                        let error =
                            "local job snapshot does not match its recorded digest".to_owned();
                        if let Some(runtime) = self.nodes.get_mut(&node_id) {
                            runtime.next_control_at = now + retry_delay(1);
                        }
                        service
                            .storage
                            .set_waiting_reason(current.id, Some(error.clone()))?;
                        eprintln!("macluster: job {} Start is deferred: {error}", current.id);
                        continue;
                    }
                    (Some(hex_encode(&bytes)), None)
                }
                other => (None, other),
            };
            let operation = Operation::StartJob {
                controller: service.epoch,
                start_token,
                job_id: current.id,
                spec: current.spec.clone(),
                inline_snapshot_hex,
            };
            let controller = service.epoch;
            let worker_node = node_config.clone();
            if self.control_pool.try_spawn(move || {
                let result = WorkerResult::Control((|| {
                    if let Some((upload, bytes)) = staged_snapshot {
                        stage_job_snapshot_with_transport(
                            transport.as_ref(),
                            &node,
                            &worker_node,
                            controller,
                            upload,
                            &bytes,
                        )
                        .map_err(TransportError::Io)?;
                    }
                    transport.call(&node, &worker_node, operation)
                })());
                WorkerCompletion {
                    received_at: Instant::now(),
                    tag: worker_tag,
                    result,
                }
            }) && let Some(runtime) = self.nodes.get_mut(&node_id)
            {
                runtime.pending_start = None;
                runtime.generation = generation;
                runtime.status = None;
                runtime.in_flight = Some(InFlightNodeOperation {
                    id: operation_id,
                    kind: WorkKind::Start,
                });
            }
        }
        Ok(())
    }

    fn schedule_snapshots<T: NodeTransport>(
        &mut self,
        service: &ControllerService<T>,
        jobs: &[JobRecord],
        queues: &[String],
    ) {
        let now = Instant::now();
        if !self.share_ready(now) || queues.is_empty() {
            return;
        }
        let mut pending_by_queue: HashMap<&str, Vec<&JobRecord>> = HashMap::new();
        for job in jobs
            .iter()
            .filter(|job| job.state == JobState::Pending && job.snapshot_sync_pending)
        {
            pending_by_queue
                .entry(job.spec.queue.as_str())
                .or_default()
                .push(job);
        }
        for queue_jobs in pending_by_queue.values_mut() {
            queue_jobs.sort_by_key(|job| job.id);
        }
        let cursor = self.queue_cursor % queues.len();
        let mut candidates = Vec::new();
        let max_depth = pending_by_queue.values().map(Vec::len).max().unwrap_or(0);
        for depth in 0..max_depth {
            for offset in 0..queues.len() {
                let queue = queues[(cursor + offset) % queues.len()].as_str();
                if let Some(job) = pending_by_queue.get(queue).and_then(|list| list.get(depth)) {
                    candidates.push(*job);
                }
            }
        }
        for head in candidates {
            if self.snapshot_in_flight.len() >= SNAPSHOT_WORKERS {
                break;
            }
            if self.snapshot_in_flight.contains_key(&head.id)
                || self
                    .snapshot_retry
                    .get(&head.id)
                    .is_some_and(|retry| now < retry.retry_at)
            {
                continue;
            }
            let job_id = head.id;
            let operation_id = self.operation_id();
            let tag = self.tag(
                service,
                None,
                0,
                operation_id,
                WorkKind::PublishSnapshot,
                Some(job_id),
            );
            let local_storage = service
                .config
                .nodes
                .get(service.config.storage_server.as_str())
                .is_some_and(|node| node.transport == Transport::Local);
            let spawned = if local_storage {
                let Some(snapshot) = head.spec.snapshot.clone() else {
                    continue;
                };
                let source = service.storage.snapshot_path(&snapshot);
                let job_dir = head
                    .spec
                    .shared_job_dir(&service.config.shared_root, job_id);
                self.snapshot_pool.try_spawn(move || {
                    let result = publish_local_snapshot_direct(&source, &job_dir, &snapshot);
                    WorkerCompletion {
                        tag,
                        received_at: Instant::now(),
                        result: WorkerResult::PublishSnapshot(result),
                    }
                })
            } else {
                let prepared = service
                    .storage
                    .get_job(job_id)
                    .map_err(|error| error.to_string())
                    .and_then(|record| {
                        record.ok_or_else(|| {
                            format!("job {job_id} disappeared before snapshot upload")
                        })
                    })
                    .and_then(|record| {
                        let snapshot = record
                            .spec
                            .snapshot
                            .clone()
                            .ok_or_else(|| format!("job {job_id} has no snapshot"))?;
                        let bytes = fs::read(service.storage.snapshot_path(&snapshot))
                            .map_err(|error| format!("cannot read local snapshot: {error}"))?;
                        Ok((
                            SnapshotUpload {
                                job_id,
                                storage_namespace: record.spec.storage_namespace,
                                snapshot,
                            },
                            bytes,
                        ))
                    });
                match prepared {
                    Ok((upload, bytes)) => {
                        let config = service.config.clone();
                        let transport = Arc::clone(&service.transport);
                        let controller = service.epoch;
                        self.snapshot_pool.try_spawn(move || {
                            let result = publish_snapshot_with_transport(
                                &config,
                                transport.as_ref(),
                                controller,
                                upload,
                                &bytes,
                            );
                            WorkerCompletion {
                                tag,
                                received_at: Instant::now(),
                                result: WorkerResult::PublishSnapshot(result),
                            }
                        })
                    }
                    Err(error) => {
                        let attempts = self
                            .snapshot_retry
                            .get(&job_id)
                            .map_or(1, |retry| retry.attempts.saturating_add(1));
                        self.snapshot_retry.insert(
                            job_id,
                            SnapshotRetry {
                                attempts,
                                retry_at: Instant::now() + retry_delay(attempts),
                            },
                        );
                        eprintln!("macluster: snapshot upload for job {job_id} deferred: {error}");
                        continue;
                    }
                }
            };
            if spawned {
                self.snapshot_in_flight.insert(job_id, operation_id);
            }
        }
    }

    fn dispatch<T: NodeTransport>(
        &mut self,
        service: &mut ControllerService<T>,
        mut jobs: Vec<JobRecord>,
        queues: &[String],
    ) -> Result<(), ControllerError> {
        service.refresh_reset_barrier_policy()?;
        if let Some(reason) = dispatch_pause_reason(
            self.share_ready(Instant::now()),
            self.nfs_cleanup_journal_blocked,
            service.dispatch_allowed(),
            queues.is_empty(),
        ) {
            for index in pending_queue_heads(&jobs).into_values() {
                if let Some(job) = jobs.get(index) {
                    service
                        .storage
                        .set_waiting_reason(job.id, Some(reason.to_owned()))?;
                }
            }
            return Ok(());
        }
        let now = Instant::now();
        let mut availability = self.availability(service, now);
        if let Some(scope @ MaintenanceScope::NamedShare(id)) = &service.maintenance_scope {
            let reason = format!("waiting for maintenance of shared storage '{id}'");
            for job in &jobs {
                if job.state == JobState::Pending
                    && service.share_maintenance_blocks_job(scope, &job.spec)
                    && job.waiting_reason.as_deref() != Some(reason.as_str())
                {
                    service
                        .storage
                        .set_waiting_reason(job.id, Some(reason.clone()))?;
                }
            }
            jobs.retain(|job| {
                job.state != JobState::Pending
                    || !service.share_maintenance_blocks_job(scope, &job.spec)
            });
        }
        let mut pending_heads = pending_queue_heads(&jobs);
        let cursor = self.queue_cursor % queues.len();
        for offset in 0..queues.len() {
            let queue_name = &queues[(cursor + offset) % queues.len()];
            let Some(queue_config) = service.config.queue_for_dispatch(queue_name) else {
                continue;
            };
            let queue = macluster_protocol::identifiers::QueueName::new(queue_name.clone())
                .expect("validated config queue ID");
            let Some(head_index) = pending_heads.get(queue_name).copied() else {
                continue;
            };
            let Some(head) = jobs.get(head_index).cloned() else {
                continue;
            };
            let waiting_reason = if let Some(pinned) = head
                .spec
                .node
                .as_ref()
                .filter(|node| !service.config.is_compute_node(node.as_str()))
            {
                Some(format!(
                    "job is pinned to node '{}', which does not have the compute role; cancel it with mkill and resubmit on a compute node",
                    pinned
                ))
            } else if let Some(reason) =
                crate::agent_build_waiting_reason(&head, &queue_config, &availability)
            {
                Some(reason)
            } else if let Some(reason) =
                crate::namespace_waiting_reason(&head, &queue_config, &availability)
            {
                Some(reason)
            } else if let Some(removed_share) = head
                .spec
                .required_shares
                .as_deref()
                .unwrap_or_default()
                .iter()
                .find(|share| !service.config.shares.contains_key(*share))
            {
                Some(format!(
                    "required storage share '{removed_share}' is no longer configured; cancel the job with mkill and resubmit after choosing an active shared path"
                ))
            } else if let Some(reason) =
                crate::share_waiting_reason(&head, &queue_config, &availability)
            {
                Some(reason)
            } else if head.spec.mode == JobMode::Interactive {
                let compatible = queue_config.nodes.iter().any(|member| {
                    availability.iter().any(|node| {
                        node.id.as_str() == member
                            && node.online
                            && node.interactive_pty
                            && head
                                .spec
                                .node
                                .as_ref()
                                .is_none_or(|pinned| pinned == &node.id)
                    })
                });
                (!compatible).then(|| {
                        "waiting for an online node with interactive PTY support; cancel and resubmit with msub to trigger an Agent update if needed".to_owned()
                })
            } else {
                None
            };
            let updated = service
                .storage
                .set_waiting_reason(head.id, waiting_reason)?;
            jobs[head_index] = updated;
            while let Some(dispatch) = next_dispatch(&queue, &queue_config, &jobs, &availability) {
                let Some(dispatch_index) = jobs
                    .iter()
                    .position(|job| job.id == dispatch.job_id && job.state == JobState::Pending)
                else {
                    break;
                };
                let reserved = match service
                    .storage
                    .reserve_job(dispatch.job_id, dispatch.node_id.clone())
                {
                    Ok(job) => job,
                    Err(SubmitError::NodeBusy(_)) => {
                        if let Some(node) = availability
                            .iter_mut()
                            .find(|node| node.id == dispatch.node_id)
                        {
                            node.occupied = true;
                        }
                        continue;
                    }
                    Err(SubmitError::InvalidTransition(_, _, _)) => {
                        jobs = service.storage.list_reconcile_jobs()?;
                        pending_heads = pending_queue_heads(&jobs);
                        break;
                    }
                    Err(error) => return Err(error.into()),
                };
                jobs[dispatch_index] = reserved.clone();
                if let Some(node) = availability
                    .iter_mut()
                    .find(|node| node.id == dispatch.node_id)
                {
                    node.occupied = true;
                }
                if let Some(runtime) = self.nodes.get_mut(dispatch.node_id.as_str()) {
                    runtime.generation = runtime.generation.wrapping_add(1);
                    runtime.status = None;
                    runtime.pending_start = Some(reserved);
                    runtime.next_probe_at = now;
                    service.idle_since.remove(dispatch.node_id.as_str());
                }
            }
        }
        self.queue_cursor = (cursor + 1) % queues.len();
        // A reservation is visible to the submitter immediately. Start the
        // remote runner in this same reconciliation pass so the next idle
        // wait cannot defer it to MAX_IDLE_RECONCILE_INTERVAL.
        self.schedule_controls(service, &jobs)?;
        Ok(())
    }

    fn availability<T: NodeTransport>(
        &self,
        service: &ControllerService<T>,
        now: Instant,
    ) -> Vec<NodeEligibility> {
        service
            .config
            .nodes
            .iter()
            .map(|(id, config)| {
                let runtime = self.nodes.get(id);
                let status_fresh = runtime.is_some_and(|runtime| runtime.status_fresh(now));
                let status = runtime.and_then(|runtime| runtime.status.as_ref());
                let online = runtime.is_some_and(|runtime| runtime.fenced)
                    && status_fresh
                    && status.is_some_and(|status| status.online);
                let busy = !status_fresh
                    || status.is_none_or(|status| status.occupied)
                    || runtime.is_some_and(|runtime| {
                        runtime.in_flight.is_some_and(|operation| {
                            matches!(operation.kind, WorkKind::Start | WorkKind::Cancel)
                        }) || runtime.pending_start.is_some()
                    });
                let requires_health = config.transport == Transport::Local
                    || config.machine_uuid.is_some()
                    || config.execution_uid.is_some()
                    || !service.config.shares.is_empty();
                let health = runtime.and_then(|runtime| runtime.health.as_ref());
                let health_fresh = runtime.is_some_and(|runtime| runtime.health_fresh(now));
                let node_storage_ready = !requires_health
                    || (health_fresh && health.is_some_and(|health| health.job_storage_ready));
                let interactive_pty =
                    health_fresh && health.is_some_and(|health| health.interactive_pty);
                let namespaced_jobs =
                    health_fresh && health.is_some_and(|health| health.namespaced_jobs);
                let idle_since_unix_ms = if online && !busy {
                    service.idle_since.get(id).copied().unwrap_or(0)
                } else {
                    0
                };
                NodeEligibility {
                    id: NodeId::new(id.clone()).expect("validated node ID"),
                    logical_cpus: health.and_then(|health| health.logical_cpus),
                    idle_since_unix_ms,
                    connected: runtime.is_some_and(|runtime| !runtime.management_unavailable()),
                    online,
                    agent_current: health_fresh
                        && health.is_some_and(|health| health.agent_current),
                    storage_ready: self.share_ready(now)
                        && node_storage_ready
                        && !self.nfs_cleanup_journal_blocked,
                    ready_shares: health
                        .filter(|_| health_fresh)
                        .map(|health| health.ready_shares.clone())
                        .unwrap_or_default(),
                    configured_shares: service.config.shares.keys().cloned().collect(),
                    drain_requested: service.node_is_maintenance_scoped(id),
                    occupied: busy,
                    interactive_pty,
                    namespaced_jobs,
                }
            })
            .collect()
    }
}

pub(crate) fn run_forever<T: NodeTransport + 'static>(
    service: &mut ControllerService<T>,
    interval: Duration,
) -> Result<(), ControllerError> {
    run_forever_with_idle_maintenance(service, interval, || false, |_| Ok(false))
}

pub(crate) fn run_forever_with_idle_maintenance<T: NodeTransport + 'static>(
    service: &mut ControllerService<T>,
    interval: Duration,
    requested: impl FnMut() -> bool,
    apply: impl FnMut(&mut ControllerService<T>) -> Result<bool, ControllerError>,
) -> Result<(), ControllerError> {
    run_forever_with_shutdown(service, interval, || false, requested, apply)
}

pub(crate) fn run_forever_with_shutdown<T: NodeTransport + 'static>(
    service: &mut ControllerService<T>,
    interval: Duration,
    shutdown_requested: impl FnMut() -> bool,
    requested: impl FnMut() -> bool,
    apply: impl FnMut(&mut ControllerService<T>) -> Result<bool, ControllerError>,
) -> Result<(), ControllerError> {
    run_forever_with_control_inner(
        service,
        interval,
        None,
        shutdown_requested,
        requested,
        apply,
    )
}

pub(crate) fn run_forever_with_control<T: NodeTransport + 'static>(
    service: &mut ControllerService<T>,
    interval: Duration,
    listener: &mut crate::ControlListener<'_>,
    hello: ControllerHello,
    config_path: std::path::PathBuf,
    maintenance: crate::maintenance::MaintenanceCoordinator,
    shutdown_requested: impl FnMut() -> bool,
    requested: impl FnMut() -> bool,
    apply: impl FnMut(&mut ControllerService<T>) -> Result<bool, ControllerError>,
) -> Result<(), ControllerError> {
    let storage = Storage::open(service.storage.root())?;
    let api = crate::ControlApi::new_with_maintenance(
        service.config.clone(),
        storage,
        hello,
        config_path,
        maintenance,
    );
    run_forever_with_control_inner(
        service,
        interval,
        Some((listener, api)),
        shutdown_requested,
        requested,
        apply,
    )
}

fn run_forever_with_control_inner<T: NodeTransport + 'static>(
    service: &mut ControllerService<T>,
    interval: Duration,
    mut control: Option<(&mut crate::ControlListener<'_>, crate::ControlApi)>,
    mut shutdown_requested: impl FnMut() -> bool,
    mut requested: impl FnMut() -> bool,
    mut apply: impl FnMut(&mut ControllerService<T>) -> Result<bool, ControllerError>,
) -> Result<(), ControllerError> {
    let wake = match ControllerWake::bind(service.storage.root()) {
        Ok(wake) => Some(wake),
        Err(WakeError::PathTooLong(path)) => {
            eprintln!(
                "macluster: controller wake path is too long ({}); continuing with periodic reconciliation",
                path.display()
            );
            None
        }
        Err(error) => return Err(error.into()),
    };
    let (signal, mut waiter) = RuntimeSignal::pair();
    let _wake_forwarder = wake
        .map(|wake| {
            WakeForwarder::start(wake, signal.clone(), service.storage.root().to_path_buf())
        })
        .transpose()?;
    if let Some((listener, _)) = control.as_mut() {
        listener.set_runtime_signal(signal.clone());
    }
    let mut runtime = RuntimeState::new_with_signal(
        service,
        interval.max(Duration::from_secs(1)),
        Some(signal.clone()),
    )?;
    let mut queue_names = service.config.queues.keys().cloned().collect::<Vec<_>>();
    let mut next_maintenance_attempt = Instant::now();
    let mut next_job_storage_sweep = Instant::now();
    let mut next_smb_cleanup_retry = Instant::now();
    let mut next_legacy_smb_discovery = Instant::now();
    if let Some((_, api)) = control.as_mut() {
        service.set_maintenance_scope(api.maintenance_scope());
    }

    loop {
        if shutdown_requested() {
            let drain_deadline = Instant::now() + Duration::from_secs(9);
            while runtime.pending_work() > 0 && Instant::now() < drain_deadline {
                runtime.poll_workers(service)?;
                if runtime.pending_work() > 0 {
                    waiter.wait_until(Instant::now() + Duration::from_millis(25));
                }
            }
            eprintln!(
                "macluster: controller is shutting down; durable jobs remain available for recovery"
            );
            return Ok(());
        }
        let reset_policy = service.refresh_reset_barrier_policy()?;
        let maintenance_active = service.refresh_maintenance_barrier()?;
        if Instant::now() >= next_smb_cleanup_retry
            && !maintenance_active
            && global_smb_cleanup_worker_required()
        {
            start_global_smb_cleanup_retry();
        }
        if Instant::now() >= next_smb_cleanup_retry {
            next_smb_cleanup_retry = Instant::now() + SMB_CLEANUP_RETRY_INTERVAL;
        }
        if Instant::now() >= next_legacy_smb_discovery && !maintenance_active {
            start_legacy_smb_discovery();
            next_legacy_smb_discovery = Instant::now() + LEGACY_SMB_DISCOVERY_INTERVAL;
        }
        runtime.poll_workers(service)?;
        if let Some(measurement) = runtime.take_job_storage_measurement()
            && reset_policy.is_none()
            && !maintenance_active
        {
            match measurement {
                Ok(bytes) if bytes > JOB_STORAGE_LIMIT_BYTES => enforce_job_storage_limit(service),
                Ok(_) => {}
                Err(error) => {
                    eprintln!("macluster: could not measure managed job storage usage: {error}")
                }
            }
        }
        if let Some((_, api)) = control.as_mut() {
            let scope = api.maintenance_scope();
            service.set_maintenance_scope(scope.clone());
            if let Some(scope) = scope {
                let blockers = runtime.maintenance_blockers(service, &scope)?;
                api.refresh_maintenance_blockers(blockers);
            }
        }
        if let Some((listener, api)) = control.as_mut() {
            let lifecycle = if reset_policy.is_some() || maintenance_active {
                ControllerLifecycle::Paused
            } else if !service.dispatch_enabled
                || service.maintenance_recovery_blocked
                || api.maintenance_recovery_required()
            {
                ControllerLifecycle::RecoveryPending
            } else {
                ControllerLifecycle::Ready
            };
            api.set_lifecycle(lifecycle);
            api.expire_monitor_subscriptions(Instant::now());
            for _ in 0..16 {
                let Some(event) = listener.poll_event() else {
                    break;
                };
                match event {
                    crate::PendingControlEvent::Request(request) => {
                        let control_request = request.request().clone();
                        let result = if let Err(error) =
                            api.validate_generation(control_request.expected_generation)
                        {
                            Err(error)
                        } else if let macluster_protocol::control::ControlCommand::ReconcileNode {
                            node_id,
                            job_id,
                        } = control_request.command.clone()
                        {
                            Ok(macluster_protocol::control::ControlPayload::ReconciliationRequested {
                                accepted: runtime.request_node_probe(&node_id, job_id),
                            })
                        } else if let macluster_protocol::control::ControlCommand::FanControl {
                            node_id,
                            policy,
                        } = control_request.command.clone()
                        {
                            if policy.is_some_and(|requested| {
                                requested != macluster_protocol::types::FanPolicy::System
                            }) && (maintenance_active || reset_policy.is_some())
                            {
                                Err(crate::control::maintenance_error(
                                    "fan policy changes are paused during controller maintenance",
                                ))
                            } else {
                                let config = service.config.clone();
                                let transport = Arc::clone(&service.transport);
                                let hidden_nodes = hidden_fan_nodes(
                                    &config,
                                    service.storage.root(),
                                );
                                let responder = request.responder();
                                if runtime.fan_control_pool.try_spawn(move || {
                                    let result = dispatch_fan_control(
                                        &config,
                                        &transport,
                                        node_id,
                                        policy,
                                        hidden_nodes,
                                    );
                                    if let Err(error) = responder.respond(result)
                                        && !matches!(
                                            error,
                                            crate::IpcError::ClientDisconnected
                                        )
                                    {
                                        eprintln!(
                                            "macluster: could not respond to fan-control request: {error}"
                                        );
                                    }
                                }) {
                                    // Remote fan operations can wait on SSH for
                                    // many seconds. Keep the controller's IPC
                                    // loop free for status, maintenance, and job
                                    // submissions while they run.
                                    continue;
                                }
                                Err(macluster_protocol::control::ControlError {
                                    code: macluster_protocol::control::ControlErrorCode::Busy,
                                    message: "fan-control worker capacity is busy; retry shortly"
                                        .into(),
                                })
                            }
                        } else if let macluster_protocol::control::ControlCommand::CompleteMaintenance {
                            ticket,
                            candidate_config_digest,
                            candidate_journal_digest,
                        } = control_request.command.clone()
                        {
                            let scope = api.maintenance_scope();
                            let drain_ready = if let Some(scope) = scope.as_ref() {
                                let blockers = runtime.maintenance_blockers(service, scope)?;
                                api.refresh_maintenance_blockers(blockers.clone());
                                blockers.is_empty()
                            } else {
                                false
                            };
                            if !drain_ready {
                                Err(crate::control::maintenance_error(
                                    "maintenance still has active jobs, output sync, or in-flight node operations",
                                ))
                            } else {
                                match api.prepare_maintenance_completion(
                                    &ticket,
                                    &candidate_config_digest,
                                    &candidate_journal_digest,
                                ) {
                                    Ok((next_config, next_config_toml, scope)) => {
                                        let old_digest = runtime.digest.clone();
                                        match service.reload_quiescent_config(
                                            next_config.clone(),
                                            &scope,
                                        ) {
                                            Ok(()) => {
                                                service.set_config_toml_snapshot(next_config_toml);
                                                runtime.apply_config_reload(
                                                    service,
                                                    old_digest,
                                                    &scope,
                                                );
                                                match api.finish_maintenance_completion(
                                                    &ticket,
                                                    next_config,
                                                ) {
                                                    Ok(()) => {
                                                        service.set_maintenance_recovery_blocked(false);
                                                        queue_names = service
                                                            .config
                                                            .queues
                                                            .keys()
                                                            .cloned()
                                                            .collect();
                                                        service.set_maintenance_scope(
                                                            api.maintenance_scope(),
                                                        );
                                                        if let Err(error) =
                                                            listener.set_hello(api.hello().clone())
                                                        {
                                                            eprintln!(
                                                                "macluster: could not publish new controller generation: {error}"
                                                            );
                                                        }
                                                        Ok(macluster_protocol::control::ControlPayload::Maintenance(None))
                                                    }
                                                    Err(error) => Err(error),
                                                }
                                            }
                                            Err(error) => Err(crate::control::maintenance_error(
                                                error.to_string(),
                                            )),
                                        }
                                    }
                                    Err(error) => Err(error),
                                }
                            }
                        } else {
                            api.handle(request.client_session(), control_request)
                        };
                        if let Err(error) = request.respond(result)
                            && !matches!(error, crate::IpcError::ClientDisconnected)
                        {
                            eprintln!(
                                "macluster: could not respond to local controller request: {error}"
                            );
                        }
                        service.set_maintenance_scope(api.maintenance_scope());
                    }
                    crate::PendingControlEvent::Disconnected(session) => api.disconnect(session),
                }
            }
        }
        let now = Instant::now();
        if now >= next_job_storage_sweep {
            let shared_storage_ready = runtime.share_ready(now);
            if should_measure_job_storage(
                reset_policy.is_some(),
                maintenance_active,
                shared_storage_ready,
                now,
                next_job_storage_sweep,
            ) {
                next_job_storage_sweep = now + JOB_STORAGE_SWEEP_INTERVAL;
                let _ = runtime.schedule_job_storage_measurement(service);
            } else if reset_policy.is_none() && !maintenance_active && !shared_storage_ready {
                // A missing or disconnected shared root is expected during
                // setup and recovery. Recheck after share health can retry.
                next_job_storage_sweep = now + SHARE_HEALTH_RETRY;
            }
        }
        let address_maintenance = reset_policy.is_none() && !maintenance_active && requested();
        if address_maintenance {
            let all_jobs = service.storage.list_active_jobs()?;
            if all_jobs.iter().all(|job| {
                !matches!(
                    job.state,
                    JobState::Starting | JobState::Running | JobState::Cancelling
                )
            }) {
                let quiescent = runtime.node_probe_pool.pending == 0
                    && runtime.control_pool.pending == 0
                    && runtime.share_pool.pending == 0
                    && runtime.snapshot_pool.pending == 0;
                if quiescent && Instant::now() >= next_maintenance_attempt {
                    if apply(service)? {
                        runtime = RuntimeState::new_with_signal(
                            service,
                            interval.max(Duration::from_secs(1)),
                            Some(signal.clone()),
                        )?;
                        queue_names = service.config.queues.keys().cloned().collect();
                    }
                    next_maintenance_attempt = Instant::now() + Duration::from_secs(30);
                }
                waiter.wait_until(runtime.next_deadline(Instant::now()));
                continue;
            }
        }
        runtime.schedule_share_probe(service);
        let jobs = service.storage.list_reconcile_jobs()?;
        runtime.schedule_controls(service, &jobs)?;
        if !reset_policy.is_some_and(|policy| policy.discard_terminal_sync) {
            runtime.schedule_snapshots(service, &jobs, &queue_names);
        }
        if !address_maintenance {
            runtime.accelerate_pending_queue_probes(service, &jobs, Instant::now());
            runtime.dispatch(service, jobs, &queue_names)?;
        }
        runtime.schedule_probes(service)?;
        if let Some(policy) = reset_policy {
            let all_jobs = service.storage.list_active_jobs()?;
            if reset_drain_complete(&all_jobs, policy) {
                eprintln!("macluster: reset barrier drained active work; controller is exiting");
                return Ok(());
            }
        }
        if maintenance_active {
            let all_jobs = service.storage.list_active_jobs()?;
            if maintenance_drain_complete(&all_jobs) {
                eprintln!("macluster: node maintenance drained active work; controller is exiting");
                return Ok(());
            }
        }
        waiter.wait_until(runtime.next_deadline(Instant::now()));
    }
}

fn dispatch_fan_control<T: NodeTransport>(
    config: &macluster_core::config::ClusterConfig,
    shared_transport: &Arc<T>,
    selected_node: Option<NodeId>,
    policy: Option<macluster_protocol::types::FanPolicy>,
    hidden_nodes: std::collections::HashSet<String>,
) -> Result<macluster_protocol::control::ControlPayload, macluster_protocol::control::ControlError>
{
    use macluster_protocol::{
        control::{ControlPayload, FanControlPayload, NodeFanControlResult},
        types::{Operation, ResponseBody},
    };

    let explicitly_selected = selected_node.is_some();
    let hidden_unreachable = if explicitly_selected {
        0
    } else {
        hidden_nodes
            .iter()
            .filter(|node_id| !config.is_login_node(node_id))
            .count()
    };
    let targets = if let Some(node_id) = selected_node {
        let node = config.nodes.get(node_id.as_str()).ok_or_else(|| {
            crate::control::invalid_request(format!("node '{node_id}' is not in the cluster"))
        })?;
        if !config.is_operational_node(node_id.as_str()) {
            return Err(crate::control::invalid_request(format!(
                "node '{node_id}' is a storage-only provider and does not expose macOS fan control"
            )));
        }
        vec![(node_id, node)]
    } else {
        if config.nodes.len() > 128 {
            return Err(crate::control::invalid_request(
                "cluster-wide fan control supports at most 128 nodes per request; target a node individually",
            ));
        }
        config
            .nodes
            .iter()
            .filter(|(_, node)| node.transport != macluster_core::config::Transport::Storage)
            .filter(|(id, _)| !hidden_nodes.contains(*id))
            .filter_map(|(id, node)| NodeId::new(id.clone()).ok().map(|id| (id, node)))
            .collect::<Vec<_>>()
    };
    if targets.is_empty() {
        return Ok(ControlPayload::FanControl(FanControlPayload::Detailed {
            nodes: Vec::new(),
            hidden_unreachable,
        }));
    }

    let targets = std::sync::Arc::new(targets);
    let hidden_nodes = std::sync::Arc::new(hidden_nodes);
    let next_target = std::sync::atomic::AtomicUsize::new(0);
    let transport = std::sync::Arc::clone(shared_transport);
    let results = std::thread::scope(|scope| {
        let (sender, receiver) = std::sync::mpsc::channel();
        for _ in 0..targets.len().min(FAN_CONTROL_NODE_WORKERS) {
            let sender = sender.clone();
            let transport = std::sync::Arc::clone(&transport);
            let targets = std::sync::Arc::clone(&targets);
            let hidden_nodes = std::sync::Arc::clone(&hidden_nodes);
            let next_target = &next_target;
            scope.spawn(move || {
                loop {
                    let index = next_target.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((node_id, node)) = targets.get(index) else {
                        break;
                    };
                    let node_id = node_id.clone();
                    let operation = match policy {
                        Some(policy) => Operation::SetFanPolicy { policy },
                        None => Operation::QueryFanPolicy,
                    };
                    let operation_result = if hidden_nodes.contains(node_id.as_str()) {
                        Err(TransportError::Io("node is offline".into()))
                    } else if node.transport == macluster_core::config::Transport::Ssh
                        && transport.endpoint_reachable(node, FAN_CONTROL_ENDPOINT_TIMEOUT)
                            == Some(false)
                    {
                        Err(TransportError::Io(
                            "registered SSH endpoint is not reachable".into(),
                        ))
                    } else {
                        transport.call(&node_id, node, operation)
                    };
                    let result = match operation_result {
                        Ok(ResponseBody::FanControl(status)) => NodeFanControlResult {
                            node_id,
                            status: Some(status),
                            error: None,
                        },
                        Ok(_) => NodeFanControlResult {
                            node_id,
                            status: None,
                            error: Some(
                                "node agent returned an unexpected fan-control response".into(),
                            ),
                        },
                        Err(error) => NodeFanControlResult {
                            node_id,
                            status: None,
                            error: Some(error.to_string()),
                        },
                    };
                    let _ = sender.send(result);
                }
            });
        }
        drop(sender);
        receiver.into_iter().collect::<Vec<_>>()
    });
    let mut results = results;
    results.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    Ok(ControlPayload::FanControl(FanControlPayload::Detailed {
        nodes: results,
        hidden_unreachable,
    }))
}

fn hidden_fan_nodes(
    config: &macluster_core::config::ClusterConfig,
    state_dir: &std::path::Path,
) -> std::collections::HashSet<String> {
    let Ok(records) = crate::liveness::read(state_dir, &config.share_uuid) else {
        return std::collections::HashSet::new();
    };
    let now = now_ms();
    config
        .nodes
        .iter()
        .filter(|(_, node)| node.transport != macluster_core::config::Transport::Storage)
        .filter(|(node_id, _)| !config.is_login_node(node_id))
        .filter_map(|(node_id, node)| {
            let identity = node.machine_uuid.as_deref().unwrap_or(node.host.as_str());
            let recently_reachable = records.get(node_id).is_some_and(|record| {
                record.identity_key.eq_ignore_ascii_case(identity)
                    && record.was_recently_reachable(identity, now)
            });
            (!recently_reachable).then(|| node_id.clone())
        })
        .collect()
}

struct WakeForwarder {
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    state_dir: std::path::PathBuf,
}

impl WakeForwarder {
    fn start(
        wake: ControllerWake,
        signal: RuntimeSignal,
        state_dir: std::path::PathBuf,
    ) -> io::Result<Self> {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("macluster-wake-forwarder".into())
            .spawn(move || {
                while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    match wake.wait(Duration::from_secs(60)) {
                        Ok(true) => signal.notify(),
                        Ok(false) => {}
                        Err(error) => {
                            eprintln!("macluster: controller wake listener failed: {error}");
                            signal.notify();
                            return;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
            state_dir,
        })
    }
}

impl Drop for WakeForwarder {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = notify_controller(&self.state_dir);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn reset_drain_complete(jobs: &[JobRecord], policy: ResetBarrierPolicy) -> bool {
    jobs.iter().all(|job| {
        !matches!(
            job.state,
            JobState::Starting | JobState::Running | JobState::Cancelling
        ) && (policy.discard_terminal_sync || !job.snapshot_sync_pending)
    })
}

fn maintenance_drain_complete(jobs: &[JobRecord]) -> bool {
    jobs.iter().all(|job| {
        !matches!(
            job.state,
            JobState::Starting | JobState::Running | JobState::Cancelling
        ) && !(job.snapshot_sync_pending && job.state != JobState::Pending)
            && !job.log_sync_pending
    })
}

fn enforce_job_storage_limit<T: NodeTransport>(service: &ControllerService<T>) {
    let namespace = match Id128::parse(&service.config.share_uuid) {
        Ok(namespace) => namespace,
        Err(error) => {
            eprintln!(
                "macluster: could not enforce the 1 GiB job log limit because the storage namespace is invalid: {error}"
            );
            return;
        }
    };
    match service.storage.enforce_job_storage_limit(
        &service.config.shared_root,
        namespace,
        JOB_STORAGE_LIMIT_BYTES,
    ) {
        Ok(report) => {
            if !report.pruned_job_ids.is_empty() {
                eprintln!(
                    "macluster: removed {} oldest terminal job log record(s); managed job storage is now {:.2} GiB",
                    report.pruned_job_ids.len(),
                    report.bytes_after as f64 / (1024.0 * 1024.0 * 1024.0)
                );
            }
            if report.over_limit_bytes > 0 {
                eprintln!(
                    "macluster: managed job storage remains {:.2} GiB, above the 1 GiB limit; active, unsynchronized, or otherwise non-prunable data is retained",
                    report.bytes_after as f64 / (1024.0 * 1024.0 * 1024.0)
                );
            }
        }
        Err(error) => eprintln!("macluster: could not enforce the 1 GiB job log limit: {error}"),
    }
}

fn retry_delay(failures: u8) -> Duration {
    let seconds = 1_u64
        .checked_shl(u32::from(failures.saturating_sub(1).min(5)))
        .unwrap_or(30)
        .min(30);
    Duration::from_secs(seconds)
}

fn start_global_smb_cleanup_retry() {
    let Some(claim) = claim_background_worker(&SMB_CLEANUP_RETRY_ACTIVE) else {
        return;
    };
    let Ok(executable) = crate::canonical_current_exe() else {
        return;
    };
    let _ = thread::Builder::new()
        .name("macluster-smb-cleanup".into())
        .spawn(move || {
            use std::os::unix::process::CommandExt as _;
            let _claim = claim;
            let _ = std::process::Command::new(executable)
                .arg0("macluster")
                .args(["internal", "smb-cleanup", "retry"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        });
}

fn start_legacy_smb_discovery() {
    let Some(claim) = claim_background_worker(&LEGACY_SMB_DISCOVERY_ACTIVE) else {
        return;
    };
    let Ok(executable) = crate::canonical_current_exe() else {
        return;
    };
    let _ = thread::Builder::new()
        .name("macluster-smb-discover-legacy".into())
        .spawn(move || {
            use std::os::unix::process::CommandExt as _;
            let _claim = claim;
            let _ = std::process::Command::new(executable)
                .arg0("macluster")
                .args(["internal", "smb-discover-legacy"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        });
}

struct BackgroundWorkerClaim<'a> {
    active: &'a AtomicBool,
}

impl Drop for BackgroundWorkerClaim<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

fn claim_background_worker(active: &AtomicBool) -> Option<BackgroundWorkerClaim<'_>> {
    active
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
        .then_some(BackgroundWorkerClaim { active })
}

fn global_smb_cleanup_worker_required() -> bool {
    let Ok(path) = GlobalSmbCredentialCleanup::default_path() else {
        return false;
    };
    let Ok(state) = GlobalSmbCredentialCleanup::load(&path) else {
        return false;
    };
    smb_cleanup_worker_required(&state, now_ms())
}

fn smb_cleanup_worker_required(state: &GlobalSmbCredentialCleanup, now_unix_ms: u64) -> bool {
    state.has_due_cleanup(now_unix_ms) || !state.masters.is_empty()
}

fn remove_acknowledged_nfs_cleanup(
    state_dir: &std::path::Path,
    acknowledged: &NfsCleanupAck,
) -> io::Result<()> {
    if acknowledged.clients.is_empty()
        && acknowledged.markers.is_empty()
        && acknowledged.exports.is_empty()
        && acknowledged.credentials.is_empty()
    {
        return Ok(());
    }
    let mut state = DeferredShareCleanupState::load_from_dir(state_dir)?;
    for entry in &acknowledged.clients {
        state.remove_client_cleanup_exact(entry);
    }
    for entry in &acknowledged.markers {
        state.remove_marker_cleanup_exact(entry);
    }
    for entry in &acknowledged.exports {
        state.remove_export_cleanup_exact(entry);
    }
    for entry in &acknowledged.credentials {
        state.remove_credential_cleanup_exact(entry);
    }
    state.save_to_dir(state_dir)
}

fn node_result_is_current(
    tag: &WorkTag,
    epoch: ControllerEpoch,
    config_digest: &str,
    generation: u64,
    now: Instant,
) -> bool {
    let max_age = match tag.kind {
        WorkKind::ReconcileNfs | WorkKind::ReconcileSmb => MAX_NFS_RECONCILE_RESULT_AGE,
        _ => MAX_WORK_RESULT_AGE,
    };
    tag.epoch == epoch
        && tag.config_digest == config_digest
        && tag.generation == generation
        && now.saturating_duration_since(tag.started_at) <= max_age
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn should_measure_job_storage(
    reset_pending: bool,
    maintenance_active: bool,
    shared_storage_ready: bool,
    now: Instant,
    next_sweep: Instant,
) -> bool {
    !reset_pending && !maintenance_active && shared_storage_ready && now >= next_sweep
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        IDLE_NODE_PROBE_INTERVAL, InFlightNodeOperation, NFS_RECONCILE_LOG_INTERVAL,
        NODE_HEALTH_RETRY, NODE_HEALTH_TTL, NODE_STALE_AGENT_RETRY, NODE_STATUS_TTL,
        NodeHealthCache, NodeRuntime, NodeStatusCache, RuntimeState, WakeForwarder, WorkKind,
        WorkTag, WorkerCompletion, WorkerPool, WorkerResult, claim_background_worker,
        dispatch_pause_reason, health_retry_delay, maintenance_drain_complete,
        node_probe_retry_delay, node_result_is_current, now_ms, pending_queue_heads, probe_delay,
        publish_snapshot_with_transport, reset_drain_complete, retry_delay, run_forever,
        should_measure_job_storage, smb_cleanup_worker_required, stage_job_snapshot_with_transport,
        storage_health_with_transport,
    };
    use crate::events::RuntimeSignal;
    use crate::transport::TransportError;
    use macluster_core::config::ClusterConfig;
    use macluster_core::maintenance::ResetBarrierPolicy;
    use macluster_core::nfs_reconcile::{
        DEFERRED_SHARE_CLEANUP_FILE, DeferredShareCleanupState, DeferredShareClientCleanup,
        DeferredShareExportCleanup, DeferredShareMarkerCleanup, DeferredSmbCredentialCleanup,
        client_cleanup_key, export_cleanup_key, marker_cleanup_key,
    };
    use macluster_core::scheduler::next_dispatch;
    use macluster_core::smb_credential_cleanup::GlobalSmbCredentialCleanup;
    use macluster_protocol::control::MaintenanceScope;
    use macluster_protocol::{
        control::{
            CONTROL_PROTOCOL_VERSION, ClientHello, ControlCommand, ControlPayload, ControlRequest,
            ControlResponse, ControllerHello, ControllerLifecycle, FanControlPayload,
            HelloResponse,
        },
        identifiers::{ControllerUuid, Id128, NodeId, QueueName, RequestId},
        types::{
            ControllerEpoch, FanControlStatus, FanPolicy, JobMode, JobRecord, JobSnapshotUpload,
            JobSpec, JobState, Operation, ProtocolError, ResponseBody, SnapshotRef, SnapshotUpload,
        },
    };
    use std::{
        os::unix::net::UnixStream,
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    struct SlowFanTransport {
        started: Arc<AtomicUsize>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    #[test]
    fn smb_cleanup_worker_runs_only_for_due_nodes_or_masters() {
        let mut state = GlobalSmbCredentialCleanup::default();
        assert!(!smb_cleanup_worker_required(&state, 1_000));

        state.nodes.insert(
            "worker".into(),
            DeferredSmbCredentialCleanup {
                node_id: "worker".into(),
                machine_uuid: Some("machine".into()),
                node: macluster_core::config::NodeConfig {
                    host: "192.0.2.2".into(),
                    transport: macluster_core::config::Transport::Ssh,
                    remote_binary: "/usr/local/bin/macluster".into(),
                    ssh_user: Some("worker".into()),
                    ssh_port: Some(22),
                    ssh_identity_file: None,
                    remote_config: None,
                    machine_uuid: Some("machine".into()),
                    execution_uid: Some(501),
                },
                shares: Vec::new(),
                endpoints: Vec::new(),
                wait_for_unmount: true,
                attempts: 1,
                next_retry_unix_ms: 2_000,
                last_error_kind: None,
                last_error_summary: None,
            },
        );
        assert!(!smb_cleanup_worker_required(&state, 1_000));
        assert!(smb_cleanup_worker_required(&state, 2_000));

        state.nodes.clear();
        state.remember_master(
            Id128::parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
                .map(
                    |cluster_uuid| macluster_protocol::smb_credential::SmbCredentialKey {
                        cluster_uuid,
                        server_id: NodeId::new("nas").unwrap(),
                        server_host: "192.0.2.20".into(),
                        account: "worker".into(),
                    },
                )
                .unwrap(),
        );
        assert!(smb_cleanup_worker_required(&state, 1_000));
    }

    #[test]
    fn background_cleanup_workers_cannot_overlap() {
        let active = std::sync::atomic::AtomicBool::new(false);

        let claim = claim_background_worker(&active).expect("first claim succeeds");
        assert!(claim_background_worker(&active).is_none());
        drop(claim);

        assert!(claim_background_worker(&active).is_some());
    }

    #[derive(Default)]
    struct StorageRelayTransport {
        operations: Mutex<Vec<Operation>>,
    }

    impl crate::transport::NodeTransport for StorageRelayTransport {
        fn call(
            &self,
            _node_id: &NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: Operation,
        ) -> Result<ResponseBody, crate::transport::TransportError> {
            self.operations.lock().unwrap().push(operation);
            Ok(ResponseBody::Ack)
        }
    }

    fn remote_storage_config() -> ClusterConfig {
        ClusterConfig::parse(
            r#"
[cluster]
name = "remote-storage"
default_queue = "workers"
shared_root = "/Users/Shared/macluster"
share_uuid = "00000000-0000-4000-8000-000000000001"
storage_server = "storage"
protocol_version = 1

[queues.workers]
nodes = ["worker"]
scheduler = "fifo"

[nodes.storage]
host = "192.0.2.1"
transport = "ssh"

[nodes.worker]
host = "192.0.2.2"
transport = "ssh"
"#,
        )
        .unwrap()
    }

    #[test]
    fn remote_storage_health_uses_the_storage_agent_operation() {
        let config = remote_storage_config();
        let transport = StorageRelayTransport::default();

        assert!(storage_health_with_transport(&config, &transport));
        assert!(matches!(
            transport.operations.lock().unwrap().as_slice(),
            [Operation::CheckStorage]
        ));
    }

    #[test]
    fn remote_snapshot_publication_uses_bounded_chunks() {
        let config = remote_storage_config();
        let transport = StorageRelayTransport::default();
        let bytes = vec![b'x'; macluster_protocol::types::SNAPSHOT_UPLOAD_CHUNK_BYTES + 7];
        let upload = SnapshotUpload {
            job_id: 19,
            storage_namespace: None,
            snapshot: SnapshotRef {
                sha256: "a".repeat(64),
                size_bytes: bytes.len() as u64,
            },
        };
        let controller = ControllerEpoch {
            controller_uuid: ControllerUuid(Id128::random()),
            epoch: 3,
        };

        publish_snapshot_with_transport(&config, &transport, controller, upload, &bytes).unwrap();

        let operations = transport.operations.lock().unwrap();
        assert!(matches!(
            operations.first(),
            Some(Operation::BeginSnapshot { .. })
        ));
        let chunks = operations
            .iter()
            .filter_map(|operation| match operation {
                Operation::WriteSnapshotChunk {
                    offset, data_hex, ..
                } => Some((*offset, data_hex.len() / 2)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            chunks,
            [
                (0, macluster_protocol::types::SNAPSHOT_UPLOAD_CHUNK_BYTES),
                (
                    macluster_protocol::types::SNAPSHOT_UPLOAD_CHUNK_BYTES as u64,
                    7
                )
            ]
        );
        assert!(matches!(
            operations.last(),
            Some(Operation::CommitSnapshot { .. })
        ));
    }

    #[test]
    fn compute_job_snapshot_is_staged_in_bounded_chunks_before_start() {
        let config = remote_storage_config();
        let transport = StorageRelayTransport::default();
        let bytes = vec![b'y'; macluster_protocol::types::SNAPSHOT_UPLOAD_CHUNK_BYTES + 5];
        let upload = JobSnapshotUpload {
            job_id: 20,
            snapshot: SnapshotRef {
                sha256: macluster_protocol::framing::sha256_hex(&bytes).unwrap(),
                size_bytes: bytes.len() as u64,
            },
        };
        let controller = ControllerEpoch {
            controller_uuid: ControllerUuid(Id128::random()),
            epoch: 4,
        };
        let worker = &config.nodes["worker"];

        stage_job_snapshot_with_transport(
            &transport,
            &NodeId::new("worker").unwrap(),
            worker,
            controller,
            upload,
            &bytes,
        )
        .unwrap();

        let operations = transport.operations.lock().unwrap();
        assert!(matches!(
            operations.first(),
            Some(Operation::BeginJobSnapshot { .. })
        ));
        let chunks = operations
            .iter()
            .filter_map(|operation| match operation {
                Operation::WriteJobSnapshotChunk {
                    offset, data_hex, ..
                } => Some((*offset, data_hex.len() / 2)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            chunks,
            [
                (0, macluster_protocol::types::SNAPSHOT_UPLOAD_CHUNK_BYTES),
                (
                    macluster_protocol::types::SNAPSHOT_UPLOAD_CHUNK_BYTES as u64,
                    5
                )
            ]
        );
        assert!(matches!(
            operations.last(),
            Some(Operation::CommitJobSnapshot { .. })
        ));
    }

    impl crate::transport::NodeTransport for SlowFanTransport {
        fn call(
            &self,
            _node_id: &NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: Operation,
        ) -> Result<ResponseBody, crate::transport::TransportError> {
            match operation {
                Operation::SetFanPolicy { policy } => {
                    self.started.fetch_add(1, Ordering::AcqRel);
                    let (released, wake) = &*self.release;
                    let guard = released.lock().unwrap();
                    let (guard, _) = wake
                        .wait_timeout_while(guard, Duration::from_secs(5), |value| !*value)
                        .unwrap();
                    if !*guard {
                        return Err(crate::transport::TransportError::Timeout);
                    }
                    Ok(ResponseBody::FanControl(FanControlStatus {
                        policy,
                        supported: true,
                        active: false,
                        average_temperature_deci_celsius: Some(390),
                        actual_rpm: None,
                        target_rpm: None,
                        message: Some("test fan policy armed".into()),
                    }))
                }
                _ => Err(crate::transport::TransportError::Timeout),
            }
        }
    }

    struct OfflineEndpointFanTransport {
        calls: Arc<AtomicUsize>,
    }

    impl crate::transport::NodeTransport for OfflineEndpointFanTransport {
        fn call(
            &self,
            _node_id: &NodeId,
            _node: &macluster_core::config::NodeConfig,
            _operation: Operation,
        ) -> Result<ResponseBody, crate::transport::TransportError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Err(crate::transport::TransportError::Timeout)
        }

        fn endpoint_reachable(
            &self,
            _node: &macluster_core::config::NodeConfig,
            _timeout: Duration,
        ) -> Option<bool> {
            Some(false)
        }
    }

    fn control_round_trip(
        binding: &macluster_core::service::ServiceBinding,
        command: ControlCommand,
        timeout: Duration,
    ) -> Result<ControlPayload, String> {
        use macluster_protocol::framing::{read_frame, write_frame};

        let mut stream = UnixStream::connect(binding.endpoint_path()).map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .map_err(|e| e.to_string())?;
        write_frame(
            &mut stream,
            &ClientHello {
                protocol_version: CONTROL_PROTOCOL_VERSION,
                binding_digest: binding.binding_digest().to_owned(),
                namespace: binding.namespace().to_owned(),
                uid: binding.uid(),
                build_id: "runtime-test".into(),
                capabilities: vec!["status.v1".into(), "fan-control.v1".into()],
            },
        )
        .map_err(|e| e.to_string())?;
        let hello: HelloResponse = read_frame(&mut stream)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "controller closed before hello".to_owned())?;
        let HelloResponse::Accepted(hello) = hello else {
            return Err("controller rejected test hello".into());
        };
        let request_id = RequestId(Id128::random());
        write_frame(
            &mut stream,
            &ControlRequest {
                request_id,
                expected_generation: Some(hello.config_generation),
                command,
            },
        )
        .map_err(|e| e.to_string())?;
        let response: ControlResponse = read_frame(&mut stream)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "controller closed before response".to_owned())?;
        if response.request_id != request_id {
            return Err("controller response request ID did not match".into());
        }
        response.result.map_err(|error| error.message)
    }

    struct IsolatedNodeTransport;

    struct NfsReconcileTransport {
        operations: Arc<Mutex<Vec<Operation>>>,
        fail: bool,
    }

    impl crate::transport::NodeTransport for NfsReconcileTransport {
        fn call(
            &self,
            _node_id: &NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: Operation,
        ) -> Result<ResponseBody, crate::transport::TransportError> {
            self.operations.lock().unwrap().push(operation);
            if self.fail {
                Err(crate::transport::TransportError::Timeout)
            } else {
                Ok(ResponseBody::Ack)
            }
        }
    }

    #[test]
    fn dispatch_pause_reason_identifies_the_first_global_blocker() {
        assert_eq!(
            dispatch_pause_reason(false, false, true, false),
            Some("waiting for a fresh shared-storage health check; controller dispatch is paused")
        );
        assert_eq!(
            dispatch_pause_reason(true, true, true, false),
            Some("waiting for the NFS cleanup journal; controller dispatch is paused")
        );
        assert_eq!(
            dispatch_pause_reason(true, false, false, false),
            Some("controller maintenance is draining; this job remains queued")
        );
        assert_eq!(
            dispatch_pause_reason(true, false, true, true),
            Some("no queue is configured; this job remains queued")
        );
        assert_eq!(dispatch_pause_reason(true, false, true, false), None);
    }

    #[test]
    fn healthy_share_sample_bridges_an_overlapping_refresh_probe() {
        let now = Instant::now();
        let within_grace = super::SHARE_HEALTH_TTL + Duration::from_secs(2);
        let past_grace =
            super::SHARE_HEALTH_TTL + super::SHARE_HEALTH_REFRESH_GRACE + Duration::from_secs(1);
        assert!(super::share_health_sample_usable(
            Some((true, now - within_grace)),
            true,
            now,
        ));
        assert!(!super::share_health_sample_usable(
            Some((true, now - within_grace)),
            false,
            now,
        ));
        assert!(!super::share_health_sample_usable(
            Some((false, now)),
            true,
            now,
        ));
        assert!(!super::share_health_sample_usable(
            Some((true, now - past_grace)),
            true,
            now,
        ));
    }

    #[test]
    fn job_storage_scan_requires_fresh_shared_storage_health() {
        let now = Instant::now();
        assert!(!should_measure_job_storage(false, false, false, now, now));
        assert!(!should_measure_job_storage(true, false, true, now, now));
        assert!(!should_measure_job_storage(false, true, true, now, now));
        assert!(should_measure_job_storage(false, false, true, now, now));
        assert!(!should_measure_job_storage(
            false,
            false,
            true,
            now,
            now + Duration::from_secs(1)
        ));
    }

    #[test]
    fn idle_node_probes_are_slower_while_busy_nodes_keep_the_configured_interval() {
        let interval = Duration::from_secs(2);
        assert_eq!(probe_delay(interval, true), interval);
        assert_eq!(probe_delay(interval, false), IDLE_NODE_PROBE_INTERVAL);
        assert_eq!(IDLE_NODE_PROBE_INTERVAL, Duration::from_secs(5));
        assert_eq!(NODE_STATUS_TTL, Duration::from_secs(15));
    }

    #[test]
    fn pending_queue_heads_keep_the_oldest_fifo_job_per_queue() {
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-pending-heads-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let first = submit_dispatch_test_job(&storage, &shared_root, None);
        let second = submit_dispatch_test_job(&storage, &shared_root, None);

        let ordered_jobs = [second, first.clone()];
        let heads = pending_queue_heads(&ordered_jobs);
        assert_eq!(ordered_jobs[heads["mini01"]].id, first.id);
        drop(storage);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pending_jobs_expedite_only_stale_queue_nodes_without_overriding_backoff() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-pending-probe-expedite-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let job = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let stale_at = now - Duration::from_secs(30);
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: stale_at,
        });
        worker.next_probe_at = now + Duration::from_secs(60);

        runtime.accelerate_pending_queue_probes(&service, std::slice::from_ref(&job), now);

        assert_eq!(runtime.nodes["worker"].next_probe_at, now);
        assert_ne!(runtime.nodes["login"].next_probe_at, now);

        let retry_at = now + Duration::from_secs(30);
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.probe_failures = 1;
        worker.next_probe_at = retry_at;
        runtime.accelerate_pending_queue_probes(&service, &[job], now);
        assert_eq!(runtime.nodes["worker"].next_probe_at, retry_at);

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn periodic_job_storage_measurement_is_single_flight_and_read_only() {
        use crate::ControllerService;
        use macluster_core::storage::{ReadOnlyJobStore, Storage};
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-runtime-storage-measure-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let namespace = Id128::parse(&config.share_uuid).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let managed = shared_root.join("jobs").join(namespace.to_string());
        fs::create_dir_all(&managed).unwrap();
        fs::write(managed.join("marker.log"), b"read only sample").unwrap();
        let database_before = fs::read(service.storage.root().join("controller.sqlite3")).unwrap();
        let expected = ReadOnlyJobStore::open(service.storage.root())
            .unwrap()
            .measure_job_storage_usage(&shared_root, namespace)
            .unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();

        assert!(runtime.schedule_job_storage_measurement(&service));
        assert!(!runtime.schedule_job_storage_measurement(&service));
        let deadline = Instant::now() + Duration::from_secs(2);
        let measured = loop {
            runtime.poll_workers(&mut service).unwrap();
            if let Some(result) = runtime.take_job_storage_measurement() {
                break result.unwrap();
            }
            assert!(Instant::now() < deadline, "storage scan did not complete");
            std::thread::sleep(Duration::from_millis(2));
        };

        assert_eq!(measured, expected);
        assert_eq!(
            fs::read(service.storage.root().join("controller.sqlite3")).unwrap(),
            database_before
        );
        assert_eq!(
            fs::read(managed.join("marker.log")).unwrap(),
            b"read only sample"
        );

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    struct ReceiptTransport(bool);
    impl crate::transport::NodeTransport for ReceiptTransport {
        fn call(
            &self,
            _: &NodeId,
            _: &macluster_core::config::NodeConfig,
            operation: macluster_protocol::types::Operation,
        ) -> Result<macluster_protocol::types::ResponseBody, crate::transport::TransportError>
        {
            use macluster_protocol::types::{
                ExecutionStatus, Operation, ProtocolError, ResponseBody, RuntimePhase,
            };
            match operation {
                Operation::Fence { .. } => Ok(ResponseBody::Ack),
                Operation::RecoverJob {
                    start_token,
                    job_id,
                    ..
                } if self.0 => Ok(ResponseBody::Execution(ExecutionStatus {
                    start_token,
                    job_id,
                    phase: RuntimePhase::Idle,
                    terminal_state: Some(JobState::NodeLost),
                    boot_id: "boot".into(),
                    runner_pid: None,
                    child_pid: None,
                    exit_code: None,
                    end_reason: Some("recovered durable receipt after agent-state loss".into()),
                    log_sync_pending: false,
                })),
                _ => Err(crate::transport::TransportError::Remote(
                    ProtocolError::NotFound,
                )),
            }
        }
    }

    #[test]
    fn runtime_recovers_receipts_and_keeps_unverifiable_missing_executions_reserved() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        for available in [true, false] {
            let root =
                std::env::temp_dir().join(format!("macluster-runtime-receipt-{}", Id128::random()));
            std::fs::create_dir_all(&root).unwrap();
            let config = login_and_worker_config(&root);
            let storage = Storage::open(root.join("controller")).unwrap();
            let job = submit_dispatch_test_job(&storage, &config.shared_root, None);
            storage
                .reserve_job(job.id, NodeId::new("worker").unwrap())
                .unwrap();
            storage.mark_running(job.id).unwrap();
            let mut service =
                ControllerService::new(config, storage, ReceiptTransport(available)).unwrap();
            let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
            runtime.schedule_probes(&service).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while runtime.nodes["worker"].status.is_none() {
                runtime.poll_workers(&mut service).unwrap();
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(2));
            }
            let record = service.storage.get_job(job.id).unwrap().unwrap();
            if available {
                assert_eq!(record.state, JobState::NodeLost);
                assert!(!runtime.nodes["worker"].status.as_ref().unwrap().occupied);
            } else {
                assert_eq!(record.state, JobState::Running);
                assert!(
                    record
                        .waiting_reason
                        .as_deref()
                        .unwrap()
                        .contains("receipt")
                );
                assert!(runtime.nodes["worker"].status.as_ref().unwrap().occupied);
            }
            drop(runtime);
            drop(service);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    impl crate::transport::NodeTransport for IsolatedNodeTransport {
        fn call(
            &self,
            node_id: &macluster_protocol::identifiers::NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: macluster_protocol::types::Operation,
        ) -> Result<macluster_protocol::types::ResponseBody, crate::transport::TransportError>
        {
            use macluster_protocol::types::{Operation, ProtocolError, ResponseBody};

            match operation {
                Operation::Fence { .. } => Ok(ResponseBody::Ack),
                Operation::Status => {
                    if node_id.as_str() == "node-z-slow" {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(crate::transport::TransportError::Remote(
                        ProtocolError::NotFound,
                    ))
                }
                _ => Err(crate::transport::TransportError::Protocol(
                    "unexpected test operation".into(),
                )),
            }
        }
    }

    struct StartCountingTransport(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl crate::transport::NodeTransport for StartCountingTransport {
        fn call(
            &self,
            _node_id: &macluster_protocol::identifiers::NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: macluster_protocol::types::Operation,
        ) -> Result<macluster_protocol::types::ResponseBody, crate::transport::TransportError>
        {
            use macluster_protocol::types::{Operation, ResponseBody, StartResult};

            match operation {
                Operation::StartJob { start_token, .. } => {
                    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(ResponseBody::Started(StartResult {
                        start_token,
                        accepted: true,
                        runner_pid: Some(7),
                    }))
                }
                Operation::CancelJob { .. } | Operation::Fence { .. } => Ok(ResponseBody::Ack),
                Operation::BeginJobSnapshot { .. }
                | Operation::WriteJobSnapshotChunk { .. }
                | Operation::CommitJobSnapshot { .. } => Ok(ResponseBody::Ack),
                Operation::Health => Ok(ResponseBody::Health(
                    macluster_protocol::types::NodeHealth {
                        machine_uuid: String::new(),
                        execution_uid: 0,
                        build_id: Some(macluster_protocol::BUILD_ID.to_owned()),
                        logical_cpus: None,
                        execution_digest: String::new(),
                        primary_share_ready: true,
                        shares: Default::default(),
                        features: vec![macluster_protocol::types::INTERACTIVE_PTY_FEATURE.into()],
                        ..Default::default()
                    },
                )),
                Operation::Status => Err(crate::transport::TransportError::Remote(
                    macluster_protocol::types::ProtocolError::NotFound,
                )),
                _ => Err(crate::transport::TransportError::Protocol(
                    "unexpected test operation".into(),
                )),
            }
        }
    }

    struct RecordingDispatchTransport {
        started_on: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        execution_digest: String,
    }

    impl crate::transport::NodeTransport for RecordingDispatchTransport {
        fn call(
            &self,
            node_id: &NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: macluster_protocol::types::Operation,
        ) -> Result<macluster_protocol::types::ResponseBody, crate::transport::TransportError>
        {
            use macluster_protocol::types::{
                NodeHealth, Operation, ProtocolError, ResponseBody, StartResult,
            };

            match operation {
                Operation::StartJob { start_token, .. } => {
                    self.started_on.lock().unwrap().push(node_id.to_string());
                    Ok(ResponseBody::Started(StartResult {
                        start_token,
                        accepted: true,
                        runner_pid: Some(7),
                    }))
                }
                Operation::CancelJob { .. } | Operation::Fence { .. } => Ok(ResponseBody::Ack),
                Operation::BeginJobSnapshot { .. }
                | Operation::WriteJobSnapshotChunk { .. }
                | Operation::CommitJobSnapshot { .. } => Ok(ResponseBody::Ack),
                Operation::Health => Ok(ResponseBody::Health(NodeHealth {
                    machine_uuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
                    execution_uid: 501,
                    build_id: Some(macluster_protocol::BUILD_ID.to_owned()),
                    logical_cpus: None,
                    execution_digest: self.execution_digest.clone(),
                    primary_share_ready: true,
                    shares: Default::default(),
                    features: vec![],
                    ..Default::default()
                })),
                Operation::Status => Err(crate::transport::TransportError::Remote(
                    ProtocolError::NotFound,
                )),
                _ => Err(crate::transport::TransportError::Protocol(
                    "unexpected dispatch test operation".into(),
                )),
            }
        }
    }

    struct SimulatedFleetTransport;

    impl crate::transport::NodeTransport for SimulatedFleetTransport {
        fn call(
            &self,
            node_id: &macluster_protocol::identifiers::NodeId,
            _node: &macluster_core::config::NodeConfig,
            operation: macluster_protocol::types::Operation,
        ) -> Result<macluster_protocol::types::ResponseBody, crate::transport::TransportError>
        {
            use macluster_protocol::types::{NodeHealth, Operation, ProtocolError, ResponseBody};
            use std::collections::BTreeMap;

            match operation {
                Operation::Fence { .. } => Ok(ResponseBody::Ack),
                Operation::Status => {
                    let index = node_id
                        .as_str()
                        .rsplit('-')
                        .next()
                        .and_then(|suffix| suffix.parse::<usize>().ok())
                        .unwrap();
                    match index % 4 {
                        0 => {
                            std::thread::sleep(Duration::from_millis(120));
                            Err(crate::transport::TransportError::Remote(
                                ProtocolError::NotFound,
                            ))
                        }
                        1 => Err(crate::transport::TransportError::Timeout),
                        _ => Err(crate::transport::TransportError::Remote(
                            ProtocolError::NotFound,
                        )),
                    }
                }
                Operation::Health => Ok(ResponseBody::Health(NodeHealth {
                    machine_uuid: String::new(),
                    execution_uid: 0,
                    build_id: Some(macluster_protocol::BUILD_ID.to_owned()),
                    logical_cpus: None,
                    execution_digest: String::new(),
                    primary_share_ready: true,
                    shares: BTreeMap::new(),
                    features: Vec::new(),
                    ..Default::default()
                })),
                _ => Err(crate::transport::TransportError::Protocol(
                    "unexpected test operation".into(),
                )),
            }
        }
    }

    fn simulated_fleet_config(
        root: &std::path::Path,
        node_count: usize,
    ) -> macluster_core::config::ClusterConfig {
        use macluster_core::config::ClusterConfig;
        use std::fs;

        let shared_root = root.join("shared");
        fs::create_dir_all(&shared_root).unwrap();
        let node_ids = (0..node_count)
            .map(|index| format!("node-{index:03}"))
            .collect::<Vec<_>>();
        let mut config_text = format!(
            r#"
[cluster]
name = "test"
default_queue = "mini01"
shared_root = "{}"
share_uuid = "00000000-0000-4000-8000-000000000001"
storage_server = "{}"
protocol_version = 1

[queues.mini01]
nodes = [{}]
scheduler = "fifo"
"#,
            shared_root.display(),
            node_ids[0],
            node_ids
                .iter()
                .map(|node| format!("\"{node}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for (index, node) in node_ids.iter().enumerate() {
            config_text.push_str(&format!(
                "\n[nodes.{node}]\nhost = \"192.0.2.{}\"\ntransport = \"ssh\"\n",
                index + 1
            ));
        }
        ClusterConfig::parse(&config_text).unwrap()
    }

    fn login_and_worker_config(root: &std::path::Path) -> macluster_core::config::ClusterConfig {
        use macluster_core::config::ClusterConfig;
        use std::fs;

        let shared_root = root.join("shared");
        fs::create_dir_all(&shared_root).unwrap();
        ClusterConfig::parse(&format!(
            "[cluster]\nname = \"test\"\ndefault_queue = \"mini01\"\nlogin_node = \"login\"\nshared_root = \"{}\"\nshare_uuid = \"00000000-0000-4000-8000-000000000001\"\nstorage_server = \"login\"\nprotocol_version = 1\n\n[queues.mini01]\nnodes = [\"login\", \"worker\"]\nscheduler = \"fifo\"\n\n[nodes.login]\nhost = \"192.0.2.1\"\ntransport = \"local\"\nmachine_uuid = \"01234567-89ab-cdef-0123-456789abcdef\"\nexecution_uid = 501\n\n[nodes.worker]\nhost = \"192.0.2.2\"\ntransport = \"ssh\"\n",
            shared_root.display()
        ))
        .unwrap()
    }

    fn nfs_reconcile_config_source(root: &std::path::Path) -> String {
        let shared_root = root.join("shared");
        std::fs::create_dir_all(&shared_root).unwrap();
        format!(
            "[cluster]\nname = \"test\"\ndefault_queue = \"mini01\"\nlogin_node = \"login\"\nshared_root = \"{}\"\nshare_uuid = \"00000000-0000-4000-8000-000000000001\"\nstorage_server = \"login\"\nprotocol_version = 1\n\n[queues.mini01]\nnodes = [\"login\", \"worker\"]\nscheduler = \"fifo\"\n\n[nodes.login]\nhost = \"192.0.2.1\"\ntransport = \"local\"\nmachine_uuid = \"01234567-89ab-cdef-0123-456789abcdef\"\nexecution_uid = 501\n\n[nodes.worker]\nhost = \"192.0.2.2\"\ntransport = \"ssh\"\nmachine_uuid = \"01234567-89ab-cdef-0123-456789abcdee\"\nexecution_uid = 501\n",
            shared_root.display()
        )
    }

    #[test]
    fn nfs_reconciliation_does_not_wait_for_smb_credentials() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-nfs-without-smb-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut config_toml = nfs_reconcile_config_source(&root);
        config_toml.push_str(
            "\n[nodes.nas-01]\nhost = \"192.0.2.10\"\ntransport = \"storage\"\n\n[shares.smb]\nprotocol = \"smb\"\nserver = \"nas-01\"\nsource_root = \"/data\"\nmount_root = \"/Volumes/data\"\nshare_uuid = \"00000000-0000-4000-8000-000000000010\"\nsmb_user = \"operator\"\n",
        );
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: false,
            job_storage_ready: false,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now,
        });

        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();
        assert!(runtime.nodes["worker"].nfs_reconcile_in_flight.is_some());
        let deadline = Instant::now() + Duration::from_secs(2);
        while runtime.nodes["worker"].nfs_reconcile_in_flight.is_some() {
            runtime.poll_workers(&mut service).unwrap();
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        let operations = operations.lock().unwrap();
        let Operation::ReconcileNfs { config_toml, .. } = &operations[0] else {
            panic!("expected NFS reconciliation");
        };
        assert!(
            config_toml.contains("[shares.smb]"),
            "NFS reconciliation must retain the complete config without consulting SMB credentials"
        );
        drop(operations);
        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn smb_reconciliation_has_an_independent_worker_budget() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-smb-worker-budget-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_toml = nfs_reconcile_config_source(&root);
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config.clone(),
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        runtime.nodes.get_mut("worker").unwrap().status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });

        let mut cleanup = DeferredShareCleanupState {
            version: 1,
            ..DeferredShareCleanupState::default()
        };
        cleanup.credential_entries.insert(
            "worker".into(),
            DeferredSmbCredentialCleanup {
                node_id: "worker".into(),
                machine_uuid: config.nodes["worker"].machine_uuid.clone(),
                node: config.nodes["worker"].clone(),
                shares: Vec::new(),
                endpoints: Vec::new(),
                wait_for_unmount: true,
                attempts: 0,
                next_retry_unix_ms: 0,
                last_error_kind: None,
                last_error_summary: None,
            },
        );
        cleanup.save_to_dir(service.storage.root()).unwrap();

        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let tag = WorkTag {
            epoch: service.epoch,
            config_digest: runtime.digest.clone(),
            node_id: None,
            generation: 0,
            operation_id: 0,
            kind: WorkKind::ReconcileNfs,
            job_id: None,
            started_at: now,
        };
        let fill_deadline = Instant::now() + Duration::from_secs(2);
        while runtime.nfs_reconcile_pool.pending < runtime.nfs_reconcile_pool.max_pending
            && Instant::now() < fill_deadline
        {
            let release = Arc::clone(&release);
            let tag = tag.clone();
            let spawned = runtime.nfs_reconcile_pool.try_spawn(move || {
                let (lock, ready) = &*release;
                let guard = lock.lock().unwrap();
                let _guard = ready.wait_while(guard, |released| !*released).unwrap();
                WorkerCompletion {
                    tag,
                    received_at: Instant::now(),
                    result: WorkerResult::ReconcileNfs {
                        result: Ok(()),
                        acknowledged: Default::default(),
                    },
                }
            });
            if !spawned {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(
            runtime.nfs_reconcile_pool.pending,
            runtime.nfs_reconcile_pool.max_pending
        );
        assert_eq!(
            runtime.nodes["worker"].smb_reconcile_in_flight, None,
            "SMB reconciliation must not already be scheduled"
        );

        runtime
            .schedule_smb_reconciliation(&service, "worker")
            .unwrap();
        let smb_scheduled = runtime.nodes["worker"].smb_reconcile_in_flight.is_some();

        {
            let (lock, ready) = &*release;
            *lock.lock().unwrap() = true;
            ready.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while runtime.nfs_reconcile_pool.pending > 0 {
            runtime.poll_workers(&mut service).unwrap();
            assert!(
                Instant::now() < deadline,
                "NFS worker saturation did not drain"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        assert!(
            smb_scheduled,
            "SMB credential cleanup must not wait for the NFS reconciliation worker budget"
        );
        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ready_agent_retries_unacknowledged_cleanup_and_only_clears_acknowledged_tombstones() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-nfs-reconcile-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_toml = nfs_reconcile_config_source(&root);
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);

        let client = DeferredShareClientCleanup {
            share_id: "old_data".into(),
            node_id: "worker".into(),
            source_root: "/srv/old_data".into(),
            mount_root: "/mnt/old_data".into(),
            server_host: "192.0.2.9".into(),
            share_uuid: "00000000-0000-4000-8000-000000000009".into(),
            machine_uuid: Some("01234567-89ab-cdef-0123-456789abcdee".into()),
            remove_source_alias: true,
        };
        let marker = DeferredShareMarkerCleanup {
            share_id: "old_data".into(),
            node_id: "worker".into(),
            source_root: "/srv/old_data".into(),
            share_uuid: "00000000-0000-4000-8000-000000000009".into(),
            machine_uuid: Some("01234567-89ab-cdef-0123-456789abcdee".into()),
            alias_target: Some("/mnt/old_data".into()),
        };
        let export = DeferredShareExportCleanup {
            share_id: "old_data".into(),
            node_id: "worker".into(),
            source_root: "/srv/old_data".into(),
            client_ip: "192.0.2.9".into(),
            client_node_id: "old-client".into(),
            share_uuid: "00000000-0000-4000-8000-000000000009".into(),
            machine_uuid: Some("01234567-89ab-cdef-0123-456789abcdee".into()),
        };
        let mut journal = DeferredShareCleanupState {
            version: 1,
            ..DeferredShareCleanupState::default()
        };
        journal.entries.insert(
            client_cleanup_key("old_data", "worker", &client.share_uuid),
            client,
        );
        journal.marker_entries.insert(
            marker_cleanup_key("old_data", "worker", &marker.share_uuid),
            marker,
        );
        journal.exports.insert(
            export_cleanup_key("old_data", "worker", "old-client", &export.share_uuid),
            export,
        );
        journal.save_to_dir(service.storage.root()).unwrap();

        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: true,
            job_storage_ready: true,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now,
        });

        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();
        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();
        assert!(runtime.nodes["worker"].nfs_reconcile_in_flight.is_some());

        let deadline = Instant::now() + Duration::from_secs(2);
        while runtime.nodes["worker"].health.is_some() {
            runtime.poll_workers(&mut service).unwrap();
            assert!(
                Instant::now() < deadline,
                "NFS reconciliation did not complete"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        let operations = operations.lock().unwrap();
        assert_eq!(operations.len(), 1, "reconciliation must be single-flight");
        let Operation::ReconcileNfs {
            config_toml,
            obsolete_mounts,
            obsolete_aliases,
            obsolete_markers,
            obsolete_exports,
            ..
        } = &operations[0]
        else {
            panic!("expected an NFS reconciliation operation")
        };
        assert!(config_toml.contains("name = \"test\""));
        assert_eq!(obsolete_mounts.len(), 1);
        assert_eq!(obsolete_mounts[0].source, "192.0.2.9:/srv/old_data");
        assert_eq!(obsolete_aliases.len(), 1);
        assert_eq!(obsolete_markers.len(), 1);
        assert_eq!(
            obsolete_markers[0].alias_target.as_deref(),
            Some("/mnt/old_data")
        );
        assert_eq!(obsolete_exports.len(), 1);
        assert_eq!(obsolete_exports[0].root, "/srv/old_data");
        assert_eq!(obsolete_exports[0].client_ip, "192.0.2.9");
        assert_eq!(obsolete_exports[0].node_id, "old-client");
        drop(operations);

        let remaining = DeferredShareCleanupState::load_from_dir(service.storage.root()).unwrap();
        assert!(remaining.entries.is_empty());
        assert!(remaining.marker_entries.is_empty());
        assert!(remaining.exports.is_empty());
        assert!(runtime.nodes["worker"].health.is_none());
        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn returning_node_with_stale_config_is_reconciled_without_a_cleanup_tombstone() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-stale-config-reconcile-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_toml = nfs_reconcile_config_source(&root);
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);

        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: false,
            job_storage_ready: false,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now,
        });

        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();
        assert!(
            runtime.nodes["worker"].nfs_reconcile_in_flight.is_some(),
            "a returning node with a stale config must receive the current config before it can become schedulable"
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while runtime.nodes["worker"].nfs_reconcile_in_flight.is_some() {
            runtime.poll_workers(&mut service).unwrap();
            assert!(
                Instant::now() < deadline,
                "config reconciliation did not complete"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        let operations = operations.lock().unwrap();
        assert_eq!(operations.len(), 1, "reconciliation must be single-flight");
        assert!(matches!(
            &operations[0],
            Operation::ReconcileNfs { config_toml, .. } if config_toml.contains("name = \"test\"")
        ));
        drop(operations);
        assert!(runtime.nodes["worker"].health.is_none());

        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scoped_maintenance_blocks_nfs_reconciliation_of_drained_node() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-nfs-maintenance-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_toml = nfs_reconcile_config_source(&root);
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);
        service.set_maintenance_scope(Some(MaintenanceScope::Nodes(vec![
            NodeId::new("worker").unwrap(),
        ])));

        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: false,
            job_storage_ready: false,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now,
        });

        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();

        assert!(runtime.nodes["worker"].in_flight.is_none());
        assert!(operations.lock().unwrap().is_empty());

        let login = runtime.nodes.get_mut("login").unwrap();
        login.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        login.health = Some(NodeHealthCache {
            valid: true,
            ready: true,
            job_storage_ready: true,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: Some(8),
            sampled_at: now,
            retry_at: now,
        });
        runtime
            .schedule_nfs_reconciliation(&service, "login")
            .unwrap();
        assert!(
            operations.lock().unwrap().is_empty(),
            "every config-writing reconciliation must pause during any maintenance scope"
        );

        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unrecoverable_cleanup_journal_blocks_dispatch_until_repaired() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-nfs-reconcile-corrupt-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_toml = nfs_reconcile_config_source(&root);
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);
        std::fs::write(
            service.storage.root().join(DEFERRED_SHARE_CLEANUP_FILE),
            b"not valid json",
        )
        .unwrap();

        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: true,
            job_storage_ready: true,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now,
        });
        runtime.share_ready = Some((true, now));

        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();

        assert!(runtime.nodes["worker"].health.as_ref().unwrap().ready);
        assert!(runtime.nodes["worker"].in_flight.is_none());
        assert!(operations.lock().unwrap().is_empty());
        assert!(
            !runtime
                .availability(&service, now)
                .iter()
                .find(|node| node.id.as_str() == "worker")
                .unwrap()
                .storage_ready,
            "an unreadable cleanup journal must not silently permit dispatch"
        );
        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pending_nfs_cleanup_keeps_a_node_unschedulable_during_retry_backoff() {
        use crate::ControllerService;
        use macluster_core::config::ClusterConfig;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!(
            "macluster-controller-nfs-reconcile-backoff-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_toml = nfs_reconcile_config_source(&root);
        let config = ClusterConfig::parse(&config_toml).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            NfsReconcileTransport {
                operations: Arc::clone(&operations),
                fail: false,
            },
        )
        .unwrap();
        service.set_config_toml_snapshot(config_toml);
        let cleanup = DeferredShareClientCleanup {
            share_id: "removed".into(),
            node_id: "worker".into(),
            source_root: "/srv/removed".into(),
            mount_root: "/mnt/removed".into(),
            server_host: "192.0.2.9".into(),
            share_uuid: "00000000-0000-4000-8000-000000000009".into(),
            machine_uuid: Some("01234567-89ab-cdef-0123-456789abcdee".into()),
            remove_source_alias: true,
        };
        let mut journal = DeferredShareCleanupState::default();
        journal.entries.insert(
            client_cleanup_key("removed", "worker", &cleanup.share_uuid),
            cleanup,
        );
        journal.save_to_dir(service.storage.root()).unwrap();

        let mut runtime = RuntimeState::new(&service, Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: true,
            job_storage_ready: true,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now,
        });
        worker.next_nfs_reconcile_at = now + Duration::from_secs(30);

        runtime
            .schedule_nfs_reconciliation(&service, "worker")
            .unwrap();

        assert!(!runtime.nodes["worker"].health.as_ref().unwrap().ready);
        assert!(runtime.nodes["worker"].in_flight.is_none());
        assert!(operations.lock().unwrap().is_empty());
        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn submit_dispatch_test_job(
        storage: &macluster_core::storage::Storage,
        shared_root: &std::path::Path,
        pinned_node: Option<&str>,
    ) -> JobRecord {
        let snapshot = storage.stage_snapshot(b"#!/bin/bash\ntrue\n").unwrap();
        let job = storage
            .submit_once(
                RequestId(Id128::random()),
                JobSpec {
                    storage_namespace: None,
                    required_shares: Some(Vec::new()),
                    queue: QueueName::new("mini01").unwrap(),
                    node: pinned_node.map(|node| NodeId::new(node).unwrap()),
                    name: "login exclusion".into(),
                    cwd: shared_root.display().to_string(),
                    stdout_path: shared_root.join("jobs/%j/out").display().to_string(),
                    stderr_path: shared_root.join("jobs/%j/err").display().to_string(),
                    walltime_secs: None,
                    env: Default::default(),
                    mode: JobMode::Batch,
                    snapshot: Some(snapshot),
                },
            )
            .unwrap();
        storage.publish_snapshot(job.id, shared_root).unwrap();
        job
    }

    fn submit_pending_snapshot_test_job(
        storage: &macluster_core::storage::Storage,
        shared_root: &std::path::Path,
        pinned_node: Option<&str>,
    ) -> JobRecord {
        let snapshot = storage.stage_snapshot(b"#!/bin/bash\ntrue\n").unwrap();
        storage
            .submit_once(
                RequestId(Id128::random()),
                JobSpec {
                    storage_namespace: None,
                    required_shares: Some(Vec::new()),
                    queue: QueueName::new("mini01").unwrap(),
                    node: pinned_node.map(|node| NodeId::new(node).unwrap()),
                    name: "pending interactive snapshot test".into(),
                    cwd: shared_root.display().to_string(),
                    stdout_path: shared_root.join("jobs/%j/out").display().to_string(),
                    stderr_path: shared_root.join("jobs/%j/err").display().to_string(),
                    walltime_secs: None,
                    env: Default::default(),
                    mode: JobMode::Interactive,
                    snapshot: Some(snapshot),
                },
            )
            .unwrap()
    }

    #[test]
    fn newly_dispatched_job_sends_start_before_due_node_probe() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, sync::atomic::Ordering};

        let root = std::env::temp_dir().join(format!(
            "macluster-dispatch-start-priority-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let starts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut service =
            ControllerService::new(config, storage, StartCountingTransport(starts.clone()))
                .unwrap();
        let job = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.share_ready = Some((true, now));
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.fenced = true;
        worker.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        worker.health = Some(NodeHealthCache {
            valid: true,
            ready: true,
            job_storage_ready: true,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: true,
            namespaced_jobs: true,
            logical_cpus: None,
            sampled_at: now,
            retry_at: now + NODE_HEALTH_TTL,
        });
        worker.next_probe_at = now;
        worker.next_control_at = now;

        let jobs = service.storage.list_reconcile_jobs().unwrap();
        runtime
            .dispatch(&mut service, jobs, &["mini01".into()])
            .unwrap();

        let reserved = service.storage.get_job(job.id).unwrap().unwrap();
        assert_eq!(reserved.state, JobState::Starting);
        assert!(runtime.nodes["worker"].pending_start.is_none());
        assert_eq!(
            runtime.nodes["worker"]
                .in_flight
                .as_ref()
                .map(|operation| operation.kind),
            Some(WorkKind::Start),
            "the controller must send Start in the dispatch pass, before a due probe can occupy the node"
        );

        runtime.schedule_probes(&service).unwrap();
        assert_eq!(
            runtime.nodes["worker"]
                .in_flight
                .as_ref()
                .map(|operation| operation.kind),
            Some(WorkKind::Start)
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        while starts.load(Ordering::SeqCst) == 0 {
            runtime.poll_workers(&mut service).unwrap();
            assert!(Instant::now() < deadline, "Start RPC was not sent promptly");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_dispatch_skips_an_unavailable_pinned_head_for_another_idle_node() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, sync::atomic::Ordering};

        let root = std::env::temp_dir().join(format!(
            "macluster-pinned-head-backfill-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 2);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let starts = Arc::new(AtomicUsize::new(0));
        let mut service =
            ControllerService::new(config, storage, StartCountingTransport(Arc::clone(&starts)))
                .unwrap();
        let pinned =
            submit_pending_snapshot_test_job(&service.storage, &shared_root, Some("node-000"));
        let available = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.share_ready = Some((true, now));
        for (id, state) in &mut runtime.nodes {
            state.fenced = true;
            state.status = Some(NodeStatusCache {
                online: id == "node-001",
                occupied: false,
                sampled_at: now,
            });
            state.health = Some(NodeHealthCache {
                valid: true,
                ready: true,
                job_storage_ready: true,
                ready_shares: BTreeSet::new(),
                agent_current: true,
                interactive_pty: true,
                namespaced_jobs: true,
                logical_cpus: Some(8),
                sampled_at: now,
                retry_at: now + NODE_HEALTH_TTL,
            });
        }

        let jobs = service.storage.list_reconcile_jobs().unwrap();
        runtime
            .dispatch(&mut service, jobs, &["mini01".into()])
            .unwrap();

        let pinned = service.storage.get_job(pinned.id).unwrap().unwrap();
        let available = service.storage.get_job(available.id).unwrap().unwrap();
        assert_eq!(pinned.state, JobState::Pending);
        assert_eq!(available.state, JobState::Starting);
        assert_eq!(available.node.unwrap().as_str(), "node-001");
        let deadline = Instant::now() + Duration::from_secs(1);
        while starts.load(Ordering::Acquire) == 0 {
            runtime.poll_workers(&mut service).unwrap();
            assert!(Instant::now() < deadline, "Start RPC was not sent promptly");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(starts.load(Ordering::Acquire), 1);

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn address_reload_preserves_pending_logs_and_rejects_active_tasks_or_topology_changes() {
        let root =
            std::env::temp_dir().join(format!("macluster-address-reload-{}", Id128::random()));
        let config = login_and_worker_config(&root);
        let storage = macluster_core::storage::Storage::open(root.join("state")).unwrap();
        let job = submit_dispatch_test_job(&storage, &config.shared_root, None);
        let mut service =
            crate::ControllerService::new(config.clone(), storage, IsolatedNodeTransport).unwrap();
        service
            .storage
            .reserve_job(job.id, NodeId::new("worker").unwrap())
            .unwrap();
        service.storage.mark_running(job.id).unwrap();
        let mut next = config.clone();
        next.nodes.get_mut("worker").unwrap().host = "192.0.2.3".into();
        assert!(service.apply_idle_address_config(next.clone()).is_err());
        service
            .storage
            .finish_job(job.id, JobState::Completed, Some(0), None)
            .unwrap();
        service.storage.set_log_sync_pending(job.id, true).unwrap();
        service.apply_idle_address_config(next.clone()).unwrap();
        assert_eq!(service.config.nodes["worker"].host, "192.0.2.3");
        let retained = service.storage.get_job(job.id).unwrap().unwrap();
        assert_eq!(retained.state, JobState::Completed);
        assert!(retained.log_sync_pending);
        next.shared_root = root.join("unrelated");
        assert!(service.apply_idle_address_config(next).is_err());
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn address_maintenance_waits_for_active_tasks_and_never_dispatches_queued_work() {
        let root =
            std::env::temp_dir().join(format!("macluster-address-idle-hook-{}", Id128::random()));
        let config = login_and_worker_config(&root);
        let state = root.join("state");
        let storage = macluster_core::storage::Storage::open(&state).unwrap();
        let active = submit_dispatch_test_job(&storage, &config.shared_root, None);
        let queued = submit_dispatch_test_job(&storage, &config.shared_root, None);
        storage
            .reserve_job(active.id, NodeId::new("worker").unwrap())
            .unwrap();
        storage.mark_running(active.id).unwrap();
        let mut service =
            crate::ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let finish = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let storage = macluster_core::storage::Storage::open(state).unwrap();
            storage
                .finish_job(active.id, JobState::Completed, Some(0), None)
                .unwrap();
            storage.set_log_sync_pending(active.id, true).unwrap();
        });
        let result = super::run_forever_with_idle_maintenance(
            &mut service,
            Duration::from_secs(1),
            || true,
            |service| {
                assert_eq!(
                    service.storage.get_job(active.id).unwrap().unwrap().state,
                    JobState::Completed
                );
                assert_eq!(
                    service.storage.get_job(queued.id).unwrap().unwrap().state,
                    JobState::Pending
                );
                Err(std::io::Error::other("address idle hook reached").into())
            },
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("address idle hook reached")
        );
        finish.join().unwrap();
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_shot_dispatch_skips_login_even_when_legacy_config_lists_it_first() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, sync::Mutex};

        let root = std::env::temp_dir().join(format!(
            "macluster-login-dispatch-once-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let digest = config.execution_digest().unwrap();
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let started_on = std::sync::Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            RecordingDispatchTransport {
                started_on: started_on.clone(),
                execution_digest: digest,
            },
        )
        .unwrap();
        let job = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let job = service.storage.get_job(job.id).unwrap().unwrap();

        service.tick_with_storage_health(true).unwrap();

        assert_eq!(*started_on.lock().unwrap(), vec!["worker"]);
        assert_eq!(
            service
                .storage
                .get_job(job.id)
                .unwrap()
                .unwrap()
                .node
                .unwrap()
                .as_str(),
            "worker"
        );
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_dispatch_skips_login_even_when_legacy_config_lists_it_first() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-login-dispatch-runtime-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let job = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.share_ready = Some((true, now));
        for id in service.config.nodes.keys() {
            let state = runtime.nodes.get_mut(id).unwrap();
            state.fenced = true;
            state.status = Some(NodeStatusCache {
                online: true,
                occupied: false,
                sampled_at: now,
            });
            state.health = Some(NodeHealthCache {
                valid: true,
                ready: true,
                job_storage_ready: true,
                ready_shares: BTreeSet::new(),
                agent_current: true,
                interactive_pty: true,
                namespaced_jobs: true,
                logical_cpus: None,
                sampled_at: now,
                retry_at: now,
            });
        }
        let jobs = service.storage.list_reconcile_jobs().unwrap();

        runtime
            .dispatch(&mut service, jobs, &["mini01".into()])
            .unwrap();

        assert_eq!(
            service
                .storage
                .get_job(job.id)
                .unwrap()
                .unwrap()
                .node
                .unwrap()
                .as_str(),
            "worker"
        );
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_start_rpc_requeues_reserved_job_with_the_same_token() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-start-retry-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let submitted = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let reserved = service
            .storage
            .reserve_job(submitted.id, NodeId::new("worker").unwrap())
            .unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let operation_id = 41;
        let generation = 7;
        let now = Instant::now();
        let node = runtime.nodes.get_mut("worker").unwrap();
        node.fenced = true;
        node.generation = generation;
        node.in_flight = Some(InFlightNodeOperation {
            id: operation_id,
            kind: WorkKind::Start,
        });
        let completion = WorkerCompletion {
            tag: WorkTag {
                epoch: service.epoch,
                config_digest: runtime.digest.clone(),
                node_id: Some("worker".into()),
                generation,
                operation_id,
                kind: WorkKind::Start,
                job_id: Some(reserved.id),
                started_at: now,
            },
            received_at: now,
            result: WorkerResult::Control(Err(TransportError::Io("remote start rejected".into()))),
        };

        runtime.handle_completion(&mut service, completion).unwrap();

        let retry = runtime.nodes["worker"]
            .pending_start
            .as_ref()
            .expect("failed Start must remain queued for retry");
        assert_eq!(retry.id, reserved.id);
        assert_eq!(retry.start_token, reserved.start_token);
        assert!(runtime.nodes["worker"].next_control_at > now);
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancelling_a_reservation_absent_from_the_agent_finishes_as_cancelled() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-cancel-missing-start-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let submitted = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let reserved = service
            .storage
            .reserve_job(submitted.id, NodeId::new("worker").unwrap())
            .unwrap();
        service.storage.request_cancel(reserved.id, true).unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let operation_id = 42;
        let generation = 8;
        let now = Instant::now();
        let node = runtime.nodes.get_mut("worker").unwrap();
        node.fenced = true;
        node.generation = generation;
        node.in_flight = Some(InFlightNodeOperation {
            id: operation_id,
            kind: WorkKind::Cancel,
        });
        let completion = WorkerCompletion {
            tag: WorkTag {
                epoch: service.epoch,
                config_digest: runtime.digest.clone(),
                node_id: Some("worker".into()),
                generation,
                operation_id,
                kind: WorkKind::Cancel,
                job_id: Some(reserved.id),
                started_at: now,
            },
            received_at: now,
            result: WorkerResult::Control(Err(TransportError::Remote(ProtocolError::NotFound))),
        };

        runtime.handle_completion(&mut service, completion).unwrap();

        assert_eq!(
            service.storage.get_job(reserved.id).unwrap().unwrap().state,
            JobState::Cancelled
        );
        assert!(runtime.nodes["worker"].pending_start.is_none());
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn interactive_start_ack_marks_job_running_for_terminal_attachment() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use macluster_protocol::types::StartResult;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-interactive-start-ack-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let submitted = service
            .storage
            .submit_once(
                RequestId(Id128::random()),
                JobSpec {
                    storage_namespace: None,
                    required_shares: Some(Vec::new()),
                    queue: QueueName::new("mini01").unwrap(),
                    node: None,
                    name: "interactive attach gate".into(),
                    cwd: shared_root.display().to_string(),
                    stdout_path: shared_root.join("jobs/%j/out").display().to_string(),
                    stderr_path: shared_root.join("jobs/%j/err").display().to_string(),
                    walltime_secs: None,
                    env: Default::default(),
                    mode: JobMode::Interactive,
                    snapshot: None,
                },
            )
            .unwrap();
        let reserved = service
            .storage
            .reserve_job(submitted.id, NodeId::new("worker").unwrap())
            .unwrap();
        let start_token = reserved.start_token.clone().unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let operation_id = 41;
        let generation = 7;
        let now = Instant::now();
        let node = runtime.nodes.get_mut("worker").unwrap();
        node.fenced = true;
        node.generation = generation;
        node.in_flight = Some(InFlightNodeOperation {
            id: operation_id,
            kind: WorkKind::Start,
        });
        let completion = WorkerCompletion {
            tag: WorkTag {
                epoch: service.epoch,
                config_digest: runtime.digest.clone(),
                node_id: Some("worker".into()),
                generation,
                operation_id,
                kind: WorkKind::Start,
                job_id: Some(reserved.id),
                started_at: now,
            },
            received_at: now,
            result: WorkerResult::Control(Ok(ResponseBody::Started(StartResult {
                start_token,
                accepted: true,
                runner_pid: Some(7),
            }))),
        };

        runtime.handle_completion(&mut service, completion).unwrap();

        assert_eq!(
            service
                .storage
                .get_job(submitted.id)
                .unwrap()
                .unwrap()
                .state,
            JobState::Running,
            "an accepted interactive Start must unblock terminal attachment"
        );
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_shot_dispatch_explains_legacy_jobs_pinned_to_login() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, sync::Mutex};

        let root = std::env::temp_dir().join(format!(
            "macluster-login-pinned-once-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let digest = config.execution_digest().unwrap();
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let started_on = std::sync::Arc::new(Mutex::new(Vec::new()));
        let mut service = ControllerService::new(
            config,
            storage,
            RecordingDispatchTransport {
                started_on: started_on.clone(),
                execution_digest: digest,
            },
        )
        .unwrap();
        let job = submit_dispatch_test_job(&service.storage, &shared_root, Some("login"));

        service.tick_with_storage_health(true).unwrap();

        let stored = service.storage.get_job(job.id).unwrap().unwrap();
        assert_eq!(stored.state, JobState::Pending);
        assert!(
            stored
                .waiting_reason
                .unwrap()
                .contains("pinned to node 'login', which does not have the compute role")
        );
        assert!(started_on.lock().unwrap().is_empty());
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_dispatch_explains_legacy_jobs_pinned_to_login() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-login-pinned-runtime-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let job = submit_dispatch_test_job(&service.storage, &shared_root, Some("login"));
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.share_ready = Some((true, now));
        for (id, node) in &service.config.nodes {
            let state = runtime.nodes.get_mut(id).unwrap();
            state.fenced = true;
            state.status = Some(NodeStatusCache {
                online: true,
                occupied: false,
                sampled_at: now,
            });
            if node.transport == macluster_core::config::Transport::Local {
                state.health = Some(NodeHealthCache {
                    valid: true,
                    ready: true,
                    job_storage_ready: true,
                    ready_shares: BTreeSet::new(),
                    agent_current: true,
                    interactive_pty: true,
                    namespaced_jobs: true,
                    logical_cpus: None,
                    sampled_at: now,
                    retry_at: now,
                });
            }
        }
        let jobs = service.storage.list_reconcile_jobs().unwrap();

        runtime
            .dispatch(&mut service, jobs, &["mini01".into()])
            .unwrap();

        let stored = service.storage.get_job(job.id).unwrap().unwrap();
        assert_eq!(stored.state, JobState::Pending);
        assert!(
            stored
                .waiting_reason
                .unwrap()
                .contains("pinned to node 'login', which does not have the compute role")
        );
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_slow_worker_does_not_block_another_worker_result() {
        let mut pool = WorkerPool::new(2, 2, None).unwrap();
        assert!(pool.try_spawn(|| {
            std::thread::sleep(Duration::from_millis(150));
            1
        }));
        assert!(pool.try_spawn(|| 2));

        let deadline = Instant::now() + Duration::from_millis(100);
        let mut fast_finished = false;
        while Instant::now() < deadline {
            fast_finished |= pool.poll().contains(&2);
            if fast_finished {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(fast_finished, "fast task waited for an unrelated slow task");
    }

    #[test]
    fn worker_completion_bursts_wake_once_and_keep_all_results_available() {
        let (signal, mut waiter) = RuntimeSignal::pair();
        let mut pool = WorkerPool::new(4, 8, Some(signal)).unwrap();
        for value in 0..8 {
            assert!(pool.try_spawn(move || value));
        }

        let deadline = Instant::now() + Duration::from_secs(1);
        let mut results = Vec::new();
        while pool.pending > 0 && Instant::now() < deadline {
            waiter.wait_until(deadline);
            results.extend(pool.poll());
        }
        results.sort_unstable();
        assert_eq!(results, (0..8).collect::<Vec<_>>());
    }

    #[test]
    fn slow_cluster_fan_control_does_not_block_control_status_requests() {
        use crate::{ControlApi, ControlListener, ControllerService, InstanceLock};
        use macluster_core::{service::ServiceBinding, storage::Storage};

        let root = std::env::temp_dir().join(format!(
            "macluster-slow-fan-control-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let shared_root = root.join("shared");
        std::fs::create_dir_all(&shared_root).unwrap();
        let state_dir = root.join("controller-state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let config_path = root.join("config.toml");
        let config_text = format!(
            "[cluster]\nname=\"slow-fan-test\"\ndefault_queue=\"q\"\nlogin_node=\"login\"\nshared_root=\"{}\"\nshare_uuid=\"00000000-0000-4000-8000-000000000001\"\nstorage_server=\"login\"\nprotocol_version=1\n[queues.q]\nnodes=[\"worker\"]\nscheduler=\"fifo\"\n[nodes.login]\nhost=\"192.0.2.1\"\ntransport=\"local\"\nmachine_uuid=\"01234567-89ab-cdef-0123-456789abcdef\"\nexecution_uid={}\n[nodes.worker]\nhost=\"192.0.2.2\"\ntransport=\"ssh\"\nssh_user=\"worker\"\n",
            shared_root.display(),
            unsafe { libc::geteuid() }
        );
        std::fs::write(&config_path, &config_text).unwrap();
        let config = macluster_core::config::ClusterConfig::parse(&config_text).unwrap();
        let binding = ServiceBinding::load(&config_path, &state_dir).unwrap();
        let instance = InstanceLock::acquire(&state_dir).unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let storage = Storage::open(&state_dir).unwrap();
        let service = ControllerService::new(
            config.clone(),
            storage,
            SlowFanTransport {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            },
        )
        .unwrap();
        let hello = ControllerHello {
            protocol_version: CONTROL_PROTOCOL_VERSION,
            binding_digest: binding.binding_digest().to_owned(),
            namespace: binding.namespace().to_owned(),
            uid: binding.uid(),
            build_id: "runtime-test".into(),
            capabilities: vec!["status.v1".into(), "fan-control.v1".into()],
            controller_epoch: service.epoch,
            config_generation: 0,
            lifecycle: ControllerLifecycle::Ready,
        };
        let mut listener = ControlListener::bind(&binding, &instance, hello.clone()).unwrap();
        let api = ControlApi::new(config, Storage::open(&state_dir).unwrap(), hello);
        let result = std::thread::scope(|scope| {
            let fan_binding = binding.clone();
            let fan_request = scope.spawn(move || {
                control_round_trip(
                    &fan_binding,
                    ControlCommand::FanControl {
                        node_id: None,
                        policy: Some(FanPolicy::Power),
                    },
                    Duration::from_secs(10),
                )
            });
            let status_binding = binding.clone();
            let status_started = Arc::new(Mutex::new(None));
            let status_started_worker = Arc::clone(&status_started);
            let status_release = Arc::clone(&release);
            let status_request = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                while started.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let started_at = Instant::now();
                let status = control_round_trip(
                    &status_binding,
                    ControlCommand::Status,
                    Duration::from_millis(300),
                );
                *status_started_worker.lock().unwrap() = Some((status, started_at.elapsed()));
                let (released, wake) = &*status_release;
                *released.lock().unwrap() = true;
                wake.notify_all();
            });

            let mut service = service;
            let mut final_status = None;
            let mut shutdown_requested = || {
                if let Some(result) = status_started.lock().unwrap().take() {
                    final_status = Some(result);
                    true
                } else {
                    false
                }
            };
            let controller_result = super::run_forever_with_control_inner(
                &mut service,
                Duration::from_secs(1),
                Some((&mut listener, api)),
                &mut shutdown_requested,
                || false,
                |_| Ok(false),
            );
            status_request.join().unwrap();
            let fan_result = fan_request.join().unwrap();
            (final_status, fan_result, controller_result)
        });

        let (status_result, status_elapsed) = result.0.expect("status request did not finish");
        assert!(
            matches!(status_result, Ok(ControlPayload::Status(_))),
            "status IPC failed while fan control was in flight: {status_result:?}"
        );
        assert!(
            status_elapsed < Duration::from_millis(250),
            "status IPC waited for the slow fan operation: {:?}",
            status_elapsed
        );
        assert!(
            matches!(result.1, Ok(ControlPayload::FanControl(_))),
            "fan-control IPC failed while another test was running: {:?}",
            result.1
        );
        assert!(result.2.is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fan_control_skips_agent_transport_for_unreachable_ssh_endpoints() {
        let root = std::env::temp_dir().join(format!(
            "macluster-offline-fan-control-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = simulated_fleet_config(&root, 3);
        config.nodes.insert(
            "nas-01".into(),
            macluster_core::config::NodeConfig {
                host: "192.0.2.50".into(),
                transport: macluster_core::config::Transport::Storage,
                remote_binary: "/usr/local/bin/macluster".into(),
                ssh_user: None,
                ssh_port: None,
                ssh_identity_file: None,
                remote_config: None,
                machine_uuid: None,
                execution_uid: None,
            },
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = Arc::new(OfflineEndpointFanTransport {
            calls: Arc::clone(&calls),
        });

        let response = super::dispatch_fan_control(
            &config,
            &transport,
            None,
            Some(FanPolicy::Power),
            std::collections::HashSet::new(),
        )
        .unwrap();
        let ControlPayload::FanControl(FanControlPayload::Detailed {
            nodes: results,
            hidden_unreachable,
        }) = response
        else {
            panic!("unexpected fan-control response")
        };

        assert_eq!(results.len(), 3);
        assert!(
            results
                .iter()
                .all(|result| result.node_id.as_str() != "nas-01")
        );
        assert_eq!(hidden_unreachable, 0);
        assert!(results.iter().all(|result| {
            result
                .error
                .as_deref()
                .is_some_and(|error| error.contains("SSH endpoint is not reachable"))
        }));
        assert_eq!(calls.load(Ordering::Acquire), 0);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explicit_fan_control_target_rejects_external_storage_nodes() {
        let root = std::env::temp_dir().join(format!(
            "macluster-storage-fan-control-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = simulated_fleet_config(&root, 1);
        config.nodes.insert(
            "nas-01".into(),
            macluster_core::config::NodeConfig {
                host: "192.0.2.50".into(),
                transport: macluster_core::config::Transport::Storage,
                remote_binary: "/usr/local/bin/macluster".into(),
                ssh_user: None,
                ssh_port: None,
                ssh_identity_file: None,
                remote_config: None,
                machine_uuid: None,
                execution_uid: None,
            },
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = Arc::new(OfflineEndpointFanTransport {
            calls: Arc::clone(&calls),
        });

        let error = super::dispatch_fan_control(
            &config,
            &transport,
            Some(NodeId::new("nas-01").unwrap()),
            Some(FanPolicy::Power),
            std::collections::HashSet::new(),
        )
        .unwrap_err();

        assert!(error.message.contains("storage-only"));
        assert_eq!(calls.load(Ordering::Acquire), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fan_control_omits_confirmed_offline_nodes_and_reports_explicit_offline_targets() {
        let root = std::env::temp_dir().join(format!(
            "macluster-fan-control-hotplug-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 3);
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = Arc::new(OfflineEndpointFanTransport {
            calls: Arc::clone(&calls),
        });
        let offline = std::collections::HashSet::from(["node-000".to_owned()]);

        let response = super::dispatch_fan_control(
            &config,
            &transport,
            None,
            Some(FanPolicy::Power),
            offline.clone(),
        )
        .unwrap();
        let ControlPayload::FanControl(FanControlPayload::Detailed {
            nodes: results,
            hidden_unreachable,
        }) = response
        else {
            panic!("unexpected fan-control response")
        };
        assert_eq!(hidden_unreachable, 1);
        assert_eq!(
            results
                .iter()
                .map(|result| result.node_id.as_str())
                .collect::<Vec<_>>(),
            ["node-001", "node-002"]
        );

        let selected = super::dispatch_fan_control(
            &config,
            &transport,
            Some(NodeId::new("node-000").unwrap()),
            Some(FanPolicy::Power),
            offline.clone(),
        )
        .unwrap();
        let ControlPayload::FanControl(FanControlPayload::Detailed {
            nodes: selected_results,
            hidden_unreachable,
        }) = selected
        else {
            panic!("unexpected selected fan-control response")
        };
        assert_eq!(hidden_unreachable, 0);
        assert_eq!(selected_results.len(), 1);
        assert_eq!(
            selected_results[0].error.as_deref(),
            Some("node transport error: node is offline")
        );
        assert_eq!(calls.load(Ordering::Acquire), 0);

        let all_offline = config.nodes.keys().cloned().collect();
        let all_hidden =
            super::dispatch_fan_control(&config, &transport, None, None, all_offline).unwrap();
        assert!(matches!(
            all_hidden,
            ControlPayload::FanControl(FanControlPayload::Detailed {
                nodes,
                hidden_unreachable: 3
            }) if nodes.is_empty()
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fan_control_uses_and_releases_the_shared_confirmed_offline_state() {
        let root = std::env::temp_dir().join(format!(
            "macluster-fan-liveness-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 1);
        let observation = |reachable| crate::liveness::NodeObservation {
            node_id: "node-000".into(),
            identity_key: "192.0.2.1".into(),
            reachable,
            agent_responding: Some(reachable == Some(true)),
        };
        let observed_at = super::now_ms();
        for sampled_at in [observed_at, observed_at + 3_000, observed_at + 6_000] {
            crate::liveness::observe_many(
                &root,
                &config.share_uuid,
                &[observation(Some(false))],
                sampled_at,
            )
            .unwrap();
        }
        assert_eq!(
            super::hidden_fan_nodes(&config, &root),
            std::collections::HashSet::from(["node-000".to_owned()])
        );

        crate::liveness::observe_many(
            &root,
            &config.share_uuid,
            &[observation(Some(true))],
            observed_at + 7_000,
        )
        .unwrap();
        assert!(super::hidden_fan_nodes(&config, &root).is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_external_wake_datagram_signals_the_runtime_waiter() {
        use crate::wake::{ControllerWake, notify_controller};

        let root =
            std::env::temp_dir().join(format!("macluster-wake-forwarder-{}", Id128::random()));
        std::fs::create_dir_all(&root).unwrap();
        let wake = ControllerWake::bind(&root).unwrap();
        let (signal, mut waiter) = RuntimeSignal::pair();
        let forwarder = WakeForwarder::start(wake, signal, root.clone()).unwrap();

        notify_controller(&root).unwrap();

        assert!(waiter.wait_until(Instant::now() + Duration::from_secs(1)));
        drop(forwarder);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn next_deadline_uses_the_earliest_probe_and_has_a_two_second_idle_cap() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;

        let root = std::env::temp_dir().join(format!("macluster-deadline-{}", Id128::random()));
        let config = login_and_worker_config(&root);
        let storage = Storage::open(root.join("controller")).unwrap();
        let service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.next_share_probe = now + Duration::from_secs(20);
        for node in runtime.nodes.values_mut() {
            node.next_probe_at = now + Duration::from_secs(20);
            node.health = Some(NodeHealthCache {
                valid: true,
                ready: true,
                job_storage_ready: true,
                ready_shares: BTreeSet::new(),
                agent_current: true,
                interactive_pty: true,
                namespaced_jobs: true,
                logical_cpus: None,
                sampled_at: now,
                retry_at: now + NODE_HEALTH_TTL,
            });
        }

        assert_eq!(
            runtime.next_deadline(now),
            now + Duration::from_secs(2),
            "external barrier and offline submissions must be revisited within two seconds"
        );
        // An offline node whose status is not fresh must not spin next_deadline at 25ms
        // when its cached health retry_at is already in the past.
        let worker = runtime.nodes.get_mut("worker").unwrap();
        worker.status = None;
        worker.health.as_mut().unwrap().ready = false;
        worker.health.as_mut().unwrap().retry_at = now - Duration::from_secs(1);
        assert_eq!(runtime.next_deadline(now), now + Duration::from_secs(2));

        // A storage-only node is never probed as an Agent and must not tighten next_deadline.
        let mut storage_node = NodeRuntime::new(now - Duration::from_secs(10));
        storage_node.storage_only = true;
        runtime.nodes.insert("nas".into(), storage_node);
        assert_eq!(runtime.next_deadline(now), now + Duration::from_secs(2));

        runtime.nodes.get_mut("worker").unwrap().next_probe_at = now + Duration::from_millis(250);
        assert_eq!(runtime.next_deadline(now), now + Duration::from_millis(250));

        drop(runtime);
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retry_delay_grows_to_a_bounded_cap() {
        assert_eq!(retry_delay(0), Duration::from_secs(1));
        assert_eq!(retry_delay(1), Duration::from_secs(1));
        assert_eq!(retry_delay(3), Duration::from_secs(4));
        assert_eq!(retry_delay(20), Duration::from_secs(30));
        assert_eq!(node_probe_retry_delay(), Duration::from_secs(5));
    }

    #[test]
    fn repeated_nfs_errors_are_logged_only_when_they_change_or_the_interval_elapses() {
        let now = Instant::now();
        let mut runtime = NodeRuntime::new(now);
        assert!(runtime.should_log_nfs_reconcile("permission denied", now));
        assert!(
            !runtime.should_log_nfs_reconcile("permission denied", now + Duration::from_secs(299))
        );
        assert!(
            runtime.should_log_nfs_reconcile("permission denied", now + NFS_RECONCILE_LOG_INTERVAL)
        );
        assert!(runtime.should_log_nfs_reconcile(
            "different error",
            now + NFS_RECONCILE_LOG_INTERVAL + Duration::from_secs(1)
        ));
        runtime.clear_nfs_reconcile_log();
        assert!(runtime.should_log_nfs_reconcile(
            "different error",
            now + NFS_RECONCILE_LOG_INTERVAL + Duration::from_secs(2)
        ));
        runtime.clear_nfs_reconcile_log();
        let long_error = "x".repeat(600);
        assert!(runtime.should_log_nfs_reconcile(
            &long_error,
            now + NFS_RECONCILE_LOG_INTERVAL + Duration::from_secs(3)
        ));
        assert!(!runtime.should_log_nfs_reconcile(
            &long_error,
            now + NFS_RECONCILE_LOG_INTERVAL + Duration::from_secs(4)
        ));
    }

    fn reset_test_job(state: JobState, snapshot_sync_pending: bool) -> JobRecord {
        let node = NodeId::new("node-0").unwrap();
        JobRecord {
            id: 7,
            spec: JobSpec {
                storage_namespace: None,
                required_shares: Some(Vec::new()),
                queue: QueueName::new("mini01").unwrap(),
                node: Some(node.clone()),
                name: "reset test".into(),
                cwd: "/tmp".into(),
                stdout_path: "/tmp/out-%j".into(),
                stderr_path: "/tmp/err-%j".into(),
                walltime_secs: None,
                env: Default::default(),
                mode: JobMode::Batch,
                snapshot: None,
            },
            state,
            node: Some(node),
            start_token: None,
            cancel_force: false,
            created_unix_ms: 1,
            started_unix_ms: None,
            finished_unix_ms: None,
            exit_code: None,
            end_reason: None,
            snapshot_sync_pending,
            log_sync_pending: false,
            waiting_reason: None,
        }
    }

    #[test]
    fn reset_force_drain_ignores_sync_flags_but_waits_for_active_execution() {
        let cancelled_snapshot = reset_test_job(JobState::Cancelled, true);
        assert!(!reset_drain_complete(
            &[cancelled_snapshot.clone()],
            ResetBarrierPolicy::default()
        ));
        assert!(reset_drain_complete(
            &[cancelled_snapshot],
            ResetBarrierPolicy {
                discard_terminal_sync: true
            }
        ));

        let queued_snapshot = reset_test_job(JobState::Pending, true);
        assert!(reset_drain_complete(
            &[queued_snapshot],
            ResetBarrierPolicy {
                discard_terminal_sync: true
            }
        ));

        for state in [JobState::Starting, JobState::Running, JobState::Cancelling] {
            assert!(!reset_drain_complete(
                &[reset_test_job(state, true)],
                ResetBarrierPolicy {
                    discard_terminal_sync: true
                }
            ));
        }
    }

    #[test]
    fn maintenance_drain_waits_for_active_work_and_sync_but_allows_queued_jobs() {
        assert!(maintenance_drain_complete(&[reset_test_job(
            JobState::Pending,
            false
        )]));
        assert!(maintenance_drain_complete(&[reset_test_job(
            JobState::Pending,
            true
        )]));
        assert!(!maintenance_drain_complete(&[reset_test_job(
            JobState::Completed,
            true
        )]));
        for state in [JobState::Starting, JobState::Running, JobState::Cancelling] {
            assert!(!maintenance_drain_complete(&[reset_test_job(state, false)]));
        }
    }

    #[test]
    fn maintenance_ticket_waits_for_active_execution_and_output_sync_to_finish() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-maintenance-drain-blockers-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 2);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let submitted = submit_dispatch_test_job(&service.storage, &shared_root, Some("node-000"));
        service
            .storage
            .reserve_job(submitted.id, NodeId::new("node-000").unwrap())
            .unwrap();
        service.storage.mark_running(submitted.id).unwrap();

        let now = Instant::now();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        service.set_maintenance_scope(Some(MaintenanceScope::Cluster));
        for node in runtime.nodes.values_mut() {
            node.status = Some(NodeStatusCache {
                online: true,
                occupied: false,
                sampled_at: now,
            });
        }
        runtime
            .nodes
            .get_mut("node-001")
            .unwrap()
            .nfs_reconcile_in_flight = Some(17);
        let active = runtime
            .maintenance_blockers(&service, &MaintenanceScope::Cluster)
            .unwrap();
        assert!(
            active
                .iter()
                .any(|blocker| blocker.contains("job 1 is Running"))
        );
        assert!(
            active
                .iter()
                .any(|blocker| blocker.contains("NFS configuration reconciliation"))
        );

        service
            .storage
            .finish_job(submitted.id, JobState::Completed, Some(0), None)
            .unwrap();
        service
            .storage
            .set_log_sync_pending(submitted.id, true)
            .unwrap();
        let syncing = runtime
            .maintenance_blockers(&service, &MaintenanceScope::Cluster)
            .unwrap();
        assert!(
            syncing
                .iter()
                .any(|blocker| blocker.contains("output synchronization is pending"))
        );

        service
            .storage
            .set_log_sync_pending(submitted.id, false)
            .unwrap();
        runtime
            .nodes
            .get_mut("node-001")
            .unwrap()
            .nfs_reconcile_in_flight = None;
        assert!(
            runtime
                .maintenance_blockers(&service, &MaintenanceScope::Cluster)
                .unwrap()
                .is_empty()
        );
        let queued = submit_pending_snapshot_test_job(&service.storage, &shared_root, None);
        assert!(queued.snapshot_sync_pending);
        assert!(
            runtime
                .maintenance_blockers(&service, &MaintenanceScope::Cluster)
                .unwrap()
                .is_empty(),
            "a queued job waiting for snapshot publication must resume after Agent maintenance"
        );
        assert!(
            service
                .reload_quiescent_config(service.config.clone(), &MaintenanceScope::Cluster)
                .is_ok(),
            "Agent maintenance must activate the new path while the queued snapshot waits to resume"
        );
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cluster_maintenance_ignores_storage_only_nodes() {
        use crate::ControllerService;
        use macluster_core::config::Transport;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-maintenance-storage-only-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let mut config = simulated_fleet_config(&root, 2);
        config.nodes.get_mut("node-001").unwrap().transport = Transport::Storage;
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.nodes.get_mut("node-000").unwrap().status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        // Storage-only nodes are never probed, so their status stays None.
        assert!(runtime.nodes["node-001"].storage_only);
        assert!(runtime.nodes["node-001"].status.is_none());

        service.set_maintenance_scope(Some(MaintenanceScope::Cluster));
        assert!(!service.node_is_maintenance_scoped("node-001"));
        assert!(service.node_is_maintenance_scoped("node-000"));
        let blockers = runtime
            .maintenance_blockers(&service, &MaintenanceScope::Cluster)
            .unwrap();
        assert!(
            blockers.is_empty(),
            "storage-only nodes must never block cluster maintenance: {blockers:?}"
        );

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cluster_maintenance_defers_confirmed_offline_node_probes_but_keeps_job_blockers() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-maintenance-offline-node-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 2);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let now = Instant::now();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        for node in runtime.nodes.values_mut() {
            node.status = Some(NodeStatusCache {
                online: true,
                occupied: false,
                sampled_at: now,
            });
        }
        runtime.nodes.get_mut("node-000").unwrap().status = None;
        runtime.nodes.get_mut("node-000").unwrap().in_flight = Some(InFlightNodeOperation {
            id: 1,
            kind: WorkKind::Probe,
        });
        let scope =
            MaintenanceScope::ClusterExceptUnreachable(vec![NodeId::new("node-000").unwrap()]);
        service.set_maintenance_scope(Some(scope.clone()));

        assert!(
            runtime
                .maintenance_blockers(&service, &scope)
                .unwrap()
                .is_empty()
        );

        let submitted = submit_dispatch_test_job(&service.storage, &shared_root, Some("node-000"));
        service
            .storage
            .reserve_job(submitted.id, NodeId::new("node-000").unwrap())
            .unwrap();
        service.storage.mark_running(submitted.id).unwrap();
        let blockers = runtime.maintenance_blockers(&service, &scope).unwrap();
        assert!(
            blockers
                .iter()
                .any(|blocker| blocker.contains("job 1 is Running on node-000"))
        );

        service
            .storage
            .finish_job(submitted.id, JobState::Completed, Some(0), None)
            .unwrap();
        service
            .storage
            .set_log_sync_pending(submitted.id, true)
            .unwrap();
        assert!(
            runtime
                .maintenance_blockers(&service, &scope)
                .unwrap()
                .is_empty()
        );
        assert!(
            service
                .reload_quiescent_config(service.config.clone(), &scope)
                .is_ok()
        );

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cluster_maintenance_does_not_wait_for_a_recently_confirmed_offline_probe() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-maintenance-confirmed-offline-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 1);
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let now = Instant::now();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let node = runtime.nodes.get_mut("node-000").unwrap();
        node.status = None;
        node.probe_failures = 1;
        node.last_host_reachable = Some((false, now));
        node.in_flight = Some(InFlightNodeOperation {
            id: 1,
            kind: WorkKind::Probe,
        });
        service.set_maintenance_scope(Some(MaintenanceScope::Cluster));

        assert!(
            runtime
                .maintenance_blockers(&service, &MaintenanceScope::Cluster)
                .unwrap()
                .is_empty()
        );

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scoped_maintenance_blocks_only_affected_nodes_from_dispatch() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-scoped-maintenance-dispatch-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 2);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        runtime.share_ready = Some((true, now));
        for node in runtime.nodes.values_mut() {
            node.fenced = true;
            node.status = Some(NodeStatusCache {
                online: true,
                occupied: false,
                sampled_at: now,
            });
            node.health = Some(NodeHealthCache {
                valid: true,
                ready: true,
                job_storage_ready: true,
                ready_shares: BTreeSet::new(),
                agent_current: true,
                interactive_pty: true,
                namespaced_jobs: true,
                logical_cpus: None,
                sampled_at: now,
                retry_at: now,
            });
        }
        service.set_maintenance_scope(Some(MaintenanceScope::Nodes(vec![
            NodeId::new("node-000").unwrap(),
        ])));
        let availability = runtime.availability(&service, now);
        assert!(
            availability
                .iter()
                .find(|node| node.id.as_str() == "node-000")
                .unwrap()
                .drain_requested
        );
        assert!(
            !availability
                .iter()
                .find(|node| node.id.as_str() == "node-001")
                .unwrap()
                .drain_requested
        );

        let job = submit_dispatch_test_job(&service.storage, &shared_root, None);
        let job = service.storage.get_job(job.id).unwrap().unwrap();
        let queue = service.config.queue_for_dispatch("mini01").unwrap();
        let queue_id = QueueName::new("mini01").unwrap();
        let dispatch = next_dispatch(&queue_id, &queue, &[job], &availability)
            .expect("unaffected node should still receive work");
        assert_eq!(dispatch.node_id.as_str(), "node-001");
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn background_nfs_reconciliation_does_not_make_an_idle_node_unavailable() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "macluster-background-reconcile-availability-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = simulated_fleet_config(&root, 1);
        let storage = Storage::open(root.join("controller")).unwrap();
        let service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let now = Instant::now();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        runtime.share_ready = Some((true, now));
        let node = runtime.nodes.get_mut("node-000").unwrap();
        node.fenced = true;
        node.status = Some(NodeStatusCache {
            online: true,
            occupied: false,
            sampled_at: now,
        });
        node.health = Some(NodeHealthCache {
            valid: true,
            ready: true,
            job_storage_ready: true,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: true,
            namespaced_jobs: true,
            logical_cpus: Some(8),
            sampled_at: now,
            retry_at: now + NODE_HEALTH_TTL,
        });
        node.nfs_reconcile_in_flight = Some(7);

        let availability = runtime.availability(&service, now);
        let node = availability
            .iter()
            .find(|node| node.id.as_str() == "node-000")
            .unwrap();

        assert!(node.connected);
        assert!(node.online);
        assert!(!node.occupied);
        assert!(node.namespaced_jobs);
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn maintenance_barrier_disables_dispatch_until_it_is_removed() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, os::fd::AsRawFd};

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-maintenance-barrier-dispatch-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let config_path = root.join("config.toml");
        fs::write(&config_path, "[cluster]\n").unwrap();
        let state_dir = root.join("controller");
        let config = simulated_fleet_config(&root, 1);
        let storage = Storage::open(&state_dir).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let barrier = macluster_core::maintenance::maintenance_barrier_path(&config_path);
        fs::write(
            &barrier,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "config_path": config_path,
                "state_dir": state_dir,
                "owner_pid": 1234
            }))
            .unwrap(),
        )
        .unwrap();
        let barrier_owner = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&barrier)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(barrier_owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB,) },
            0
        );
        service.set_maintenance_barrier_context(
            barrier.clone(),
            config_path.clone(),
            state_dir.clone(),
        );

        assert!(service.refresh_maintenance_barrier().unwrap());
        assert!(!service.dispatch_allowed());
        drop(barrier_owner);
        fs::remove_file(&barrier).unwrap();
        assert!(!service.refresh_maintenance_barrier().unwrap());
        assert!(service.dispatch_allowed());
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn controller_exits_after_maintenance_barrier_drains() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, os::fd::AsRawFd};

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-maintenance-drain-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let config_path = root.join("config.toml");
        fs::write(&config_path, "[cluster]\n").unwrap();
        let state_dir = root.join("controller");
        let config = simulated_fleet_config(&root, 1);
        let storage = Storage::open(&state_dir).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let barrier = macluster_core::maintenance::maintenance_barrier_path(&config_path);
        fs::write(
            &barrier,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "config_path": config_path,
                "state_dir": state_dir,
                "owner_pid": 1234
            }))
            .unwrap(),
        )
        .unwrap();
        let barrier_owner = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&barrier)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(barrier_owner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB,) },
            0
        );
        service.set_maintenance_barrier_context(barrier.clone(), config_path, state_dir);

        run_forever(&mut service, Duration::from_secs(1)).unwrap();

        assert!(barrier.is_file());
        assert!(!service.dispatch_allowed());
        drop(barrier_owner);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn idle_controller_does_not_run_one_hundred_reconciliation_cycles_in_ten_seconds() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let root = std::env::temp_dir().join(format!("macluster-idle-runtime-{}", Id128::random()));
        fs::create_dir_all(&root).unwrap();
        let config = login_and_worker_config(&root);
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let start = Instant::now();
        let mut loop_checks = 0_u32;

        super::run_forever_with_shutdown(
            &mut service,
            Duration::from_secs(1),
            || {
                loop_checks += 1;
                start.elapsed() >= Duration::from_secs(10)
            },
            || false,
            |_| Ok(false),
        )
        .unwrap();

        assert!(
            loop_checks < 100,
            "idle runtime ran {loop_checks} reconciliation cycles in ten seconds"
        );
        eprintln!("idle controller reconciliation cycles over ten seconds: {loop_checks}");
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reset_barrier_disables_dispatch_and_is_removed_when_temporary_barrier_clears() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-reset-barrier-dispatch-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.toml");
        fs::write(&config_path, "[cluster]\n").unwrap();
        let state_dir = root.join("controller");
        let config = simulated_fleet_config(&root, 1);
        let storage = Storage::open(&state_dir).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let barrier = root.join("config.toml.macluster-reset.json");
        fs::write(
            &barrier,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "phase": "DRAINING",
                "config_path": config_path,
                "state_dir": state_dir,
                "discard_terminal_sync": true
            }))
            .unwrap(),
        )
        .unwrap();
        service.set_reset_barrier_context(barrier.clone(), config_path, state_dir);

        let policy = service.refresh_reset_barrier_policy().unwrap().unwrap();
        assert!(policy.discard_terminal_sync);
        assert!(!service.dispatch_allowed());

        fs::remove_file(&barrier).unwrap();
        assert!(service.refresh_reset_barrier_policy().unwrap().is_none());
        assert!(service.dispatch_allowed());
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_shot_tick_reads_reset_barrier_before_dispatching_queued_jobs() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use macluster_protocol::{
            identifiers::{Id128, RequestId},
            types::{JobMode, JobSpec, JobState},
        };
        use std::{collections::BTreeMap, fs};

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-reset-barrier-once-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.toml");
        let state_dir = root.join("controller");
        let config = simulated_fleet_config(&root, 1);
        let shared_root = config.shared_root.clone();
        let storage = Storage::open(&state_dir).unwrap();
        let starts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut service =
            ControllerService::new(config, storage, StartCountingTransport(starts.clone()))
                .unwrap();
        let job = service
            .storage
            .submit_once(
                RequestId(Id128::random()),
                JobSpec {
                    storage_namespace: None,
                    required_shares: Some(Vec::new()),
                    queue: QueueName::new("mini01").unwrap(),
                    node: None,
                    name: "queued during reset".into(),
                    cwd: shared_root.display().to_string(),
                    stdout_path: shared_root.join("jobs/%j/out").display().to_string(),
                    stderr_path: shared_root.join("jobs/%j/err").display().to_string(),
                    walltime_secs: None,
                    env: BTreeMap::new(),
                    mode: JobMode::Interactive,
                    snapshot: None,
                },
            )
            .unwrap();
        let barrier = root.join("config.toml.macluster-reset.json");
        fs::write(
            &barrier,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "phase": "DRAINING",
                "config_path": config_path,
                "state_dir": state_dir,
                "discard_terminal_sync": true
            }))
            .unwrap(),
        )
        .unwrap();
        service.set_reset_barrier_context(barrier, config_path, state_dir);

        service.tick_with_storage_health(true).unwrap();

        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            service.storage.get_job(job.id).unwrap().unwrap().state,
            JobState::Pending
        );
        assert!(
            !service
                .storage
                .get_job(job.id)
                .unwrap()
                .unwrap()
                .snapshot_sync_pending
        );
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_reset_barrier_fails_closed_for_controller_dispatch() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::fs;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-invalid-reset-barrier-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.toml");
        fs::write(&config_path, "[cluster]\n").unwrap();
        let state_dir = root.join("controller");
        let config = simulated_fleet_config(&root, 1);
        let storage = Storage::open(&state_dir).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let barrier = root.join("config.toml.macluster-reset.json");
        fs::write(&barrier, b"not-json").unwrap();
        service.set_reset_barrier_context(barrier, config_path, state_dir);

        assert!(service.refresh_reset_barrier_policy().is_err());
        assert!(!service.dispatch_allowed());
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nodes_that_fail_health_readiness_are_rechecked_quickly() {
        let sampled_at = Instant::now();
        let retry_at = sampled_at + NODE_HEALTH_RETRY;
        let mut node = NodeRuntime::new(sampled_at);
        node.health = Some(NodeHealthCache {
            valid: true,
            ready: false,
            job_storage_ready: false,
            ready_shares: BTreeSet::new(),
            agent_current: true,
            interactive_pty: false,
            namespaced_jobs: false,
            logical_cpus: None,
            sampled_at,
            retry_at,
        });

        assert!(!node.health_probe_due(sampled_at + Duration::from_secs(4)));
        assert!(node.health_probe_due(retry_at));

        node.health.as_mut().unwrap().ready = true;
        node.health.as_mut().unwrap().retry_at = sampled_at + NODE_HEALTH_TTL;
        assert!(!node.health_probe_due(sampled_at + Duration::from_secs(30)));
        assert!(node.health_probe_due(sampled_at + NODE_HEALTH_TTL));

        node.health.as_mut().unwrap().agent_current = false;
        node.health.as_mut().unwrap().retry_at =
            sampled_at + health_retry_delay(true, false, false);
        assert!(!node.health_probe_due(sampled_at + Duration::from_secs(4)));
        assert!(
            !node.health_probe_due(sampled_at + NODE_STALE_AGENT_RETRY - Duration::from_secs(1))
        );
        assert!(node.health_probe_due(sampled_at + NODE_STALE_AGENT_RETRY));
        assert_eq!(health_retry_delay(false, false, false), NODE_HEALTH_RETRY);
        assert_eq!(health_retry_delay(true, false, true), NODE_HEALTH_RETRY);
        assert_eq!(health_retry_delay(true, true, true), NODE_HEALTH_TTL);
    }

    #[test]
    fn worker_pool_rejects_work_beyond_its_running_and_queued_capacity() {
        let mut pool = WorkerPool::new(1, 1, None).unwrap();
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        assert!(pool.try_spawn(move || {
            entered_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
            1
        }));
        entered_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert!(pool.try_spawn(|| 2));
        assert!(!pool.try_spawn(|| 3));
        release_sender.send(()).unwrap();
    }

    #[test]
    fn a_slow_node_probe_does_not_delay_another_nodes_availability() {
        use crate::ControllerService;
        use macluster_core::{config::ClusterConfig, storage::Storage};
        use std::{fs, time::SystemTime};

        let nonce = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-probe-isolation-{}-{}",
            std::process::id(),
            nonce
        ));
        fs::create_dir_all(root.join("shared")).unwrap();
        let config_text = format!(
            r#"
[cluster]
name = "test"
default_queue = "mini01"
shared_root = "{}"
share_uuid = "00000000-0000-4000-8000-000000000001"
storage_server = "node-a-fast"
protocol_version = 1

[queues.mini01]
nodes = ["node-a-fast", "node-z-slow"]
scheduler = "fifo"

[nodes.node-a-fast]
host = "192.0.2.1"
transport = "ssh"

[nodes.node-z-slow]
host = "192.0.2.2"
transport = "ssh"
"#,
            root.join("shared").display()
        );
        let config = ClusterConfig::parse(&config_text).unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let mut service = ControllerService::new(config, storage, IsolatedNodeTransport).unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        runtime.schedule_probes(&service).unwrap();

        let deadline = Instant::now() + Duration::from_secs(1);
        while runtime.nodes["node-a-fast"].status.is_none() && Instant::now() < deadline {
            runtime.poll_workers(&mut service).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }

        assert!(runtime.nodes["node-a-fast"].status_fresh(Instant::now()));
        assert!(runtime.nodes["node-z-slow"].in_flight.is_some());

        let deadline = Instant::now() + Duration::from_secs(1);
        while runtime.nodes["node-z-slow"].in_flight.is_some() && Instant::now() < deadline {
            runtime.poll_workers(&mut service).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancellation_wins_over_a_start_that_has_not_left_the_controller() {
        use crate::ControllerService;
        use macluster_core::{config::ClusterConfig, storage::Storage};
        use macluster_protocol::{
            identifiers::{Id128, NodeId, QueueName, RequestId},
            types::{JobMode, JobSpec, JobState},
        };
        use std::{collections::BTreeMap, fs, time::SystemTime};

        let nonce = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "macluster-cancel-before-start-{}-{nonce}",
            std::process::id()
        ));
        let shared_root = root.join("shared");
        fs::create_dir_all(&shared_root).unwrap();
        let config = ClusterConfig::parse(&format!(
            r#"
[cluster]
name = "test"
default_queue = "mini01"
shared_root = "{}"
share_uuid = "00000000-0000-4000-8000-000000000001"
storage_server = "node-a-fast"
protocol_version = 1

[queues.mini01]
nodes = ["node-a-fast"]
scheduler = "fifo"

[nodes.node-a-fast]
host = "192.0.2.1"
transport = "ssh"
"#,
            shared_root.display()
        ))
        .unwrap();
        let storage = Storage::open(root.join("controller")).unwrap();
        let starts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut service =
            ControllerService::new(config, storage, StartCountingTransport(starts.clone()))
                .unwrap();
        let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
        let job = service
            .storage
            .submit_once(
                RequestId(Id128::random()),
                JobSpec {
                    storage_namespace: None,
                    required_shares: Some(Vec::new()),
                    queue: QueueName::new("mini01").unwrap(),
                    node: None,
                    name: "interactive-shell".into(),
                    cwd: shared_root.display().to_string(),
                    stdout_path: shared_root.join("jobs/%j/out").display().to_string(),
                    stderr_path: shared_root.join("jobs/%j/err").display().to_string(),
                    walltime_secs: None,
                    env: BTreeMap::new(),
                    mode: JobMode::Interactive,
                    snapshot: None,
                },
            )
            .unwrap();
        let reserved = service
            .storage
            .reserve_job(job.id, NodeId::new("node-a-fast").unwrap())
            .unwrap();
        runtime.nodes.get_mut("node-a-fast").unwrap().fenced = true;
        runtime.nodes.get_mut("node-a-fast").unwrap().pending_start = Some(reserved);
        let cancelling = service.storage.request_cancel(job.id, false).unwrap();
        assert_eq!(cancelling.state, JobState::Cancelling);

        runtime
            .schedule_controls(&mut service, &[cancelling])
            .unwrap();

        let cancelled = service.storage.get_job(job.id).unwrap().unwrap();
        assert_eq!(cancelled.state, JobState::Cancelled);
        assert!(runtime.nodes["node-a-fast"].pending_start.is_none());
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 0);

        drop(runtime);
        drop(service);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn simulated_8_and_32_node_fleets_keep_fast_probes_moving_past_slow_or_offline_nodes() {
        use crate::ControllerService;
        use macluster_core::storage::Storage;
        use std::{fs, time::SystemTime};

        for node_count in [8, 32] {
            let nonce = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "macluster-fleet-probe-{}-{node_count}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&root).unwrap();
            let config = simulated_fleet_config(&root, node_count);
            let storage = Storage::open(root.join("controller")).unwrap();
            let mut service =
                ControllerService::new(config, storage, SimulatedFleetTransport).unwrap();
            let mut runtime = RuntimeState::new(&service, Duration::from_secs(1)).unwrap();
            let expected_probe_capacity = node_count.min(super::PROBE_WORKERS) * 2;
            assert_eq!(runtime.node_probe_pool.max_pending, expected_probe_capacity);

            let mut fast_completed_before_slow = false;
            let all_fenced_deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < all_fenced_deadline {
                runtime.schedule_probes(&service).unwrap();
                runtime.poll_workers(&mut service).unwrap();
                if runtime.nodes["node-002"].status_fresh(Instant::now())
                    && runtime.nodes["node-000"].in_flight.is_some()
                {
                    fast_completed_before_slow = true;
                }
                if runtime.nodes.values().all(|node| node.fenced) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }

            assert!(fast_completed_before_slow);
            assert!(runtime.nodes.values().all(|node| node.fenced));
            drop(runtime);
            drop(service);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn late_results_from_old_epoch_config_generation_or_age_are_rejected() {
        let now = Instant::now();
        let epoch = ControllerEpoch {
            controller_uuid: ControllerUuid::random(),
            epoch: 7,
        };
        let tag = WorkTag {
            epoch,
            config_digest: "config-a".into(),
            node_id: Some("mini01-a".into()),
            generation: 3,
            operation_id: 11,
            kind: WorkKind::Probe,
            job_id: None,
            started_at: now,
        };

        assert!(node_result_is_current(&tag, epoch, "config-a", 3, now));
        assert!(!node_result_is_current(&tag, epoch, "config-b", 3, now));
        assert!(!node_result_is_current(&tag, epoch, "config-a", 4, now));
        assert!(!node_result_is_current(
            &tag,
            ControllerEpoch { epoch: 8, ..epoch },
            "config-a",
            3,
            now,
        ));
        assert!(!node_result_is_current(
            &tag,
            epoch,
            "config-a",
            3,
            now + Duration::from_secs(13),
        ));

        let mut reconcile_tag = tag;
        reconcile_tag.kind = WorkKind::ReconcileNfs;
        assert!(node_result_is_current(
            &reconcile_tag,
            epoch,
            "config-a",
            3,
            now + Duration::from_secs(13),
        ));
        assert!(!node_result_is_current(
            &reconcile_tag,
            epoch,
            "config-a",
            3,
            now + Duration::from_secs(181),
        ));
    }
}
