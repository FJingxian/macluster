//! Serialized controller admission and query operations for local IPC clients.

use std::{
    collections::{HashMap, HashSet},
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use macluster_core::{
    config::ClusterConfig,
    storage::{Storage, SubmitError},
    submission::{AdmissionError, admit_submission},
};
use macluster_protocol::{
    control::{
        AgentCompatibilityRecord, AgentCompatibilityState, ClientDescriptor, ClientQueueDescriptor,
        ClientShareDescriptor, ControlCommand, ControlError, ControlErrorCode, ControlPayload,
        ControlRequest, ControllerHello, ControllerLifecycle, JobPage,
        MAX_CONTROL_COMPATIBILITY_NODES, MAX_CONTROL_JOB_PAGE, MAX_CONTROL_MONITOR_NODES,
        MAX_CONTROL_MONITOR_SUBSCRIPTION_NODES, MAX_CONTROL_SNAPSHOT_CHUNK_BYTES,
        MAX_INLINE_SNAPSHOT_BYTES, MaintenanceScope, MaintenanceTicket, QueueSummary,
    },
    framing::{ChunkAssembler, MAX_SNAPSHOT_BYTES},
    identifiers::{Id128, NodeId},
};

use crate::compatibility::{
    CompatibilityCache, CompatibilityRefresher, CompatibilityState, CompatibilityView,
};
use crate::monitor::MonitorHub;

const MAX_ACTIVE_UPLOADS: usize = 4;
const SNAPSHOT_UPLOAD_TTL: Duration = Duration::from_secs(10 * 60);

struct SnapshotUpload {
    assembler: ChunkAssembler,
    expires_at: Instant,
}

/// Controller-owned API state. It processes all durable writes on the runtime
/// thread and drops unfinished uploads when the authenticated client disconnects.
pub struct ControlApi {
    config: ClusterConfig,
    storage: Storage,
    hello: ControllerHello,
    config_path: Option<PathBuf>,
    maintenance: Option<crate::maintenance::MaintenanceCoordinator>,
    compatibility: Arc<CompatibilityCache>,
    compatibility_refresher: CompatibilityRefresher,
    monitor: MonitorHub,
    task_resources: crate::task_resources::TaskResourceHub,
    last_monitor_job_counts_at: Option<Instant>,
    uploads: HashMap<(Id128, Id128), SnapshotUpload>,
}

impl ControlApi {
    pub fn new(config: ClusterConfig, storage: Storage, hello: ControllerHello) -> Self {
        Self::new_inner(config, storage, hello, None, None)
    }

    pub fn new_with_maintenance(
        config: ClusterConfig,
        storage: Storage,
        hello: ControllerHello,
        config_path: PathBuf,
        maintenance: crate::maintenance::MaintenanceCoordinator,
    ) -> Self {
        Self::new_inner(config, storage, hello, Some(config_path), Some(maintenance))
    }

    fn new_inner(
        config: ClusterConfig,
        storage: Storage,
        hello: ControllerHello,
        config_path: Option<PathBuf>,
        maintenance: Option<crate::maintenance::MaintenanceCoordinator>,
    ) -> Self {
        let compatibility = Arc::new(CompatibilityCache::new(hello.config_generation));
        let compatibility_refresher = CompatibilityRefresher::start(
            Arc::clone(&compatibility),
            config.clone(),
            hello.namespace.clone(),
        );
        let monitor = MonitorHub::new_with_liveness(
            config.clone(),
            hello.namespace.clone(),
            storage.root().to_path_buf(),
        );
        let task_resources = resource_hub(config_path.clone(), &hello);
        Self {
            config,
            storage,
            task_resources,
            hello,
            config_path,
            maintenance,
            compatibility,
            compatibility_refresher,
            monitor,
            last_monitor_job_counts_at: None,
            uploads: HashMap::new(),
        }
    }

    pub fn maintenance_scope(&self) -> Option<MaintenanceScope> {
        self.maintenance
            .as_ref()
            .and_then(|manager| manager.scope())
    }

    pub fn maintenance_recovery_required(&self) -> bool {
        self.maintenance.as_ref().is_some_and(|manager| {
            manager.startup_config_mismatch()
                || manager.inspect().is_some_and(|status| {
                    status.phase == macluster_protocol::control::MaintenancePhase::RecoveryRequired
                })
        })
    }

    pub fn refresh_maintenance_blockers(&mut self, blockers: Vec<String>) {
        let Some(manager) = self.maintenance.as_mut() else {
            return;
        };
        let Some(status) = manager.inspect() else {
            return;
        };
        if let Err(error) = manager.update_blockers(&status.ticket, blockers) {
            eprintln!("macluster: cannot update maintenance drain state: {error}");
        }
    }

    pub fn prepare_maintenance_completion(
        &mut self,
        ticket: &MaintenanceTicket,
        candidate_config_digest: &str,
        candidate_journal_digest: &str,
    ) -> Result<(ClusterConfig, String, MaintenanceScope), ControlError> {
        let manager = self
            .maintenance
            .as_mut()
            .ok_or_else(|| maintenance_error("controller maintenance is not initialized"))?;
        let status = manager
            .inspect()
            .filter(|status| status.ticket == *ticket)
            .ok_or_else(|| maintenance_error("maintenance ticket is stale"))?;
        if !matches!(
            status.phase,
            macluster_protocol::control::MaintenancePhase::Ready
                | macluster_protocol::control::MaintenancePhase::RecoveryRequired
        ) {
            return Err(maintenance_error("maintenance is still draining"));
        }
        let config_path = self
            .config_path
            .as_ref()
            .ok_or_else(|| maintenance_error("controller config path is unavailable"))?;
        let bytes = fs::read(config_path).map_err(|error| maintenance_error(error.to_string()))?;
        let actual_config_digest = macluster_protocol::framing::sha256_hex(&bytes)
            .map_err(|error| maintenance_error(error.to_string()))?;
        let actual_journal_digest = manager
            .node_admin_journal_digest()
            .map_err(|error| maintenance_error(error.to_string()))?;
        let source = std::str::from_utf8(&bytes)
            .map_err(|error| maintenance_error(format!("config is not UTF-8: {error}")))?;
        let config = ClusterConfig::parse(source)
            .map_err(|error| maintenance_error(format!("candidate config is invalid: {error}")))?;
        crate::maintenance::validate_scope_config_change(&self.config, &config, &status.scope)
            .map_err(maintenance_error)?;
        manager
            .prepare_complete(
                ticket,
                candidate_config_digest,
                &actual_config_digest,
                candidate_journal_digest,
                &actual_journal_digest,
            )
            .map_err(maintenance_manager_error)?;
        Ok((config, source.to_owned(), status.scope))
    }

    pub fn finish_maintenance_completion(
        &mut self,
        ticket: &MaintenanceTicket,
        config: ClusterConfig,
    ) -> Result<(), ControlError> {
        let manager = self
            .maintenance
            .as_mut()
            .ok_or_else(|| maintenance_error("controller maintenance is not initialized"))?;
        manager
            .commit_complete(ticket)
            .map_err(maintenance_manager_error)?;
        self.config = config;
        let generation = manager.generation();
        self.hello.config_generation = generation;
        self.compatibility
            .set_generation(self.hello.config_generation);
        self.compatibility_refresher = CompatibilityRefresher::start(
            Arc::clone(&self.compatibility),
            self.config.clone(),
            self.hello.namespace.clone(),
        );
        self.monitor = MonitorHub::new_with_liveness(
            self.config.clone(),
            self.hello.namespace.clone(),
            self.storage.root().to_path_buf(),
        );
        self.last_monitor_job_counts_at = None;
        self.task_resources = resource_hub(self.config_path.clone(), &self.hello);
        Ok(())
    }

    pub fn set_lifecycle(&mut self, lifecycle: ControllerLifecycle) {
        self.hello.lifecycle = lifecycle;
    }

    pub fn hello(&self) -> &ControllerHello {
        &self.hello
    }

    pub fn handle(
        &mut self,
        client_session: Id128,
        request: ControlRequest,
    ) -> Result<ControlPayload, ControlError> {
        self.validate_generation(request.expected_generation)?;
        self.expire_uploads();
        self.monitor.expire(Instant::now());
        match request.command {
            ControlCommand::SubscribeJobResources { job_id } => {
                let job = self
                    .storage
                    .get_job(job_id)
                    .map_err(|e| invalid_request(&e.to_string()))?
                    .ok_or_else(|| invalid_request("job not found"))?;
                self.task_resources
                    .subscribe(client_session, &job, std::time::Instant::now())
                    .map_err(|e| invalid_request(&e))?;
                self.task_resources
                    .tick(&self.storage, &self.config, std::time::Instant::now());
                Ok(ControlPayload::JobResourcesSubscribed)
            }
            ControlCommand::JobResourceSnapshot { job_id } => {
                let job = self
                    .storage
                    .get_job(job_id)
                    .map_err(|e| invalid_request(&e.to_string()))?
                    .ok_or_else(|| invalid_request("job not found"))?;
                self.task_resources
                    .tick(&self.storage, &self.config, std::time::Instant::now());
                self.task_resources
                    .snapshot(client_session, &job, std::time::Instant::now())
                    .map(ControlPayload::JobResourceSnapshot)
                    .map_err(|e| invalid_request(&e))
            }
            ControlCommand::UnsubscribeJobResources => {
                self.task_resources.disconnect(client_session);
                Ok(ControlPayload::MonitorAcknowledged)
            }
            ControlCommand::Status => Ok(ControlPayload::Status(self.hello.clone())),
            ControlCommand::ClientDescriptor => {
                Ok(ControlPayload::ClientDescriptor(self.client_descriptor()))
            }
            ControlCommand::BeginMaintenance {
                operation_id,
                scope,
                journal_digest,
            } => {
                let manager = self.maintenance.as_mut().ok_or_else(|| {
                    maintenance_error("controller maintenance is not initialized")
                })?;
                let configured_nodes = self
                    .config
                    .nodes
                    .keys()
                    .filter_map(|id| NodeId::new(id.clone()).ok())
                    .collect::<std::collections::BTreeSet<_>>();
                manager
                    .begin(operation_id, scope, &journal_digest, &configured_nodes)
                    .map_err(maintenance_manager_error)?;
                if manager.scope().is_some_and(|scope| scope.is_cluster_wide()) {
                    // A cluster-wide config/storage change must not leave a
                    // partially uploaded script that can be finalized against
                    // the reloaded controller state.
                    self.uploads.clear();
                }
                Ok(ControlPayload::Maintenance(manager.inspect()))
            }
            ControlCommand::InspectMaintenance => Ok(ControlPayload::Maintenance(
                self.maintenance
                    .as_ref()
                    .and_then(|manager| manager.inspect()),
            )),
            ControlCommand::AbortMaintenance { ticket } => {
                let manager = self.maintenance.as_mut().ok_or_else(|| {
                    maintenance_error("controller maintenance is not initialized")
                })?;
                manager.abort(&ticket).map_err(maintenance_manager_error)?;
                Ok(ControlPayload::Maintenance(None))
            }
            ControlCommand::CompleteMaintenance { .. } => Err(maintenance_error(
                "maintenance completion must be coordinated by the controller runtime",
            )),
            ControlCommand::QueryAgentCompatibility { node_ids } => {
                if node_ids.len() > MAX_CONTROL_COMPATIBILITY_NODES {
                    return Err(invalid_request("too many node compatibility entries"));
                }
                let now = Instant::now();
                for node_id in &node_ids {
                    let view =
                        self.compatibility
                            .view(node_id, self.hello.config_generation, None, now);
                    let age = self
                        .compatibility
                        .age(node_id, self.hello.config_generation, now);
                    if view == CompatibilityView::Stale || age.is_none() {
                        self.compatibility_refresher
                            .request(node_id, self.hello.config_generation);
                    }
                }
                let records = node_ids
                    .into_iter()
                    .map(|node_id| {
                        let view = self.compatibility.view(
                            &node_id,
                            self.hello.config_generation,
                            None,
                            now,
                        );
                        let state = match view {
                            CompatibilityView::Current => AgentCompatibilityState::Current,
                            CompatibilityView::Mismatch => AgentCompatibilityState::Mismatch,
                            CompatibilityView::Unknown => AgentCompatibilityState::Unknown,
                            CompatibilityView::Stale => AgentCompatibilityState::Stale,
                        };
                        let age_ms = self
                            .compatibility
                            .age(&node_id, self.hello.config_generation, now)
                            .map(|age| age.as_millis().min(u64::MAX as u128) as u64);
                        AgentCompatibilityRecord {
                            node_id,
                            state,
                            age_ms,
                        }
                    })
                    .collect();
                Ok(ControlPayload::AgentCompatibility(records))
            }
            ControlCommand::PublishAgentCompatibility { entries } => {
                if entries.len() > MAX_CONTROL_COMPATIBILITY_NODES {
                    return Err(invalid_request("too many node compatibility entries"));
                }
                let mut seen = HashSet::with_capacity(entries.len());
                let now = Instant::now();
                let mut updates = Vec::with_capacity(entries.len());
                for entry in entries {
                    if !seen.insert(entry.node_id.clone()) {
                        return Err(invalid_request("duplicate node compatibility entry"));
                    }
                    if !self.config.nodes.contains_key(entry.node_id.as_str()) {
                        return Err(invalid_request(format!(
                            "node '{}' is not in the active cluster config",
                            entry.node_id
                        )));
                    }
                    if Duration::from_millis(entry.age_ms) > crate::compatibility::COMPATIBILITY_TTL
                    {
                        return Err(invalid_request(
                            "compatibility observation is older than the 60 second cache limit",
                        ));
                    }
                    let state = match entry.state {
                        AgentCompatibilityState::Current => CompatibilityState::Current,
                        AgentCompatibilityState::Mismatch => CompatibilityState::Mismatch,
                        AgentCompatibilityState::Unknown => CompatibilityState::Unknown,
                        AgentCompatibilityState::Stale => {
                            return Err(invalid_request(
                                "stale compatibility is a cache view and cannot be published",
                            ));
                        }
                    };
                    updates.push((entry.node_id, state, entry.boot_id, entry.age_ms));
                }
                let mut records = Vec::with_capacity(updates.len());
                for (node_id, state, boot_id, age_ms) in updates {
                    if !self.compatibility.publish(
                        &node_id,
                        self.hello.config_generation,
                        state,
                        boot_id,
                        now.checked_sub(Duration::from_millis(age_ms))
                            .unwrap_or(now),
                    ) {
                        return Err(ControlError {
                            code: ControlErrorCode::StaleGeneration,
                            message: "compatibility result belongs to an old config generation"
                                .into(),
                        });
                    }
                    records.push(AgentCompatibilityRecord {
                        node_id,
                        state: match state {
                            CompatibilityState::Current => AgentCompatibilityState::Current,
                            CompatibilityState::Mismatch => AgentCompatibilityState::Mismatch,
                            CompatibilityState::Unknown => AgentCompatibilityState::Unknown,
                        },
                        age_ms: Some(age_ms),
                    });
                }
                Ok(ControlPayload::AgentCompatibility(records))
            }
            ControlCommand::MonitorSnapshot { page } => {
                let total_pages = self
                    .config
                    .nodes
                    .len()
                    .div_ceil(MAX_CONTROL_MONITOR_NODES)
                    .max(1);
                if page >= total_pages {
                    return Err(invalid_request("monitor snapshot page is out of range"));
                }
                let now = Instant::now();
                if self.last_monitor_job_counts_at.is_none_or(|sampled_at| {
                    now.saturating_duration_since(sampled_at) >= Duration::from_secs(1)
                }) {
                    self.refresh_monitor_job_counts()?;
                    self.last_monitor_job_counts_at = Some(now);
                }
                let snapshot = self
                    .monitor
                    .snapshot(self.hello.config_generation, page, now);
                Ok(ControlPayload::MonitorSnapshot(snapshot))
            }
            ControlCommand::SubscribeMonitor { node_ids } => {
                if node_ids.len() > MAX_CONTROL_MONITOR_SUBSCRIPTION_NODES {
                    return Err(invalid_request("too many monitor subscription nodes"));
                }
                let mut seen = HashSet::with_capacity(node_ids.len());
                for node_id in &node_ids {
                    if !seen.insert(node_id.clone()) {
                        return Err(invalid_request("duplicate monitor subscription node"));
                    }
                    if !self.config.nodes.contains_key(node_id.as_str()) {
                        return Err(invalid_request(format!(
                            "node '{}' is not in the active cluster config",
                            node_id
                        )));
                    }
                }
                self.monitor
                    .subscribe(client_session, node_ids, Instant::now());
                Ok(ControlPayload::MonitorSubscribed)
            }
            ControlCommand::WatchProcesses { node_id } => {
                if node_id
                    .as_ref()
                    .is_some_and(|node_id| !self.config.nodes.contains_key(node_id.as_str()))
                {
                    return Err(invalid_request("process watch node is not configured"));
                }
                if !self
                    .monitor
                    .watch_processes(client_session, node_id, Instant::now())
                {
                    return Err(invalid_request(
                        "process watch requires an active monitor subscription for that node",
                    ));
                }
                Ok(ControlPayload::MonitorAcknowledged)
            }
            ControlCommand::BeginSnapshot {
                upload_id,
                size_bytes,
                sha256,
            } => {
                self.require_snapshot_upload_allowed()?;
                if size_bytes > MAX_SNAPSHOT_BYTES {
                    return Err(invalid_request("script exceeds the 8 MiB limit"));
                }
                if self
                    .uploads
                    .keys()
                    .any(|(session, _)| *session == client_session)
                {
                    return Err(conflict(
                        "a snapshot upload is already active on this connection",
                    ));
                }
                if self.uploads.len() >= MAX_ACTIVE_UPLOADS {
                    return Err(ControlError {
                        code: ControlErrorCode::Busy,
                        message: "controller is handling the maximum number of script uploads"
                            .into(),
                    });
                }
                let assembler = ChunkAssembler::new(size_bytes, &sha256)
                    .map_err(|error| invalid_request(error.to_string()))?;
                self.uploads.insert(
                    (client_session, upload_id),
                    SnapshotUpload {
                        assembler,
                        expires_at: Instant::now() + SNAPSHOT_UPLOAD_TTL,
                    },
                );
                Ok(ControlPayload::SnapshotProgress { offset: 0 })
            }
            ControlCommand::PutSnapshotChunk {
                upload_id,
                offset,
                bytes,
            } => {
                self.require_snapshot_upload_allowed()?;
                if bytes.len() > MAX_CONTROL_SNAPSHOT_CHUNK_BYTES {
                    return Err(invalid_request("script chunk exceeds 256 KiB"));
                }
                let upload = self
                    .uploads
                    .get_mut(&(client_session, upload_id))
                    .ok_or_else(|| invalid_request("script upload is absent or expired"))?;
                let offset = upload
                    .assembler
                    .push(offset, &bytes)
                    .map_err(|error| invalid_request(error.to_string()))?;
                upload.expires_at = Instant::now() + SNAPSHOT_UPLOAD_TTL;
                Ok(ControlPayload::SnapshotProgress { offset })
            }
            ControlCommand::FinishSnapshot { upload_id } => {
                self.require_snapshot_upload_allowed()?;
                let upload = self
                    .uploads
                    .remove(&(client_session, upload_id))
                    .ok_or_else(|| invalid_request("script upload is absent or expired"))?;
                let bytes = upload
                    .assembler
                    .finish()
                    .map_err(|error| invalid_request(error.to_string()))?;
                let snapshot = self.storage.stage_snapshot(&bytes).map_err(storage_error)?;
                Ok(ControlPayload::SnapshotFinished(snapshot))
            }
            ControlCommand::AbortSnapshot { upload_id } => {
                self.uploads.remove(&(client_session, upload_id));
                Ok(ControlPayload::SnapshotProgress { offset: 0 })
            }
            ControlCommand::Submit {
                request_id,
                spec,
                inline_snapshot,
            } => {
                self.require_submission_allowed(&spec)?;
                if let Some(bytes) = inline_snapshot {
                    self.require_snapshot_upload_allowed()?;
                    if bytes.len() > MAX_INLINE_SNAPSHOT_BYTES {
                        return Err(invalid_request(
                            "inline script exceeds the 64 KiB limit; use chunked upload",
                        ));
                    }
                    let expected = spec.snapshot.as_ref().ok_or_else(|| {
                        invalid_request("inline snapshot provided without snapshot metadata")
                    })?;
                    if bytes.len() as u64 != expected.size_bytes {
                        return Err(invalid_request(
                            "inline script size does not match snapshot metadata",
                        ));
                    }
                    let actual_sha = macluster_protocol::framing::sha256_hex(&bytes)
                        .map_err(|error| invalid_request(error.to_string()))?;
                    if actual_sha != expected.sha256 {
                        return Err(invalid_request(
                            "inline script digest does not match snapshot metadata",
                        ));
                    }
                    let staged = self.storage.stage_snapshot(&bytes).map_err(storage_error)?;
                    if staged != *expected {
                        return Err(invalid_request(
                            "staged inline snapshot does not match snapshot metadata",
                        ));
                    }
                }
                let record = admit_submission(&self.storage, &self.config, request_id, spec)
                    .map_err(admission_error)?;
                Ok(ControlPayload::Submission(record))
            }
            ControlCommand::LookupRequest { request_id } => self
                .storage
                .get_job_by_request_id(request_id)
                .map(ControlPayload::Lookup)
                .map_err(storage_error),
            ControlCommand::LookupJob { job_id } => self
                .storage
                .get_job(job_id)
                .map(|job| {
                    job.map(ControlPayload::Job)
                        .ok_or_else(|| invalid_request(format!("job {job_id} was not found")))
                })
                .map_err(storage_error)?,
            ControlCommand::QueryJobs {
                offset,
                limit,
                state,
                active_only,
            } => {
                if limit == 0 || limit > MAX_CONTROL_JOB_PAGE {
                    return Err(invalid_request(
                        "job query page size must be between 1 and 256",
                    ));
                }
                let jobs = if active_only {
                    self.storage
                        .list_active_jobs_page(offset, limit)
                        .map_err(storage_error)?
                } else {
                    self.storage
                        .list_jobs_page(state, offset, limit)
                        .map_err(storage_error)?
                };
                let next_offset =
                    (jobs.len() == limit).then_some(offset.saturating_add(jobs.len()));
                Ok(ControlPayload::Jobs(JobPage { jobs, next_offset }))
            }
            ControlCommand::QueryQueues => {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    .min(u64::MAX as u128) as u64;
                let liveness = crate::liveness::read(self.storage.root(), &self.config.share_uuid)
                    .unwrap_or_default();
                let counts = self
                    .storage
                    .queue_job_counts()
                    .map_err(storage_error)?
                    .into_iter()
                    .map(|counts| (counts.queue.clone(), counts))
                    .collect::<HashMap<_, _>>();
                let queues = self
                    .config
                    .queues
                    .keys()
                    .map(|name| {
                        let counts = counts.get(name);
                        QueueSummary {
                            name: name.clone(),
                            nodes: self
                                .config
                                .queue_compute_nodes(name)
                                .into_iter()
                                .filter(|node_id| {
                                    let Some(node) = self.config.nodes.get(node_id) else {
                                        return false;
                                    };
                                    let expected_identity =
                                        node.machine_uuid.as_deref().unwrap_or(node.host.as_str());
                                    liveness.get(node_id).is_some_and(|record| {
                                        record.was_recently_reachable(expected_identity, now_ms)
                                    })
                                })
                                .collect(),
                            pending: counts.map_or(0, |counts| counts.pending),
                            running: counts.map_or(0, |counts| counts.running),
                            completed: counts.map_or(0, |counts| counts.completed),
                            failed: counts.map_or(0, |counts| counts.failed),
                        }
                    })
                    .collect();
                Ok(ControlPayload::Queues(queues))
            }
            ControlCommand::CancelJob { job_id, force } => self
                .storage
                .request_cancel(job_id, force)
                .map(ControlPayload::Job)
                .map_err(storage_error),
            ControlCommand::ReconcileNode { .. } => Err(invalid_request(
                "node reconciliation requests must be handled by the controller runtime",
            )),
            ControlCommand::FanControl { .. } => Err(invalid_request(
                "fan control must be coordinated by the controller runtime",
            )),
        }
    }

    fn client_descriptor(&self) -> ClientDescriptor {
        let current_exe = env::current_exe().unwrap_or_default();
        let home = env::var_os("HOME").map(PathBuf::from);
        let controller_binary = preferred_controller_binary(&current_exe, home.as_deref())
            .to_str()
            .map(str::to_owned)
            .unwrap_or_default();
        ClientDescriptor {
            cluster_uuid: self.config.share_uuid.to_ascii_lowercase(),
            cluster_name: self.config.name.clone(),
            default_queue: self.config.default_queue.clone(),
            config_generation: self.hello.config_generation,
            controller_build_id: self.hello.build_id.clone(),
            controller_binary,
            controller_uid: self.hello.uid,
            capabilities: self.hello.capabilities.clone(),
            primary_mount_root: self.config.shared_root.display().to_string(),
            primary_source_root: self.config.primary_source_root().display().to_string(),
            primary_source_host: self
                .config
                .nodes
                .get(self.config.storage_server.as_str())
                .map(|node| node.host.clone())
                .unwrap_or_default(),
            shares: self
                .config
                .shares
                .iter()
                .map(|(id, share)| ClientShareDescriptor {
                    id: id.clone(),
                    server: share.server.clone(),
                    protocol: share.protocol.to_string(),
                    source_root: share.source_root.display().to_string(),
                    server_host: self
                        .config
                        .nodes
                        .get(share.server.as_str())
                        .map(|node| node.host.clone())
                        .unwrap_or_default(),
                    mount_root: share.mount_root.display().to_string(),
                    share_uuid: share.share_uuid.clone(),
                    smb_user: share.smb_user.clone(),
                })
                .collect(),
            queues: self
                .config
                .queues
                .iter()
                .filter_map(|(name, queue)| {
                    Some(ClientQueueDescriptor {
                        name: name.parse().ok()?,
                        nodes: queue
                            .nodes
                            .iter()
                            .filter_map(|node| node.parse().ok())
                            .collect(),
                    })
                })
                .collect(),
        }
    }

    pub(crate) fn validate_generation(
        &self,
        expected_generation: Option<u64>,
    ) -> Result<(), ControlError> {
        if expected_generation.is_some_and(|generation| generation != self.hello.config_generation)
        {
            return Err(ControlError {
                code: ControlErrorCode::StaleGeneration,
                message: "controller configuration changed; reconnect and retry".into(),
            });
        }
        Ok(())
    }

    pub fn disconnect(&mut self, client_session: Id128) {
        self.uploads
            .retain(|(session, _), _| *session != client_session);
        self.monitor.disconnect(client_session);
        self.task_resources.disconnect(client_session);
    }

    pub fn expire_monitor_subscriptions(&mut self, now: Instant) {
        self.monitor.expire(now);
        self.task_resources.tick(&self.storage, &self.config, now);
    }

    fn require_ready(&self) -> Result<(), ControlError> {
        if self.hello.lifecycle == ControllerLifecycle::Ready {
            Ok(())
        } else {
            Err(ControlError {
                code: ControlErrorCode::Maintenance,
                message: format!(
                    "controller is {:?}; retry after recovery or maintenance completes",
                    self.hello.lifecycle
                ),
            })
        }
    }

    fn require_snapshot_upload_allowed(&self) -> Result<(), ControlError> {
        self.require_ready()?;
        if self
            .maintenance_scope()
            .is_some_and(|scope| scope.is_cluster_wide())
        {
            return Err(maintenance_error(
                "cluster maintenance is draining; retry script upload after it completes",
            ));
        }
        Ok(())
    }

    fn require_submission_allowed(
        &self,
        spec: &macluster_protocol::types::JobSpec,
    ) -> Result<(), ControlError> {
        self.require_ready()?;
        let Some(scope) = self.maintenance_scope() else {
            return Ok(());
        };
        let scoped_nodes = match scope {
            MaintenanceScope::Cluster | MaintenanceScope::ClusterExceptUnreachable(_) => {
                return Err(maintenance_error(
                    "cluster maintenance is draining; retry submission after it completes",
                ));
            }
            MaintenanceScope::Nodes(nodes) => nodes,
            MaintenanceScope::NamedShare(_) | MaintenanceScope::StorageProvider(_) => return Ok(()),
        };
        let scoped = scoped_nodes
            .iter()
            .map(NodeId::as_str)
            .collect::<HashSet<_>>();
        if spec
            .node
            .as_ref()
            .is_some_and(|node| scoped.contains(node.as_str()))
        {
            return Err(maintenance_error(
                "the requested compute node is under maintenance; retry after it completes",
            ));
        }

        // Keep a queue usable when it has an unaffected worker, while
        // preventing new requests from piling up behind a queue whose only
        // eligible nodes are being drained.
        if self.config.queues.contains_key(spec.queue.as_str()) {
            let available = self.config.queue_compute_nodes(spec.queue.as_str());
            if !available.is_empty()
                && available
                    .iter()
                    .all(|node_id| scoped.contains(node_id.as_str()))
            {
                return Err(maintenance_error(format!(
                    "queue '{}' has no compute nodes outside maintenance; retry after it completes",
                    spec.queue
                )));
            }
        }
        Ok(())
    }

    fn expire_uploads(&mut self) {
        let now = Instant::now();
        self.uploads.retain(|_, upload| upload.expires_at > now);
    }

    fn refresh_monitor_job_counts(&mut self) -> Result<(), ControlError> {
        let job_counts = self.storage.monitor_job_counts().map_err(storage_error)?;
        let mut counts = self
            .config
            .nodes
            .keys()
            .filter_map(|id| NodeId::new(id.clone()).ok())
            .map(|node_id| (node_id, (0_u32, 0_u32)))
            .collect::<std::collections::HashMap<_, _>>();
        for (queue, pending) in job_counts.pending_by_queue {
            for target in self.config.queue_compute_nodes(&queue) {
                if let Ok(node_id) = NodeId::new(target)
                    && let Some((_, waiting)) = counts.get_mut(&node_id)
                {
                    *waiting = waiting.saturating_add(pending);
                }
            }
        }
        for (target, pending) in job_counts.pending_by_node {
            if let Ok(node_id) = NodeId::new(target)
                && let Some((_, waiting)) = counts.get_mut(&node_id)
            {
                *waiting = waiting.saturating_add(pending);
            }
        }
        for (target, running) in job_counts.running_by_node {
            if let Ok(node_id) = NodeId::new(target)
                && let Some((count, _)) = counts.get_mut(&node_id)
            {
                *count = count.saturating_add(running);
            }
        }
        self.monitor.update_job_counts(counts);
        Ok(())
    }
}

fn preferred_controller_binary(current_exe: &Path, home: Option<&Path>) -> PathBuf {
    let mut candidates = Vec::new();
    if let Some(home) = home {
        candidates.push(home.join(".local/bin/macluster"));
        candidates.push(home.join(".macluster/bin/macluster"));
    }
    candidates.extend([
        PathBuf::from("/usr/local/bin/macluster"),
        PathBuf::from("/opt/homebrew/bin/macluster"),
    ]);
    candidates
        .into_iter()
        .find(|candidate| {
            fs::metadata(candidate).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
        .unwrap_or_else(|| current_exe.to_path_buf())
}

pub(crate) fn invalid_request(message: impl Into<String>) -> ControlError {
    ControlError {
        code: ControlErrorCode::InvalidRequest,
        message: message.into(),
    }
}

fn conflict(message: impl Into<String>) -> ControlError {
    ControlError {
        code: ControlErrorCode::Conflict,
        message: message.into(),
    }
}

pub(crate) fn maintenance_error(message: impl Into<String>) -> ControlError {
    ControlError {
        code: ControlErrorCode::Maintenance,
        message: message.into(),
    }
}

fn maintenance_manager_error(error: crate::maintenance::MaintenanceError) -> ControlError {
    let code = match &error {
        crate::maintenance::MaintenanceError::Busy(_) => ControlErrorCode::Busy,
        crate::maintenance::MaintenanceError::StaleTicket => ControlErrorCode::StaleGeneration,
        crate::maintenance::MaintenanceError::CandidateChanged
        | crate::maintenance::MaintenanceError::JournalChanged => ControlErrorCode::Conflict,
        crate::maintenance::MaintenanceError::UnknownNode(_)
        | crate::maintenance::MaintenanceError::DuplicateNode
        | crate::maintenance::MaintenanceError::EmptyScope => ControlErrorCode::InvalidRequest,
        _ => ControlErrorCode::Maintenance,
    };
    ControlError {
        code,
        message: error.to_string(),
    }
}

fn admission_error(error: AdmissionError) -> ControlError {
    let code = match &error {
        AdmissionError::Storage(SubmitError::RequestConflict) => ControlErrorCode::Conflict,
        AdmissionError::Storage(_) => ControlErrorCode::Unavailable,
        AdmissionError::StorageNamespace
        | AdmissionError::UnknownQueue(_)
        | AdmissionError::NodeNotCompute(_)
        | AdmissionError::UnknownRequiredShare(_)
        | AdmissionError::NodeNotInQueue { .. }
        | AdmissionError::InvalidSharedPath { .. } => ControlErrorCode::InvalidRequest,
    };
    ControlError {
        code,
        message: error.to_string(),
    }
}

fn storage_error(error: SubmitError) -> ControlError {
    let code = match &error {
        SubmitError::RequestConflict => ControlErrorCode::Conflict,
        SubmitError::NotFound(_) => ControlErrorCode::InvalidRequest,
        SubmitError::SnapshotTooLarge
        | SubmitError::SnapshotMismatch
        | SubmitError::MissingSnapshot
        | SubmitError::InvalidPageSize => ControlErrorCode::InvalidRequest,
        _ => ControlErrorCode::Unavailable,
    };
    ControlError {
        code,
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use macluster_core::{config::ClusterConfig, storage::Storage};
    use macluster_protocol::{
        control::{
            AgentCompatibilityState, AgentCompatibilityUpdate, ControlRequest, ControllerLifecycle,
            MaintenanceScope,
        },
        identifiers::{ControllerUuid, Id128, NodeId, QueueName, RequestId},
        types::{ControllerEpoch, JobMode, JobSpec},
    };

    use super::{ControlApi, ControlCommand, ControlErrorCode, ControlPayload};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("macluster-compat-api-{}", Id128::random()));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn config(&self) -> ClusterConfig {
            ClusterConfig::parse(&format!(
                "[cluster]\nname=\"compat\"\ndefault_queue=\"q\"\nlogin_node=\"login\"\nshared_root=\"{}\"\nshare_uuid=\"f779bcf5-ea85-5caa-9579-74b395f3cce5\"\nstorage_server=\"login\"\nprotocol_version=1\n[queues.q]\nnodes=[]\nscheduler=\"fifo\"\n[nodes.login]\nhost=\"127.0.0.1\"\ntransport=\"local\"\nmachine_uuid=\"4c0f4722-1130-50cf-ae36-55ff1abb5146\"\nexecution_uid={}\n",
                self.0.display(),
                unsafe { libc::geteuid() }
            ))
            .unwrap()
        }

        fn api(&self) -> ControlApi {
            let config = self.config();
            let storage = Storage::open(self.0.join("state")).unwrap();
            let hello = macluster_protocol::control::ControllerHello {
                protocol_version: macluster_protocol::control::CONTROL_PROTOCOL_VERSION,
                binding_digest: "b".repeat(64),
                namespace: config.share_uuid.clone(),
                uid: unsafe { libc::geteuid() },
                build_id: "test".into(),
                capabilities: vec![
                    macluster_protocol::control::INLINE_SNAPSHOT_FEATURE.into(),
                    "agent.compatibility.v1".into(),
                    "monitor.v1".into(),
                ],
                controller_epoch: ControllerEpoch {
                    controller_uuid: ControllerUuid::random(),
                    epoch: 1,
                },
                config_generation: 12,
                lifecycle: ControllerLifecycle::Ready,
            };
            ControlApi::new(config, storage, hello)
        }

        fn maintenance_api(&self) -> (ControlApi, ClusterConfig, PathBuf, PathBuf) {
            let config_text = format!(
                "[cluster]\nname=\"compat\"\ndefault_queue=\"q\"\nlogin_node=\"login\"\nshared_root=\"{}\"\nshare_uuid=\"240edfcc-0fe5-4fa8-a83a-29c6ede02b42\"\nstorage_server=\"login\"\nprotocol_version=1\n[queues.q]\nnodes=[\"worker-a\",\"worker-b\"]\nscheduler=\"fifo\"\n[nodes.login]\nhost=\"127.0.0.1\"\ntransport=\"local\"\nmachine_uuid=\"4c0f4722-1130-50cf-ae36-55ff1abb5146\"\nexecution_uid={}\n[nodes.worker-a]\nhost=\"192.0.2.50\"\ntransport=\"ssh\"\nremote_binary=\"/tmp/macluster\"\nssh_user=\"worker\"\n[nodes.worker-b]\nhost=\"192.0.2.51\"\ntransport=\"ssh\"\nremote_binary=\"/tmp/macluster\"\nssh_user=\"worker\"\n",
                self.0.display(),
                unsafe { libc::geteuid() }
            );
            let config = ClusterConfig::parse(&config_text).unwrap();
            let config_path = self.0.join("config.toml");
            fs::write(&config_path, config_text.as_bytes()).unwrap();
            let state_dir = self.0.join("controller-state");
            fs::create_dir_all(&state_dir).unwrap();
            let config_digest =
                macluster_protocol::framing::sha256_hex(config_text.as_bytes()).unwrap();
            let binding_digest = "b".repeat(64);
            let maintenance = crate::maintenance::MaintenanceCoordinator::open(
                &state_dir,
                &binding_digest,
                &config_digest,
            )
            .unwrap();
            let hello = macluster_protocol::control::ControllerHello {
                protocol_version: macluster_protocol::control::CONTROL_PROTOCOL_VERSION,
                binding_digest,
                namespace: config.share_uuid.clone(),
                uid: unsafe { libc::geteuid() },
                build_id: "test".into(),
                capabilities: vec!["maintenance.v1".into()],
                controller_epoch: ControllerEpoch {
                    controller_uuid: ControllerUuid::random(),
                    epoch: 1,
                },
                config_generation: 0,
                lifecycle: ControllerLifecycle::Ready,
            };
            let storage = Storage::open(&state_dir).unwrap();
            (
                ControlApi::new_with_maintenance(
                    config.clone(),
                    storage,
                    hello,
                    config_path.clone(),
                    maintenance,
                ),
                config,
                state_dir,
                config_path,
            )
        }

        fn job_spec(&self, config: &ClusterConfig, node: Option<NodeId>) -> JobSpec {
            JobSpec {
                storage_namespace: Some(Id128::parse(&config.share_uuid).unwrap()),
                required_shares: Some(Vec::new()),
                queue: QueueName::new("q").unwrap(),
                node,
                name: "maintenance admission".into(),
                cwd: self.0.display().to_string(),
                stdout_path: self.0.join("stdout.log").display().to_string(),
                stderr_path: self.0.join("stderr.log").display().to_string(),
                walltime_secs: None,
                env: Default::default(),
                mode: JobMode::Interactive,
                snapshot: None,
            }
        }

        fn begin_maintenance(&self, api: &mut ControlApi, scope: MaintenanceScope) {
            let journal_digest = api
                .maintenance
                .as_ref()
                .unwrap()
                .node_admin_journal_digest()
                .unwrap();
            api.handle(
                Id128::random(),
                request(ControlCommand::BeginMaintenance {
                    operation_id: Id128::random(),
                    scope,
                    journal_digest,
                }),
            )
            .unwrap();
            api.refresh_maintenance_blockers(Vec::new());
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn request(command: ControlCommand) -> ControlRequest {
        ControlRequest {
            request_id: RequestId(Id128::random()),
            expected_generation: None,
            command,
        }
    }

    #[test]
    fn task_resource_queries_require_a_live_subscription_on_the_same_session() {
        let fixture = Fixture::new();
        let mut api = fixture.api();
        let job = api
            .storage
            .submit_once(
                RequestId(Id128::random()),
                fixture.job_spec(&fixture.config(), None),
            )
            .unwrap();
        let a = Id128::random();
        let b = Id128::random();
        assert!(
            api.handle(
                a,
                request(ControlCommand::SubscribeJobResources { job_id: 99999 })
            )
            .is_err()
        );
        assert!(matches!(
            api.handle(
                a,
                request(ControlCommand::SubscribeJobResources { job_id: job.id })
            )
            .unwrap(),
            ControlPayload::JobResourcesSubscribed
        ));
        assert!(
            api.handle(
                b,
                request(ControlCommand::JobResourceSnapshot { job_id: job.id })
            )
            .is_err()
        );
        let ControlPayload::JobResourceSnapshot(snapshot) = api
            .handle(
                a,
                request(ControlCommand::JobResourceSnapshot { job_id: job.id }),
            )
            .unwrap()
        else {
            panic!("snapshot required")
        };
        assert_eq!(snapshot.state, macluster_protocol::types::JobState::Pending);
        assert!(snapshot.sample.is_none());
        api.disconnect(a);
        assert!(
            api.handle(
                a,
                request(ControlCommand::JobResourceSnapshot { job_id: job.id })
            )
            .is_err()
        );
    }

    #[test]
    fn api_rejects_a_stale_generation_after_request_has_been_queued() {
        let fixture = Fixture::new();
        let mut api = fixture.api();
        let mut request = request(ControlCommand::Status);
        request.expected_generation = Some(api.hello.config_generation - 1);

        let error = api.handle(Id128::random(), request).unwrap_err();

        assert_eq!(error.code, ControlErrorCode::StaleGeneration);
        assert!(error.message.contains("reconnect"));
    }

    #[test]
    fn controller_client_descriptor_excludes_ssh_and_private_keys() {
        let fixture = Fixture::new();
        let config = ClusterConfig::parse(&format!(
            "[cluster]\nname=\"multi-entry\"\nlogin_node=\"login\"\ndefault_queue=\"compute\"\nshared_root=\"{}\"\nshare_uuid=\"f779bcf5-ea85-5caa-9579-74b395f3cce5\"\nstorage_server=\"login\"\nprotocol_version=1\n[queues.compute]\nnodes=[\"worker-a\"]\nscheduler=\"fifo\"\n[nodes.login]\nhost=\"127.0.0.1\"\ntransport=\"local\"\nmachine_uuid=\"4c0f4722-1130-50cf-ae36-55ff1abb5146\"\nexecution_uid={}\n[nodes.worker-a]\nhost=\"192.0.2.50\"\ntransport=\"ssh\"\nremote_binary=\"/tmp/macluster\"\nssh_user=\"worker\"\n[shares.tools]\nserver=\"login\"\nsource_root=\"/opt/homebrew\"\nmount_root=\"/opt/homebrew\"\nshare_uuid=\"82d02835-f6ab-52b4-aaab-f90cafde9981\"\n",
            fixture.0.display(),
            unsafe { libc::geteuid() }
        ))
        .unwrap();
        let storage = Storage::open(fixture.0.join("descriptor-state")).unwrap();
        let hello = macluster_protocol::control::ControllerHello {
            protocol_version: macluster_protocol::control::CONTROL_PROTOCOL_VERSION,
            binding_digest: "b".repeat(64),
            namespace: config.share_uuid.clone(),
            uid: unsafe { libc::geteuid() },
            build_id: "macluster/test".into(),
            capabilities: vec![macluster_protocol::control::MULTI_ENTRY_CLIENT_FEATURE.into()],
            controller_epoch: ControllerEpoch {
                controller_uuid: ControllerUuid::random(),
                epoch: 1,
            },
            config_generation: 23,
            lifecycle: ControllerLifecycle::Ready,
        };
        let mut api = ControlApi::new(config, storage, hello);

        let ControlPayload::ClientDescriptor(descriptor) = api
            .handle(Id128::random(), request(ControlCommand::ClientDescriptor))
            .unwrap()
        else {
            panic!("client descriptor response required")
        };

        assert_eq!(descriptor.cluster_name, "multi-entry");
        assert_eq!(descriptor.config_generation, 23);
        assert_eq!(descriptor.queues[0].name.as_str(), "compute");
        assert_eq!(descriptor.queues[0].nodes[0].as_str(), "worker-a");
        assert_eq!(descriptor.shares[0].id, "tools");
        assert_eq!(descriptor.shares[0].mount_root, "/opt/homebrew");
        assert!(
            descriptor
                .capabilities
                .iter()
                .any(|feature| feature == macluster_protocol::control::MULTI_ENTRY_CLIENT_FEATURE)
        );
        let encoded = serde_json::to_string(&descriptor).unwrap();
        for forbidden in [
            "ssh_user",
            "remote_binary",
            "machine_uuid",
            "cluster-update",
        ] {
            assert!(!encoded.contains(forbidden), "{encoded}");
        }
    }

    #[test]
    fn compatibility_is_shared_with_freshness_and_unknown_is_not_current() {
        let fixture = Fixture::new();
        let mut api = fixture.api();
        let node_id: NodeId = "login".parse().unwrap();
        api.handle(
            Id128::random(),
            request(ControlCommand::PublishAgentCompatibility {
                entries: vec![AgentCompatibilityUpdate {
                    node_id: node_id.clone(),
                    state: AgentCompatibilityState::Mismatch,
                    boot_id: Some("boot-1".into()),
                    age_ms: 0,
                }],
            }),
        )
        .unwrap();
        let response = api
            .handle(
                Id128::random(),
                request(ControlCommand::QueryAgentCompatibility {
                    node_ids: vec![node_id.clone()],
                }),
            )
            .unwrap();
        let ControlPayload::AgentCompatibility(records) = response else {
            panic!("unexpected control response")
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].node_id, node_id);
        assert_eq!(records[0].state, AgentCompatibilityState::Mismatch);
        assert_eq!(records[0].age_ms, Some(0));

        let missing: NodeId = "unconfigured".parse().unwrap();
        let response = api
            .handle(
                Id128::random(),
                request(ControlCommand::QueryAgentCompatibility {
                    node_ids: vec![missing],
                }),
            )
            .unwrap();
        let ControlPayload::AgentCompatibility(records) = response else {
            panic!("unexpected control response")
        };
        assert_eq!(records[0].state, AgentCompatibilityState::Unknown);
    }

    #[test]
    fn invalid_compatibility_batch_does_not_partially_update_the_cache() {
        let fixture = Fixture::new();
        let mut api = fixture.api();
        let error = api
            .handle(
                Id128::random(),
                request(ControlCommand::PublishAgentCompatibility {
                    entries: vec![
                        AgentCompatibilityUpdate {
                            node_id: "login".parse().unwrap(),
                            state: AgentCompatibilityState::Mismatch,
                            boot_id: None,
                            age_ms: 0,
                        },
                        AgentCompatibilityUpdate {
                            node_id: "unconfigured".parse().unwrap(),
                            state: AgentCompatibilityState::Current,
                            boot_id: None,
                            age_ms: 0,
                        },
                    ],
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, ControlErrorCode::InvalidRequest);

        let response = api
            .handle(
                Id128::random(),
                request(ControlCommand::QueryAgentCompatibility {
                    node_ids: vec!["login".parse().unwrap()],
                }),
            )
            .unwrap();
        let ControlPayload::AgentCompatibility(records) = response else {
            panic!("unexpected control response")
        };
        assert_eq!(records[0].state, AgentCompatibilityState::Unknown);
    }

    #[test]
    fn stale_compatibility_cannot_be_published_as_an_observation() {
        let fixture = Fixture::new();
        let mut api = fixture.api();
        let error = api
            .handle(
                Id128::random(),
                request(ControlCommand::PublishAgentCompatibility {
                    entries: vec![AgentCompatibilityUpdate {
                        node_id: "login".parse().unwrap(),
                        state: AgentCompatibilityState::Stale,
                        boot_id: None,
                        age_ms: 60_001,
                    }],
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, ControlErrorCode::InvalidRequest);
    }

    #[test]
    fn cluster_maintenance_blocks_new_snapshot_uploads_and_submissions() {
        let fixture = Fixture::new();
        let (mut api, config, _, _) = fixture.maintenance_api();
        fixture.begin_maintenance(&mut api, MaintenanceScope::Cluster);

        let error = api
            .handle(
                Id128::random(),
                request(ControlCommand::BeginSnapshot {
                    upload_id: Id128::random(),
                    size_bytes: 1,
                    sha256: macluster_protocol::framing::sha256_hex(b"x").unwrap(),
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, ControlErrorCode::Maintenance);

        let error = api
            .handle(
                Id128::random(),
                request(ControlCommand::Submit {
                    request_id: RequestId(Id128::random()),
                    spec: fixture.job_spec(&config, None),
                    inline_snapshot: None,
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, ControlErrorCode::Maintenance);
    }

    #[test]
    fn scoped_maintenance_blocks_only_jobs_that_require_scoped_nodes() {
        let fixture = Fixture::new();
        let (mut api, config, _, _) = fixture.maintenance_api();
        fixture.begin_maintenance(
            &mut api,
            MaintenanceScope::Nodes(vec!["worker-a".parse().unwrap()]),
        );

        let error = api
            .handle(
                Id128::random(),
                request(ControlCommand::Submit {
                    request_id: RequestId(Id128::random()),
                    spec: fixture.job_spec(&config, Some("worker-a".parse().unwrap())),
                    inline_snapshot: None,
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, ControlErrorCode::Maintenance);

        let response = api
            .handle(
                Id128::random(),
                request(ControlCommand::Submit {
                    request_id: RequestId(Id128::random()),
                    spec: fixture.job_spec(&config, None),
                    inline_snapshot: None,
                }),
            )
            .unwrap();
        assert!(matches!(response, ControlPayload::Submission(_)));
    }

    #[test]
    fn monitor_subscription_and_details_are_bound_to_ipc_session() {
        let fixture = Fixture::new();
        let mut api = fixture.api();
        let session = Id128::random();
        let login: NodeId = "login".parse().unwrap();

        assert!(matches!(
            api.handle(
                session,
                request(ControlCommand::SubscribeMonitor {
                    node_ids: vec![login.clone()],
                }),
            )
            .unwrap(),
            ControlPayload::MonitorSubscribed
        ));
        assert!(matches!(
            api.handle(
                session,
                request(ControlCommand::WatchProcesses {
                    node_id: Some(login.clone()),
                }),
            )
            .unwrap(),
            ControlPayload::MonitorAcknowledged
        ));
        let snapshot = api
            .handle(
                session,
                request(ControlCommand::MonitorSnapshot { page: 0 }),
            )
            .unwrap();
        let ControlPayload::MonitorSnapshot(snapshot) = snapshot else {
            panic!("unexpected control response")
        };
        assert_eq!(snapshot.total_pages, 1);
        assert!(snapshot.nodes.iter().all(|row| row.node_id == login));

        api.disconnect(session);
        let error = api
            .handle(
                session,
                request(ControlCommand::WatchProcesses {
                    node_id: Some(login),
                }),
            )
            .unwrap_err();
        assert_eq!(error.code, ControlErrorCode::InvalidRequest);
    }

    #[test]
    fn monitor_counts_unpinned_pending_tasks_on_every_node_in_their_queue() {
        use std::collections::BTreeMap;

        use macluster_protocol::{
            identifiers::QueueName,
            types::{JobMode, JobSpec},
        };

        let fixture = Fixture::new();
        let config = ClusterConfig::parse(&format!(
            "[cluster]\nname=\"monitor-counts\"\ndefault_queue=\"q\"\nlogin_node=\"login\"\nshared_root=\"{}\"\nshare_uuid=\"f779bcf5-ea85-5caa-9579-74b395f3cce5\"\nstorage_server=\"login\"\nprotocol_version=1\n[queues.q]\nnodes=[\"worker-a\",\"worker-b\"]\nscheduler=\"fifo\"\n[nodes.login]\nhost=\"127.0.0.1\"\ntransport=\"local\"\nmachine_uuid=\"4c0f4722-1130-50cf-ae36-55ff1abb5146\"\nexecution_uid={}\n[nodes.worker-a]\nhost=\"192.0.2.50\"\ntransport=\"ssh\"\nremote_binary=\"/tmp/macluster\"\nssh_user=\"worker\"\n[nodes.worker-b]\nhost=\"192.0.2.51\"\ntransport=\"ssh\"\nremote_binary=\"/tmp/macluster\"\nssh_user=\"worker\"\n",
            fixture.0.display(),
            unsafe { libc::geteuid() }
        ))
        .unwrap();
        let storage = Storage::open(fixture.0.join("state")).unwrap();
        storage
            .submit_once(
                RequestId(Id128::random()),
                JobSpec {
                    storage_namespace: Some(Id128::parse(&config.share_uuid).unwrap()),
                    required_shares: Some(Vec::new()),
                    queue: QueueName::new("q").unwrap(),
                    node: None,
                    name: "pending".into(),
                    cwd: fixture.0.display().to_string(),
                    stdout_path: fixture.0.join("out.log").display().to_string(),
                    stderr_path: fixture.0.join("err.log").display().to_string(),
                    walltime_secs: None,
                    env: BTreeMap::new(),
                    mode: JobMode::Interactive,
                    snapshot: None,
                },
            )
            .unwrap();
        let hello = macluster_protocol::control::ControllerHello {
            protocol_version: macluster_protocol::control::CONTROL_PROTOCOL_VERSION,
            binding_digest: "b".repeat(64),
            namespace: config.share_uuid.clone(),
            uid: unsafe { libc::geteuid() },
            build_id: "test".into(),
            capabilities: vec!["monitor.v1".into()],
            controller_epoch: ControllerEpoch {
                controller_uuid: ControllerUuid::random(),
                epoch: 1,
            },
            config_generation: 12,
            lifecycle: ControllerLifecycle::Ready,
        };
        let mut api = ControlApi::new(config, storage, hello);
        let response = api
            .handle(
                Id128::random(),
                request(ControlCommand::MonitorSnapshot { page: 0 }),
            )
            .unwrap();
        let ControlPayload::MonitorSnapshot(snapshot) = response else {
            panic!("unexpected control response")
        };
        let counts = snapshot
            .nodes
            .into_iter()
            .map(|row| (row.node_id.to_string(), row.waiting_tasks))
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(counts["worker-a"], 1);
        assert_eq!(counts["worker-b"], 1);
        assert_eq!(counts["login"], 0);
    }
}

fn resource_hub(
    config_path: Option<PathBuf>,
    hello: &ControllerHello,
) -> crate::task_resources::TaskResourceHub {
    let transport = crate::transport::ClusterTransport::new_with_namespace(
        config_path.unwrap_or_default(),
        hello.namespace.clone(),
    );
    let epoch = hello.controller_epoch;
    let hub = crate::task_resources::TaskResourceHub::new(Arc::new(move |job, node| {
        use crate::transport::NodeTransport;
        let token = job.start_token.ok_or("job has no execution token")?;
        let id = job.node.as_ref().ok_or("job has no assigned node")?;
        match transport
            .call(
                id,
                node,
                macluster_protocol::types::Operation::TaskResources {
                    controller: epoch,
                    start_token: token,
                    job_id: job.id,
                },
            )
            .map_err(|e| e.to_string())?
        {
            macluster_protocol::types::ResponseBody::TaskResources(sample) => Ok(sample),
            _ => Err("Agent does not support task resource sampling".into()),
        }
    }));
    hub
}

#[cfg(test)]
mod stable_controller_binary_tests {
    use super::preferred_controller_binary;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    #[test]
    fn stable_user_install_is_preferred_over_a_versioned_service_binary() {
        let root = std::env::temp_dir().join(format!(
            "macluster-stable-controller-binary-{}",
            macluster_protocol::identifiers::Id128::random()
        ));
        let home = root.join("home");
        let stable = home.join(".local/bin/macluster");
        let current = root.join("service/versions/build/macluster");
        fs::create_dir_all(stable.parent().unwrap()).unwrap();
        fs::create_dir_all(current.parent().unwrap()).unwrap();
        for path in [&stable, &current] {
            fs::write(path, b"binary").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        assert_eq!(preferred_controller_binary(&current, Some(&home)), stable);

        fs::remove_file(&stable).unwrap();
        assert_eq!(
            preferred_controller_binary(&current, Some(&home)),
            PathBuf::from(&current)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
