//! SSH stdio agent and detached per-job runner.

pub mod admin;
pub mod local_loopback;
pub mod log_sync;
mod resources;
pub mod runner;

use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use macluster_core::{
    config::{ClusterConfig, NodeConfig, ShareConfig, Transport},
    smb_credentials_state::{
        NodeKeychainState, credential_needs_store, entry_key, record_generation, remove_endpoint,
    },
};
use macluster_protocol::{
    framing::{MAX_SNAPSHOT_BYTES, read_frame, sha256_hex, write_frame},
    identifiers::{Id128, StartToken},
    nfs_admin::{
        MAX_NFS_ADMIN_REQUEST_BYTES, NFS_ADMIN_SERVICE_VERSION, NfsAdminOperation, NfsAdminReply,
        NfsAdminRequest, NfsAlias, NfsExportCleanup, NfsMount, NfsMountProfile,
    },
    smb_credential::{SecretString, SmbCredentialProvision, SmbKeychainEndpoint},
    types::{
        ControllerEpoch, ExecutionStatus, FanControlStatus, FanHelperCommand, FanHelperResponse,
        FanPolicy, INTERACTIVE_PTY_FEATURE, JobMode, JobSnapshotUpload, JobSpec, JobState,
        MAX_INLINE_JOB_SNAPSHOT_BYTES, NfsShareMarker, NodeHealth, Operation, PROTOCOL_VERSION,
        ProtocolError, Request, Response, ResponseBody, RuntimePhase, SNAPSHOT_UPLOAD_CHUNK_BYTES,
        SnapshotRef, SnapshotUpload, StartResult,
    },
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_AGENT_TOMBSTONES: usize = 64;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("agent state is invalid: {0}")]
    State(String),
    #[error("shared storage is not mounted or its marker does not match")]
    SharedStorage,
    #[error("shared script snapshot is missing or does not match its digest")]
    SnapshotMismatch,
    #[error("node already has an active job")]
    Busy,
    #[error("controller is fenced: {0}")]
    Fenced(String),
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct AgentStore {
    #[serde(default)]
    owner_namespace: Option<String>,
    #[serde(default)]
    reset_fence: bool,
    #[serde(default)]
    pending_archive: Option<admin::PendingArchive>,
    #[serde(default)]
    pending_handoff: Option<admin::PendingHandoff>,
    #[serde(default)]
    retired_controllers: Vec<ControllerEpoch>,
    #[serde(default)]
    controller: Option<ControllerEpoch>,
    #[serde(default)]
    active: Option<AgentRecord>,
    #[serde(default)]
    tombstones: Vec<AgentRecord>,
    #[serde(default)]
    log_sync_shutdown: Option<Id128>,
    #[serde(default)]
    nfs_reboot_barrier: Option<NfsRebootBarrier>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct NfsRebootBarrier {
    operation_id: String,
    controller: ControllerEpoch,
    boot_id: String,
    requested_unix_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AgentRecord {
    controller: ControllerEpoch,
    start_token: StartToken,
    job_id: u64,
    node_id: String,
    shared_root: String,
    #[serde(default)]
    tool_paths: Vec<String>,
    #[serde(default)]
    named_shares: Vec<AgentNamedShare>,
    spec: JobSpec,
    phase: RuntimePhase,
    authorized: bool,
    runner_pid: Option<u32>,
    #[serde(default)]
    runner_start_id: Option<String>,
    child_pid: Option<u32>,
    #[serde(default)]
    child_start_id: Option<String>,
    #[serde(default)]
    task_start_gated: bool,
    #[serde(default)]
    share_uuid: Option<String>,
    #[serde(default)]
    storage_node_id: Option<String>,
    #[serde(default)]
    storage_host: Option<String>,
    #[serde(default)]
    storage_source_root: Option<String>,
    terminal_state: Option<JobState>,
    #[serde(default)]
    termination_cause: Option<JobState>,
    exit_code: Option<i32>,
    end_reason: Option<String>,
    cancel_requested: bool,
    force_cancel: bool,
    boot_id: String,
    log_sync_pending: bool,
    #[serde(default)]
    log_sync_retry_after_unix_ms: Option<u64>,
    started_unix_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AgentNamedShare {
    share_uuid: String,
    server_node_id: String,
    server_host: String,
    source_root: String,
    mount_root: String,
}

const LOG_SYNC_RETRY_DELAY_MS: u64 = 5_000;

impl AgentRecord {
    fn status(&self) -> ExecutionStatus {
        ExecutionStatus {
            start_token: self.start_token,
            job_id: self.job_id,
            phase: self.phase,
            terminal_state: self.terminal_state,
            boot_id: self.boot_id.clone(),
            runner_pid: self.runner_pid,
            child_pid: self.child_pid,
            exit_code: self.exit_code,
            end_reason: self.end_reason.clone(),
            log_sync_pending: self.log_sync_pending,
        }
    }

    fn terminal(&self) -> bool {
        self.terminal_state.is_some()
    }
}

/// Handle one bounded framed request on SSH stdio. Stdout must contain only
/// protocol frames so the controller can parse it reliably.
pub fn serve_stdio<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
) -> Result<(), AgentError> {
    serve_stdio_inner(input, output, config, state_dir, local_node_id, None)
}

pub fn serve_stdio_with_config_path<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
    config_path: &Path,
) -> Result<(), AgentError> {
    serve_stdio_inner(
        input,
        output,
        config,
        state_dir,
        local_node_id,
        Some(config_path),
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConfigFileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

fn config_file_stamp(path: &Path) -> Option<ConfigFileStamp> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path).ok()?;
    Some(ConfigFileStamp {
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

fn serve_stdio_inner<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
    config_path: Option<&Path>,
) -> Result<(), AgentError> {
    let mut active_config = config.clone();
    let mut config_stamp = config_path.and_then(config_file_stamp);
    while let Some(request) =
        read_frame::<_, Request>(input).map_err(|error| AgentError::State(error.to_string()))?
    {
        if let Some(path) = config_path {
            let current_stamp = config_file_stamp(path);
            if current_stamp != config_stamp {
                let text = fs::read_to_string(path).map_err(|error| {
                    AgentError::State(format!(
                        "failed to reload agent config {}: {error}",
                        path.display()
                    ))
                })?;
                active_config = ClusterConfig::parse(&text).map_err(|error| {
                    AgentError::State(format!(
                        "failed to parse reloaded agent config {}: {error}",
                        path.display()
                    ))
                })?;
                config_stamp = current_stamp;
            }
        }
        let response = handle_request_with_config_path(
            request,
            &active_config,
            state_dir,
            local_node_id,
            config_path,
        );
        write_frame(output, &response).map_err(|error| AgentError::State(error.to_string()))?;
        output
            .flush()
            .map_err(|error| AgentError::State(error.to_string()))?;
    }
    Ok(())
}

pub fn handle_request(
    request: Request,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
) -> Response {
    handle_request_with_config_path(request, config, state_dir, local_node_id, None)
}

fn handle_request_with_config_path(
    request: Request,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
    config_path: Option<&Path>,
) -> Response {
    let request_id = request.request_id;
    let result = if request.protocol_version != PROTOCOL_VERSION {
        Err(ProtocolError::IncompatibleVersion)
    } else {
        match config.nodes.get(local_node_id) {
            Some(node) => validate_current_node_identity(node)
                .map_err(ProtocolError::Failed)
                .and_then(|_| {
                    handle_operation_with_config_path(
                        request.operation,
                        config,
                        state_dir,
                        local_node_id,
                        config_path,
                    )
                }),
            None => Err(ProtocolError::Failed(format!(
                "node '{local_node_id}' is absent from the active config"
            ))),
        }
    };
    Response {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        result,
    }
}

#[cfg(test)]
fn handle_operation(
    operation: Operation,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
) -> Result<ResponseBody, ProtocolError> {
    handle_operation_with_config_path(operation, config, state_dir, local_node_id, None)
}

fn handle_operation_with_config_path(
    operation: Operation,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
    config_path: Option<&Path>,
) -> Result<ResponseBody, ProtocolError> {
    match operation {
        Operation::TaskResources {
            controller,
            start_token,
            job_id,
        } => resources::query(state_dir, controller, start_token, job_id, local_node_id)
            .map(ResponseBody::TaskResources),
        Operation::Ping => Ok(ResponseBody::Pong),
        Operation::RecoverJob {
            controller,
            start_token,
            job_id,
        } => recover_job(
            controller,
            start_token,
            job_id,
            config,
            state_dir,
            local_node_id,
        )
        .map(ResponseBody::Execution),
        Operation::Status => {
            let status = status(state_dir)?;
            if status.terminal_state.is_some() && status.log_sync_pending {
                // A publisher failure must not make an otherwise reachable
                // node look offline. Its pending flag keeps the node reserved.
                let _ = log_sync::schedule(state_dir, config, local_node_id);
            }
            Ok(ResponseBody::Execution(status))
        }
        Operation::Health => {
            clear_stale_nfs_reboot_barrier(state_dir, &boot_id())?;
            node_health(config, local_node_id)
                .map(ResponseBody::Health)
                .map_err(|error| ProtocolError::Failed(error.to_string()))
        }
        Operation::DiagnoseNfs => macluster_core::nfs_client_probe::diagnose_nfs_client(
            config,
            local_node_id,
            Duration::from_secs(5),
        )
        .map(ResponseBody::NfsDiagnosis)
        .map_err(ProtocolError::Failed),
        Operation::CheckStorage => {
            check_local_storage(config, local_node_id).map(|()| ResponseBody::Ack)
        }
        Operation::BeginSnapshot { controller, upload } => {
            authorize_storage_snapshot(config, local_node_id, state_dir, controller)?;
            begin_snapshot_upload(state_dir, &upload).map(|()| ResponseBody::Ack)
        }
        Operation::WriteSnapshotChunk {
            controller,
            upload,
            offset,
            data_hex,
        } => {
            authorize_storage_snapshot(config, local_node_id, state_dir, controller)?;
            write_snapshot_chunk(state_dir, &upload, offset, &data_hex).map(|()| ResponseBody::Ack)
        }
        Operation::CommitSnapshot { controller, upload } => {
            authorize_storage_snapshot(config, local_node_id, state_dir, controller)?;
            commit_snapshot_upload(config, local_node_id, state_dir, &upload)
                .map(|()| ResponseBody::Ack)
        }
        Operation::BeginJobSnapshot { controller, upload } => {
            authorize_job_snapshot(config, local_node_id, state_dir, controller)?;
            begin_job_snapshot_upload(state_dir, &upload).map(|()| ResponseBody::Ack)
        }
        Operation::WriteJobSnapshotChunk {
            controller,
            upload,
            offset,
            data_hex,
        } => {
            authorize_job_snapshot(config, local_node_id, state_dir, controller)?;
            write_job_snapshot_chunk(state_dir, &upload, offset, &data_hex)
                .map(|()| ResponseBody::Ack)
        }
        Operation::CommitJobSnapshot { controller, upload } => {
            authorize_job_snapshot(config, local_node_id, state_dir, controller)?;
            commit_job_snapshot_upload(state_dir, &upload).map(|()| ResponseBody::Ack)
        }
        Operation::RebootForNfsRepair { controller } => {
            if config.is_login_node(local_node_id)
                || config.storage_server.as_str() == local_node_id
                || !config.is_compute_node(local_node_id)
            {
                return Err(ProtocolError::NotPermitted);
            }
            reboot_for_nfs_repair(controller, state_dir).map(|()| ResponseBody::Ack)
        }
        Operation::ReconcileNfs {
            controller,
            config_toml,
            obsolete_mounts,
            obsolete_aliases,
            obsolete_markers,
            obsolete_exports,
        } => {
            let config_path = config_path.ok_or_else(|| {
                ProtocolError::Failed("NFS reconciliation requires a config path".into())
            })?;
            reconcile_nfs(
                controller,
                &config_toml,
                &obsolete_mounts,
                &obsolete_aliases,
                &obsolete_markers,
                &obsolete_exports,
                config,
                state_dir,
                local_node_id,
                config_path,
            )?;
            Ok(ResponseBody::Ack)
        }
        Operation::ReconcileSmb {
            controller,
            config_toml,
            smb_credentials,
            obsolete_smb_credentials,
        } => {
            let config_path = config_path.ok_or_else(|| {
                ProtocolError::Failed("SMB reconciliation requires a config path".into())
            })?;
            reconcile_smb(
                controller,
                &config_toml,
                &smb_credentials,
                &obsolete_smb_credentials,
                config,
                state_dir,
                local_node_id,
                config_path,
            )?;
            Ok(ResponseBody::Ack)
        }
        Operation::Fence { controller } => fence(controller, state_dir).map(|_| ResponseBody::Ack),
        Operation::StartJob {
            controller,
            start_token,
            job_id,
            spec,
            inline_snapshot_hex,
        } => {
            if let Some(hex) = inline_snapshot_hex.as_deref() {
                stage_inline_job_snapshot(
                    controller,
                    state_dir,
                    job_id,
                    spec.snapshot.as_ref(),
                    hex,
                )?;
            }
            start_job(
                controller,
                start_token,
                job_id,
                spec,
                config,
                state_dir,
                local_node_id,
            )
            .map(ResponseBody::Started)
        }
        Operation::CancelJob {
            controller,
            start_token,
            job_id,
            force,
        } => {
            cancel_job(controller, start_token, job_id, force, state_dir).map(|_| ResponseBody::Ack)
        }
        Operation::QueryFanPolicy => query_fan_status().map(ResponseBody::FanControl),
        Operation::SetFanPolicy { policy } => {
            fan_helper_command(FanHelperCommand::Set { policy }).map(ResponseBody::FanControl)
        }
    }
}

fn validate_reconcile_config_identity(
    current: &ClusterConfig,
    candidate: &ClusterConfig,
    local_node_id: &str,
) -> Result<(), String> {
    if current.share_uuid != candidate.share_uuid {
        return Err("NFS reconciliation config belongs to another cluster".into());
    }
    let current_node = current
        .nodes
        .get(local_node_id)
        .ok_or_else(|| format!("current config does not register node {local_node_id}"))?;
    let candidate_node = candidate
        .nodes
        .get(local_node_id)
        .ok_or_else(|| format!("candidate config removes local node {local_node_id}"))?;
    let Some(machine_uuid) = current_node.machine_uuid.as_deref() else {
        return Err("registered machine UUID is required for automatic NFS reconciliation".into());
    };
    if candidate_node.machine_uuid.as_deref() != Some(machine_uuid) {
        return Err("candidate config changes the registered machine identity".into());
    }
    let Some(execution_uid) = current_node.execution_uid else {
        return Err("registered execution UID is required for automatic NFS reconciliation".into());
    };
    if candidate_node.execution_uid != Some(execution_uid)
        || unsafe { libc::geteuid() } != execution_uid
    {
        return Err("candidate config changes the registered execution UID".into());
    }
    Ok(())
}

fn desired_client_nfs_mounts(
    config: &ClusterConfig,
    local_node_id: &str,
) -> Result<Vec<NfsMount>, String> {
    let mut mounts = Vec::with_capacity(config.shares.len().saturating_add(1));
    if config.storage_server.as_str() != local_node_id {
        let server = config
            .nodes
            .get(config.storage_server.as_str())
            .ok_or_else(|| "primary NFS server is missing from the config".to_owned())?;
        mounts.push(NfsMount {
            source: format!("{}:{}", server.host, config.primary_source_root().display()),
            target: config.shared_root.to_string_lossy().into_owned(),
            share_uuid: config.share_uuid.clone(),
            alias: None,
            allow_existing_contents: false,
            profile: if server.transport == Transport::Storage {
                NfsMountProfile::Bulk
            } else {
                NfsMountProfile::LowLatency
            },
        });
    }
    for share in config.shares.values() {
        if share.protocol != macluster_core::storage_uri::StorageProtocol::Nfs {
            continue;
        }
        if share.server.as_str() == local_node_id {
            continue;
        }
        let server = config
            .nodes
            .get(share.server.as_str())
            .ok_or_else(|| format!("NFS server {} is missing from the config", share.server))?;
        mounts.push(NfsMount {
            source: format!("{}:{}", server.host, share.source_root.display()),
            target: share.mount_root.to_string_lossy().into_owned(),
            share_uuid: share.share_uuid.clone(),
            alias: (server.transport != Transport::Storage
                && share.source_root != share.mount_root)
                .then(|| share.source_root.to_string_lossy().into_owned()),
            allow_existing_contents: share.allow_existing_contents,
            profile: NfsMountProfile::for_share(
                server.transport == Transport::Storage,
                &share.mount_root.to_string_lossy(),
                &share.source_root.to_string_lossy(),
            ),
        });
    }
    Ok(mounts)
}

fn superseded_nfs_cleanup_plan(
    desired_config: &ClusterConfig,
    mount_output: &str,
    obsolete_mounts: Vec<NfsMount>,
    obsolete_aliases: Vec<NfsAlias>,
    obsolete_markers: Vec<NfsShareMarker>,
    obsolete_exports: Vec<NfsExportCleanup>,
    desired_mounts: &[NfsMount],
) -> (
    Vec<NfsMount>,
    Vec<NfsAlias>,
    Vec<NfsShareMarker>,
    Vec<NfsExportCleanup>,
) {
    let mounts = obsolete_mounts
        .into_iter()
        .filter(|obsolete| {
            !desired_mounts.iter().any(|desired| {
                desired.target == obsolete.target
                    && nfs_mount_matches(mount_output, &desired.source, &desired.target)
            })
        })
        .collect();
    let aliases: Vec<NfsAlias> = obsolete_aliases
        .into_iter()
        .filter(|obsolete| {
            !desired_mounts.iter().any(|desired| {
                desired.alias.as_deref() == Some(obsolete.path.as_str())
                    && desired.target == obsolete.target
            })
        })
        .collect();
    let markers = obsolete_markers
        .into_iter()
        .filter(|obsolete| {
            // Marker files are single-UUID sentinels. If a new generation of
            // a share already owns the same source path, leave its marker in
            // place even though the old cleanup UUID differs.
            !desired_config
                .shares
                .values()
                .any(|share| share.source_root.to_string_lossy() == obsolete.source_root)
        })
        .collect::<Vec<_>>();
    let aliases = aliases
        .into_iter()
        .chain(markers.iter().filter_map(|marker| {
            marker.alias_target.as_ref().and_then(|target| {
                (!desired_mounts.iter().any(|desired| {
                    desired.alias.as_deref() == Some(marker.source_root.as_str())
                        && desired.target == *target
                }))
                .then(|| NfsAlias {
                    path: marker.source_root.clone(),
                    target: target.clone(),
                })
            })
        }))
        .collect();
    let exports = obsolete_exports
        .into_iter()
        .filter(|obsolete| {
            !desired_config.shares.values().any(|share| {
                share.source_root.to_string_lossy() == obsolete.root
                    && share.share_uuid == obsolete.share_uuid
            })
        })
        .collect();
    (mounts, aliases, markers, exports)
}

fn nfs_mount_matches(mount_output: &str, source: &str, target: &str) -> bool {
    let expected = format!("{source} on {target} (nfs");
    mount_output.lines().any(|line| line.starts_with(&expected))
}

fn nfs_reconciliation_blocked(store: &AgentStore) -> bool {
    store.log_sync_shutdown.is_some()
        || store
            .active
            .as_ref()
            .is_some_and(|record| !record.terminal() || record.log_sync_pending)
        || store
            .tombstones
            .iter()
            .any(|record| !record.terminal() || record.log_sync_pending)
}

fn refresh_nfs_reboot_barrier(store: &mut AgentStore, current_boot_id: &str) {
    if store
        .nfs_reboot_barrier
        .as_ref()
        .is_some_and(|barrier| barrier.boot_id != current_boot_id)
    {
        store.nfs_reboot_barrier = None;
    }
}

fn nfs_reboot_blocks_jobs(store: &AgentStore, current_boot_id: &str) -> bool {
    store
        .nfs_reboot_barrier
        .as_ref()
        .is_some_and(|barrier| barrier.boot_id == current_boot_id)
}

fn clear_stale_nfs_reboot_barrier(
    state_dir: &Path,
    current_boot_id: &str,
) -> Result<(), ProtocolError> {
    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    let had_barrier = store.nfs_reboot_barrier.is_some();
    refresh_nfs_reboot_barrier(&mut store, current_boot_id);
    if had_barrier && store.nfs_reboot_barrier.is_none() {
        write_store(state_dir, &store).map_err(protocol_failed)?;
    }
    Ok(())
}

fn reboot_for_nfs_repair_with(
    controller: ControllerEpoch,
    state_dir: &Path,
    current_boot_id: &str,
    submit_reboot: impl FnOnce(&str, &str) -> Result<(), String>,
) -> Result<(), ProtocolError> {
    let barrier = {
        let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
        let mut store = read_store(state_dir).map_err(protocol_failed)?;
        admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
        refresh_nfs_reboot_barrier(&mut store, current_boot_id);
        if nfs_reconciliation_blocked(&store) || nfs_reboot_blocks_jobs(&store, current_boot_id) {
            return Err(ProtocolError::Busy);
        }
        let barrier = NfsRebootBarrier {
            operation_id: Id128::random().to_string(),
            controller,
            boot_id: current_boot_id.to_owned(),
            requested_unix_ms: now_ms(),
        };
        store.controller = Some(controller);
        store.nfs_reboot_barrier = Some(barrier.clone());
        write_store(state_dir, &store).map_err(protocol_failed)?;
        barrier
    };
    if let Err(error) = submit_reboot(&barrier.operation_id, &barrier.boot_id) {
        if let Ok(_lock) = StateLock::acquire(state_dir)
            && let Ok(mut store) = read_store(state_dir)
            && store
                .nfs_reboot_barrier
                .as_ref()
                .is_some_and(|current| current.operation_id == barrier.operation_id)
        {
            store.nfs_reboot_barrier = None;
            let _ = write_store(state_dir, &store);
        }
        return Err(ProtocolError::Failed(error));
    }
    Ok(())
}

fn reboot_for_nfs_repair(
    controller: ControllerEpoch,
    state_dir: &Path,
) -> Result<(), ProtocolError> {
    let current_boot_id = boot_id();
    reboot_for_nfs_repair_with(
        controller,
        state_dir,
        &current_boot_id,
        |operation_id, expected_boot_id| {
            call_nfs_admin_helper(NfsAdminRequest {
                operation: NfsAdminOperation::RebootNode {
                    operation_id: operation_id.to_owned(),
                    expected_boot_id: expected_boot_id.to_owned(),
                },
            })
            .map_err(|error| error.to_string())
        },
    )
}

const NFS_RECONCILIATION_BATCH_SIZE: usize = 128;
const NFS_HELPER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
const NFS_ADMIN_SOCKET_PATH: &str = "/var/run/org.macluster.nfs-admin.sock";

#[allow(clippy::too_many_arguments)]
fn reconcile_nfs(
    controller: ControllerEpoch,
    config_toml: &str,
    obsolete_mounts: &[NfsMount],
    obsolete_aliases: &[NfsAlias],
    obsolete_markers: &[NfsShareMarker],
    obsolete_exports: &[NfsExportCleanup],
    current_config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
    config_path: &Path,
) -> Result<(), ProtocolError> {
    if config_toml.len() > MAX_SNAPSHOT_BYTES as usize {
        return Err(ProtocolError::InvalidRequest);
    }
    let desired_config = ClusterConfig::parse(config_toml).map_err(|error| {
        ProtocolError::Failed(format!("invalid NFS reconciliation config: {error}"))
    })?;
    validate_reconcile_config_identity(current_config, &desired_config, local_node_id)
        .map_err(ProtocolError::Failed)?;
    let desired_node = desired_config
        .nodes
        .get(local_node_id)
        .ok_or(ProtocolError::NotPermitted)?;
    validate_current_node_identity(desired_node).map_err(ProtocolError::Failed)?;

    let desired_mounts =
        desired_client_nfs_mounts(&desired_config, local_node_id).map_err(ProtocolError::Failed)?;
    let mount_output = if obsolete_mounts.iter().any(|obsolete| {
        desired_mounts
            .iter()
            .any(|desired| desired.target == obsolete.target)
    }) {
        current_mount_output().map_err(protocol_failed)?
    } else {
        String::new()
    };
    let (mut obsolete_mounts, obsolete_aliases, obsolete_markers, mut obsolete_exports) =
        superseded_nfs_cleanup_plan(
            &desired_config,
            &mount_output,
            obsolete_mounts.to_vec(),
            obsolete_aliases.to_vec(),
            obsolete_markers.to_vec(),
            obsolete_exports.to_vec(),
            &desired_mounts,
        );

    obsolete_mounts.sort_by(|left, right| {
        (&left.target, &left.source, &left.share_uuid).cmp(&(
            &right.target,
            &right.source,
            &right.share_uuid,
        ))
    });
    obsolete_mounts.dedup();
    let mut obsolete_aliases = obsolete_aliases.to_vec();
    obsolete_aliases
        .sort_by(|left, right| (&left.path, &left.target).cmp(&(&right.path, &right.target)));
    obsolete_aliases.dedup();
    let mut obsolete_markers = obsolete_markers.to_vec();
    obsolete_markers.sort_by(|left, right| {
        (&left.source_root, &left.share_uuid).cmp(&(&right.source_root, &right.share_uuid))
    });
    obsolete_markers.dedup();
    obsolete_exports.sort_by(|left, right| {
        (&left.root, &left.client_ip, &left.share_uuid, &left.node_id).cmp(&(
            &right.root,
            &right.client_ip,
            &right.share_uuid,
            &right.node_id,
        ))
    });
    obsolete_exports.dedup();

    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    if nfs_reconciliation_blocked(&store) {
        return Err(ProtocolError::Busy);
    }
    admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;

    for start in (0..obsolete_mounts.len().max(obsolete_aliases.len()))
        .step_by(NFS_RECONCILIATION_BATCH_SIZE)
    {
        let mounts = obsolete_mounts
            .get(start..(start + NFS_RECONCILIATION_BATCH_SIZE).min(obsolete_mounts.len()))
            .unwrap_or_default();
        let aliases = obsolete_aliases
            .get(start..(start + NFS_RECONCILIATION_BATCH_SIZE).min(obsolete_aliases.len()))
            .unwrap_or_default();
        if mounts.is_empty() && aliases.is_empty() {
            continue;
        }
        let request = NfsAdminRequest {
            operation: NfsAdminOperation::Unmount {
                mounts: mounts.to_vec(),
                aliases: aliases.to_vec(),
                force: false,
            },
        };
        call_nfs_admin_helper(request)?;
    }

    for marker in obsolete_markers {
        call_nfs_admin_helper(NfsAdminRequest {
            operation: NfsAdminOperation::RemoveMarker {
                source_root: marker.source_root,
                share_uuid: marker.share_uuid,
            },
        })?;
    }

    for exports in obsolete_exports.chunks(128) {
        call_nfs_admin_helper(NfsAdminRequest {
            operation: NfsAdminOperation::RemoveExports {
                operation_id: Id128::random().to_string(),
                exports: exports.to_vec(),
            },
        })?;
    }

    for mounts in desired_mounts.chunks(NFS_RECONCILIATION_BATCH_SIZE) {
        call_nfs_admin_helper(NfsAdminRequest {
            operation: NfsAdminOperation::Mount {
                mounts: mounts.to_vec(),
            },
        })?;
    }

    atomic_replace_config(config_path, config_toml).map_err(protocol_failed)?;
    store.controller = Some(controller);
    write_store(state_dir, &store).map_err(protocol_failed)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconcile_smb(
    controller: ControllerEpoch,
    config_toml: &str,
    smb_credentials: &[macluster_protocol::smb_credential::SmbCredentialProvision],
    obsolete_smb_credentials: &[macluster_protocol::smb_credential::SmbKeychainEndpoint],
    current_config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
    config_path: &Path,
) -> Result<(), ProtocolError> {
    if config_toml.len() > MAX_SNAPSHOT_BYTES as usize {
        return Err(ProtocolError::InvalidRequest);
    }
    let desired_config = ClusterConfig::parse(config_toml).map_err(|error| {
        ProtocolError::Failed(format!("invalid SMB reconciliation config: {error}"))
    })?;
    validate_reconcile_config_identity(current_config, &desired_config, local_node_id)
        .map_err(ProtocolError::Failed)?;
    let desired_node = desired_config
        .nodes
        .get(local_node_id)
        .ok_or(ProtocolError::NotPermitted)?;
    validate_current_node_identity(desired_node).map_err(ProtocolError::Failed)?;
    atomic_replace_config(config_path, config_toml).map_err(protocol_failed)?;

    let cluster_uuid = Id128::parse(&desired_config.share_uuid)
        .map_err(|error| ProtocolError::Failed(error.to_string()))?;
    let smb_state_dir = default_smb_credentials_state_dir();
    let smb_runner = ChildSmbKeychainRunner {
        config_path: config_path.to_path_buf(),
    };
    reconcile_smb_credentials_with(
        &smb_state_dir,
        cluster_uuid,
        smb_credentials,
        &[],
        &smb_runner,
    )?;
    reconcile_smb_user_mounts(config_path, local_node_id)?;
    reconcile_smb_credentials_with(
        &smb_state_dir,
        cluster_uuid,
        &[],
        obsolete_smb_credentials,
        &smb_runner,
    )?;
    if let Err(error) = write_controller_epoch(state_dir, controller) {
        eprintln!("macluster: SMB reconciliation completed but epoch persistence failed: {error}");
    }
    Ok(())
}

fn write_controller_epoch(state_dir: &Path, controller: ControllerEpoch) -> Result<(), String> {
    let _lock = StateLock::acquire(state_dir).map_err(|error| error.to_string())?;
    let mut store = read_store(state_dir).map_err(|error| error.to_string())?;
    admit_epoch(&mut store, controller).map_err(|error| error.to_string())?;
    write_store(state_dir, &store).map_err(|error| error.to_string())
}

trait SmbNodeKeychainRunner: Send + Sync {
    fn has(&self, endpoint: &SmbKeychainEndpoint) -> Result<bool, String>;
    fn store(
        &self,
        endpoint: &SmbKeychainEndpoint,
        cluster_uuid: Id128,
        generation: u64,
        password: &SecretString,
    ) -> Result<(), String>;
    fn delete(&self, endpoint: &SmbKeychainEndpoint) -> Result<bool, String>;
}

struct ChildSmbKeychainRunner {
    config_path: PathBuf,
}

impl ChildSmbKeychainRunner {
    fn command(&self, args: &[&str]) -> Command {
        let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("macluster"));
        let mut command = Command::new(executable);
        command
            .arg("--config")
            .arg(&self.config_path)
            .arg("internal")
            .arg("smb-keychain")
            .args(args);
        command
    }

    fn run(&self, args: &[&str], input: Option<&[u8]>) -> Result<std::process::Output, String> {
        let mut command = self.command(args);
        command
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|error| format!("cannot start SMB Keychain helper: {error}"))?;
        if let Some(input) = input {
            child
                .stdin
                .take()
                .ok_or_else(|| "SMB Keychain helper stdin is unavailable".to_owned())?
                .write_all(input)
                .map_err(|error| format!("cannot send SMB Keychain request: {error}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|error| format!("SMB Keychain helper failed: {error}"))?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(format!(
                "SMB Keychain helper exited with status {:?}",
                output.status.code()
            ))
        }
    }
}

impl SmbNodeKeychainRunner for ChildSmbKeychainRunner {
    fn has(&self, endpoint: &SmbKeychainEndpoint) -> Result<bool, String> {
        let output = self.run(
            &[
                "has",
                "--server",
                &endpoint.server,
                "--account",
                &endpoint.account,
            ],
            None,
        )?;
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| "SMB Keychain helper returned invalid status".to_owned())?;
        value
            .get("present")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| "SMB Keychain status is missing present".to_owned())
    }

    fn store(
        &self,
        endpoint: &SmbKeychainEndpoint,
        cluster_uuid: Id128,
        generation: u64,
        password: &SecretString,
    ) -> Result<(), String> {
        self.run(
            &[
                "store",
                "--cluster-uuid",
                &cluster_uuid.to_string(),
                "--server",
                &endpoint.server,
                "--account",
                &endpoint.account,
                "--generation",
                &generation.to_string(),
            ],
            Some(password.as_secret().as_bytes()),
        )
        .map(|_| ())
    }

    fn delete(&self, endpoint: &SmbKeychainEndpoint) -> Result<bool, String> {
        self.run(
            &[
                "delete",
                "--server",
                &endpoint.server,
                "--account",
                &endpoint.account,
            ],
            None,
        )
        .map(|_| true)
    }
}

fn reconcile_smb_credentials_with(
    state_dir: &Path,
    expected_cluster: Id128,
    provisions: &[SmbCredentialProvision],
    obsolete: &[SmbKeychainEndpoint],
    runner: &dyn SmbNodeKeychainRunner,
) -> Result<(), ProtocolError> {
    for endpoint in obsolete {
        endpoint
            .validate()
            .map_err(|error| ProtocolError::Failed(error.to_string()))?;
        runner.delete(endpoint).map_err(ProtocolError::Failed)?;
        remove_endpoint(state_dir, endpoint)
            .map_err(|error| ProtocolError::Failed(error.to_string()))?;
    }

    let mut unique = std::collections::BTreeMap::<String, SmbCredentialProvision>::new();
    for provision in provisions {
        provision
            .validate()
            .map_err(|error| ProtocolError::Failed(error.to_string()))?;
        if provision.key.cluster_uuid != expected_cluster {
            return Err(ProtocolError::Failed(
                "SMB credential belongs to a different cluster".into(),
            ));
        }
        unique
            .entry(provision.key.service_name())
            .and_modify(|current| {
                if provision.credential.generation > current.credential.generation {
                    *current = provision.clone();
                }
            })
            .or_insert_with(|| provision.clone());
    }
    let mut state = NodeKeychainState::load(state_dir)
        .map_err(|error| ProtocolError::Failed(error.to_string()))?;
    for provision in unique.into_values() {
        let endpoint = provision.key.endpoint();
        let state_generation = state
            .entries
            .get(&entry_key(&endpoint))
            .filter(|entry| entry.cluster_uuid == provision.key.cluster_uuid)
            .map(|entry| entry.generation);
        let present = runner.has(&endpoint).map_err(ProtocolError::Failed)?;
        if !credential_needs_store(state_generation, provision.credential.generation, present) {
            continue;
        }
        runner
            .store(
                &endpoint,
                provision.key.cluster_uuid,
                provision.credential.generation,
                &provision.credential.password,
            )
            .map_err(ProtocolError::Failed)?;
        record_generation(
            state_dir,
            provision.key.cluster_uuid,
            &endpoint,
            provision.credential.generation,
        )
        .map_err(|error| ProtocolError::Failed(error.to_string()))?;
        state = NodeKeychainState::load(state_dir)
            .map_err(|error| ProtocolError::Failed(error.to_string()))?;
    }
    Ok(())
}

fn default_smb_credentials_state_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/Users/unknown"))
        .join("Library/Application Support/macluster")
}

fn reconcile_smb_user_mounts(config_path: &Path, local_node_id: &str) -> Result<(), ProtocolError> {
    let executable = std::env::current_exe().map_err(|error| {
        ProtocolError::Failed(format!(
            "cannot locate macluster for SMB reconciliation: {error}"
        ))
    })?;
    let output = Command::new(executable)
        .arg("--config")
        .arg(config_path)
        .args(["internal", "smb-reconcile", "--node", local_node_id])
        .stdin(Stdio::null())
        .output()
        .map_err(|error| {
            ProtocolError::Failed(format!("cannot run SMB reconciliation: {error}"))
        })?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    Err(ProtocolError::Failed(format!(
        "SMB reconciliation failed for {local_node_id}: {}",
        detail
            .trim()
            .to_string()
            .chars()
            .take(1024)
            .collect::<String>()
    )))
}

fn call_nfs_admin_helper(request: NfsAdminRequest) -> Result<(), ProtocolError> {
    let peer_uid = unsafe { libc::geteuid() };
    request
        .validate(peer_uid)
        .map_err(|_| ProtocolError::InvalidRequest)?;
    let bytes = serde_json::to_vec(&request)
        .map_err(|error| ProtocolError::Failed(format!("encode NFS admin request: {error}")))?;
    if bytes.len() > MAX_NFS_ADMIN_REQUEST_BYTES {
        return Err(ProtocolError::InvalidRequest);
    }
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(NFS_ADMIN_SOCKET_PATH).map_err(|error| {
        ProtocolError::Failed(format!("NFS admin helper is unavailable: {error}"))
    })?;
    stream
        .set_read_timeout(Some(NFS_HELPER_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(NFS_HELPER_TIMEOUT)))
        .map_err(|error| ProtocolError::Failed(format!("set NFS helper timeout: {error}")))?;
    stream
        .write_all(&bytes)
        .and_then(|()| stream.shutdown(std::net::Shutdown::Write))
        .map_err(|error| ProtocolError::Failed(format!("send NFS admin request: {error}")))?;
    let mut response = Vec::new();
    stream
        .take((MAX_NFS_ADMIN_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut response)
        .map_err(|error| ProtocolError::Failed(format!("read NFS admin response: {error}")))?;
    if response.len() > MAX_NFS_ADMIN_REQUEST_BYTES {
        return Err(ProtocolError::Failed(
            "NFS admin response exceeded the size limit".into(),
        ));
    }
    let reply: NfsAdminReply = serde_json::from_slice(&response)
        .map_err(|error| ProtocolError::Failed(format!("invalid NFS admin response: {error}")))?;
    if reply.service_version != NFS_ADMIN_SERVICE_VERSION {
        return Err(ProtocolError::Failed(format!(
            "NFS admin helper version {} is incompatible with required {}",
            reply.service_version, NFS_ADMIN_SERVICE_VERSION
        )));
    }
    if !reply.ok {
        return Err(ProtocolError::Failed(
            reply
                .error
                .unwrap_or_else(|| "NFS admin helper rejected the request".into()),
        ));
    }
    Ok(())
}

fn atomic_replace_config(path: &Path, content: &str) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cluster config path must be absolute",
        ));
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cluster config must be a regular file, not a symlink",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config has no parent"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.toml");
    let temp = parent.join(format!(".{name}.reconcile-{}.tmp", Id128::random()));
    let mode = metadata.permissions().mode() & 0o777;
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn fan_helper_command(command: FanHelperCommand) -> Result<FanControlStatus, ProtocolError> {
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixStream,
        thread,
        time::{Duration, Instant},
    };

    const SOCKET: &str = "/var/run/org.macluster.fan.sock";
    const STARTUP_GRACE: Duration = Duration::from_secs(2);
    const RETRY_INTERVAL: Duration = Duration::from_millis(100);

    let connect_deadline = Instant::now() + STARTUP_GRACE;
    let mut stream = loop {
        match UnixStream::connect(SOCKET) {
            Ok(stream) => break stream,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) && Instant::now() < connect_deadline =>
            {
                thread::sleep(RETRY_INTERVAL);
            }
            Err(error) => {
                return Err(ProtocolError::Failed(format!(
                    "fan helper is unavailable: {error}"
                )));
            }
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(15))))
        .map_err(|error| {
            ProtocolError::Failed(format!("could not set fan helper timeout: {error}"))
        })?;
    serde_json::to_writer(&mut stream, &command)
        .map_err(|error| ProtocolError::Failed(format!("could not encode fan request: {error}")))?;
    stream
        .write_all(b"\n")
        .map_err(|error| ProtocolError::Failed(format!("could not send fan request: {error}")))?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|error| {
            ProtocolError::Failed(format!("could not read fan helper response: {error}"))
        })?;
    let response: FanHelperResponse = serde_json::from_str(&line)
        .map_err(|error| ProtocolError::Failed(format!("invalid fan helper response: {error}")))?;
    if let Some(error) = response.error {
        return Err(ProtocolError::Failed(error));
    }
    validate_fan_helper_policy(command, &response.status).map_err(ProtocolError::Failed)?;
    Ok(response.status)
}

fn query_fan_status() -> Result<FanControlStatus, ProtocolError> {
    query_fan_status_with(|| fan_helper_command(FanHelperCommand::Status))
}

fn query_fan_status_with(
    query: impl FnOnce() -> Result<FanControlStatus, ProtocolError>,
) -> Result<FanControlStatus, ProtocolError> {
    match query() {
        Ok(status) => Ok(status),
        Err(ProtocolError::Failed(message)) => Ok(FanControlStatus {
            policy: FanPolicy::System,
            supported: false,
            active: false,
            average_temperature_deci_celsius: None,
            actual_rpm: None,
            target_rpm: None,
            message: Some(message),
        }),
        Err(error) => Err(error),
    }
}

fn validate_fan_helper_policy(
    command: FanHelperCommand,
    status: &FanControlStatus,
) -> Result<(), String> {
    if !status.supported {
        // An unsupported fan controller is a node capability result, not an
        // agent transport failure. Let the controller report it per-node.
        return Ok(());
    }
    if let FanHelperCommand::Set { policy } = command
        && status.policy != policy
    {
        return Err(status
            .message
            .clone()
            .unwrap_or_else(|| "fan helper did not accept the requested policy".into()));
    }
    Ok(())
}

pub fn validate_node_identity(
    node: &NodeConfig,
    actual_machine_uuid: &str,
    actual_execution_uid: u32,
) -> Result<(), String> {
    if node
        .machine_uuid
        .as_deref()
        .is_some_and(|expected| !expected.eq_ignore_ascii_case(actual_machine_uuid))
    {
        return Err("machine UUID does not match the registered node identity".into());
    }
    if node
        .execution_uid
        .is_some_and(|expected| expected != actual_execution_uid)
    {
        return Err("execution UID does not match the registered node identity".into());
    }
    if matches!(node.transport, macluster_core::config::Transport::Local)
        && (node.machine_uuid.is_none() || node.execution_uid.is_none())
    {
        return Err("local node identity is missing from config".into());
    }
    Ok(())
}

fn validate_current_node_identity(node: &NodeConfig) -> Result<(), String> {
    let machine_uuid = if node.machine_uuid.is_some()
        || matches!(node.transport, macluster_core::config::Transport::Local)
    {
        Some(local_machine_uuid()?)
    } else {
        None
    };
    let uid = unsafe { libc::geteuid() };
    if let Some(machine_uuid) = machine_uuid {
        validate_node_identity(node, &machine_uuid, uid)?;
    } else if node.execution_uid.is_some_and(|expected| expected != uid) {
        return Err("execution UID does not match the registered node identity".into());
    }
    Ok(())
}

fn local_machine_uuid() -> Result<String, String> {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return Ok(cached.clone());
    }
    let output = Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .map_err(|error| format!("could not read local machine identity: {error}"))?;
    if !output.status.success() {
        return Err("ioreg failed while reading local machine identity".into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value = text
        .lines()
        .find(|line| line.contains("IOPlatformUUID"))
        .and_then(|line| line.rsplit_once('=').map(|(_, value)| value.trim()))
        .map(|value| value.trim_matches('"').trim())
        .ok_or_else(|| "IOPlatformUUID was not present in ioreg output".to_owned())?;
    Id128::parse(value).map_err(|error| format!("invalid IOPlatformUUID: {error}"))?;
    let normalized = value.to_ascii_lowercase();
    let _ = CACHE.set(normalized.clone());
    Ok(normalized)
}

fn node_health(config: &ClusterConfig, local_node_id: &str) -> Result<NodeHealth, AgentError> {
    let machine_uuid = local_machine_uuid().map_err(|message| {
        AgentError::State(format!("could not read local identity: {message}"))
    })?;
    node_health_with_providers(
        config,
        local_node_id,
        machine_uuid,
        current_mount_output,
        macluster_metrics::sample_disk_capacities,
    )
}

#[cfg(test)]
fn node_health_with_mount_provider(
    config: &ClusterConfig,
    local_node_id: &str,
    machine_uuid: String,
    mount_provider: impl FnOnce() -> Result<String, AgentError>,
) -> Result<NodeHealth, AgentError> {
    node_health_with_providers(
        config,
        local_node_id,
        machine_uuid,
        mount_provider,
        macluster_metrics::sample_disk_capacities,
    )
}

fn node_health_with_providers(
    config: &ClusterConfig,
    local_node_id: &str,
    machine_uuid: String,
    mount_provider: impl FnOnce() -> Result<String, AgentError>,
    disk_provider: impl FnOnce() -> (
        Option<macluster_protocol::types::DiskCapacity>,
        Vec<macluster_protocol::types::DiskCapacity>,
    ),
) -> Result<NodeHealth, AgentError> {
    let mount_output = mount_provider()?;
    let (system_disk_capacity, external_disk_capacities) = disk_provider();
    let shares = config
        .shares
        .iter()
        .map(|(id, share)| {
            (
                id.clone(),
                verify_named_share_with_mount_output(config, local_node_id, share, &mount_output)
                    .is_ok(),
            )
        })
        .collect();
    Ok(NodeHealth {
        machine_uuid,
        execution_uid: unsafe { libc::geteuid() },
        build_id: Some(macluster_protocol::BUILD_ID.to_owned()),
        logical_cpus: std::thread::available_parallelism()
            .ok()
            .and_then(|count| u32::try_from(count.get()).ok()),
        execution_digest: config
            .execution_digest()
            .map_err(|error| AgentError::State(error.to_string()))?,
        primary_share_ready: verify_share_with_mount_output(config, local_node_id, &mount_output)
            .is_ok(),
        shares,
        features: vec![
            macluster_protocol::resources::TASK_RESOURCE_FEATURE.to_owned(),
            INTERACTIVE_PTY_FEATURE.to_owned(),
            macluster_protocol::types::NAMESPACED_JOBS_FEATURE.to_owned(),
            macluster_protocol::types::STORAGE_AGENT_RELAY_FEATURE.to_owned(),
            "config.smb-user-mounts.v1".to_owned(),
            "config.smb-keychain.v1".to_owned(),
            local_loopback::FEATURE.to_owned(),
        ],
        system_disk_capacity,
        external_disk_capacities,
    })
}

fn verify_named_share_with_mount_output(
    config: &ClusterConfig,
    local_node_id: &str,
    share: &macluster_core::config::ShareConfig,
    mount_output: &str,
) -> Result<(), AgentError> {
    if share.protocol == macluster_core::storage_uri::StorageProtocol::Smb {
        let server = config
            .nodes
            .get(share.server.as_str())
            .ok_or(AgentError::SharedStorage)?;
        let share_name = share
            .source_root
            .to_str()
            .and_then(|path| path.trim_start_matches('/').split('/').next())
            .filter(|name| !name.is_empty())
            .ok_or(AgentError::SharedStorage)?;
        let logical_target = match fs::read_link(&share.mount_root) {
            Ok(target) if target.is_absolute() => target,
            Ok(_) => return Err(AgentError::SharedStorage),
            Err(_) => share.mount_root.clone(),
        };
        let exact_source = share
            .smb_user
            .as_deref()
            .map(|user| format!("//{user}@{}/{}", server.host, share_name));
        let anonymous_source = format!("//{}/{}", server.host, share_name);
        return if mount_output.lines().any(|line| {
            let Some((actual_source, rest)) = line.split_once(" on ") else {
                return false;
            };
            let source_matches = actual_source == anonymous_source
                || exact_source
                    .as_deref()
                    .is_some_and(|expected| actual_source == expected);
            let Some((destination, metadata)) = rest.split_once(" (") else {
                return false;
            };
            let destination = Path::new(destination);
            source_matches
                && metadata
                    .split(',')
                    .next()
                    .is_some_and(|kind| kind == "smbfs")
                && (logical_target == destination || logical_target.starts_with(destination))
        }) {
            Ok(())
        } else {
            Err(AgentError::SharedStorage)
        };
    }
    let Some(server) = config.nodes.get(share.server.as_str()) else {
        return Err(AgentError::SharedStorage);
    };
    if local_node_id != share.server.as_str() {
        return if named_nfs_mount_matches(
            mount_output,
            &server.host,
            &share.source_root,
            &share.mount_root,
        ) {
            Ok(())
        } else {
            Err(AgentError::SharedStorage)
        };
    }
    let named_share = AgentNamedShare {
        share_uuid: share.share_uuid.clone(),
        server_node_id: share.server.to_string(),
        server_host: server.host.clone(),
        source_root: share.source_root.to_string_lossy().into_owned(),
        mount_root: share.mount_root.to_string_lossy().into_owned(),
    };
    verify_agent_named_share_with_mount_output(local_node_id, &named_share, mount_output)
        .map(|_| ())
}

fn verify_agent_named_share_with_mount_output(
    local_node_id: &str,
    share: &AgentNamedShare,
    mount_output: &str,
) -> Result<PathBuf, AgentError> {
    let source_root = Path::new(&share.source_root);
    let mount_root = Path::new(&share.mount_root);
    let is_server = local_node_id == share.server_node_id;
    let root = if is_server && source_root != mount_root {
        let link = fs::read_link(mount_root)?;
        if link != source_root {
            return Err(AgentError::SharedStorage);
        }
        source_root
    } else {
        mount_root
    };
    let marker = read_share_marker(&root.join(".macluster-share-id"))?;
    if marker.trim() != share.share_uuid {
        return Err(AgentError::SharedStorage);
    }
    let (filesystem, flags) = filesystem_info(root)?;
    if is_server {
        if flags & (libc::MNT_LOCAL as u32) != 0 {
            return root.canonicalize().map_err(AgentError::Io);
        }
        return Err(AgentError::SharedStorage);
    }
    let expected = format!(
        "{}:{} on {} (nfs",
        share.server_host, share.source_root, share.mount_root
    );
    if filesystem == "nfs" && mount_output.lines().any(|line| line.starts_with(&expected)) {
        root.canonicalize().map_err(AgentError::Io)
    } else {
        Err(AgentError::SharedStorage)
    }
}

pub(crate) fn verify_agent_named_share(
    local_node_id: &str,
    share: &AgentNamedShare,
) -> Result<PathBuf, AgentError> {
    let mount_output = if local_node_id == share.server_node_id {
        String::new()
    } else {
        current_mount_output()?
    };
    verify_agent_named_share_with_mount_output(local_node_id, share, &mount_output)
}

fn start_job(
    controller: ControllerEpoch,
    start_token: StartToken,
    job_id: u64,
    spec: JobSpec,
    config: &ClusterConfig,
    state_dir: &Path,
    local_node_id: &str,
) -> Result<StartResult, ProtocolError> {
    config
        .nodes
        .get(local_node_id)
        .ok_or(ProtocolError::NotPermitted)?;
    verify_job_shares(config, local_node_id, spec.required_shares.as_deref())?;
    if spec
        .storage_namespace
        .is_some_and(|namespace| Id128::parse(&config.share_uuid).ok() != Some(namespace))
    {
        return Err(ProtocolError::Conflict);
    }
    if spec.snapshot.is_none() && spec.mode == JobMode::Batch {
        return Err(ProtocolError::InvalidRequest);
    }

    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
    let current_boot_id = boot_id();
    refresh_nfs_reboot_barrier(&mut store, &current_boot_id);
    if nfs_reboot_blocks_jobs(&store, &current_boot_id) {
        return Err(ProtocolError::Busy);
    }
    if store.log_sync_shutdown.is_some() {
        return Err(ProtocolError::Busy);
    }
    if let Some(record) = store
        .active
        .as_ref()
        .filter(|record| record.start_token == start_token)
    {
        if record.job_id != job_id || record.spec != spec {
            return Err(ProtocolError::Conflict);
        }
        return Ok(StartResult {
            start_token,
            accepted: true,
            runner_pid: record.runner_pid,
        });
    }
    if let Some(record) = store
        .tombstones
        .iter()
        .find(|record| record.start_token == start_token)
    {
        if record.job_id != job_id || record.spec != spec {
            return Err(ProtocolError::Conflict);
        }
        return Ok(StartResult {
            start_token,
            accepted: true,
            runner_pid: record.runner_pid,
        });
    }
    if let Some(mut receipt) =
        read_execution_receipt(state_dir, job_id, start_token).map_err(protocol_failed)?
    {
        validate_receipt(&receipt, controller, start_token, job_id, local_node_id)?;
        if receipt.spec != spec {
            return Err(ProtocolError::Conflict);
        }
        let runner_pid = receipt.runner_pid;
        if store.active.is_none() {
            receipt.controller = controller;
            store.active = Some(receipt);
            write_store(state_dir, &store).map_err(protocol_failed)?;
        }
        return Ok(StartResult {
            start_token,
            accepted: true,
            runner_pid,
        });
    }
    if store
        .active
        .as_ref()
        .is_some_and(|record| !record.terminal() || record.log_sync_pending)
    {
        return Err(ProtocolError::Busy);
    }

    prepare_local_job_script(config, state_dir, job_id, &spec)?;

    let storage_node = config
        .nodes
        .get(config.storage_server.as_str())
        .ok_or(ProtocolError::StorageUnavailable)?;
    let mut record = AgentRecord {
        controller,
        start_token,
        job_id,
        node_id: local_node_id.to_owned(),
        shared_root: config.shared_root.to_string_lossy().into_owned(),
        tool_paths: config
            .shares
            .values()
            .flat_map(|share| {
                [
                    share.mount_root.to_string_lossy().into_owned(),
                    share.mount_root.join("bin").to_string_lossy().into_owned(),
                ]
            })
            .collect(),
        named_shares: config
            .shares
            .values()
            .map(|share| {
                let server = config
                    .nodes
                    .get(share.server.as_str())
                    .expect("validated share server is present");
                AgentNamedShare {
                    share_uuid: share.share_uuid.clone(),
                    server_node_id: share.server.to_string(),
                    server_host: server.host.clone(),
                    source_root: share.source_root.to_string_lossy().into_owned(),
                    mount_root: share.mount_root.to_string_lossy().into_owned(),
                }
            })
            .collect(),
        spec,
        phase: RuntimePhase::Launching,
        authorized: false,
        runner_pid: None,
        runner_start_id: None,
        child_pid: None,
        child_start_id: None,
        task_start_gated: true,
        share_uuid: Some(config.share_uuid.clone()),
        storage_node_id: Some(config.storage_server.to_string()),
        storage_host: Some(storage_node.host.clone()),
        storage_source_root: Some(config.primary_source_root().to_string_lossy().into_owned()),
        terminal_state: None,
        exit_code: None,
        end_reason: None,
        termination_cause: None,
        cancel_requested: false,
        force_cancel: false,
        boot_id: boot_id(),
        log_sync_pending: false,
        log_sync_retry_after_unix_ms: None,
        started_unix_ms: now_ms(),
    };
    store.controller = Some(controller);
    if let Some(previous) = store.active.take() {
        store.tombstones.push(previous);
    }
    store.active = Some(record.clone());
    write_store(state_dir, &store).map_err(protocol_failed)?;

    let executable = std::env::current_exe().map_err(protocol_failed)?;
    let arguments = vec![
        "internal".into(),
        "runner".into(),
        "--state-dir".into(),
        state_dir.to_string_lossy().into_owned(),
        "--job-id".into(),
        job_id.to_string(),
        "--start-token".into(),
        start_token.to_string(),
    ];
    let launch_result = if local_loopback::required(
        config,
        local_node_id,
        record.spec.required_shares.as_deref(),
    ) {
        local_loopback::launch(
            state_dir,
            config,
            local_node_id,
            local_loopback::CommandSpec {
                program: executable,
                arguments,
                working_directory: state_dir.to_path_buf(),
            },
        )
        .map_err(|error| {
            format!(
                "could not start the local job through SSH loopback; enable Remote Login for this account and retry: {error}"
            )
        })
    } else {
        let mut runner = Command::new(&executable);
        runner
            .args(&arguments)
            .current_dir(state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_vendor = "apple")]
        use std::os::unix::process::CommandExt;
        #[cfg(target_vendor = "apple")]
        runner.process_group(0);
        match runner.spawn() {
            Ok(mut child) => {
                let pid = child.id();
                match wait_for_process_start_identity(pid) {
                    Some(start_id) => Ok(local_loopback::LaunchedProcess { pid, start_id }),
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        Err("could not verify detached runner process identity".into())
                    }
                }
            }
            Err(error) => Err(error.to_string()),
        }
    };
    let launched = match launch_result {
        Ok(launched) => launched,
        Err(error) => {
            record.terminal_state = Some(JobState::Failed);
            record.end_reason = Some(format!("could not launch runner: {error}"));
            store.active = Some(record);
            let _ = write_store(state_dir, &store);
            return Err(ProtocolError::Failed(error));
        }
    };
    record.runner_pid = Some(launched.pid);
    record.runner_start_id = Some(launched.start_id);
    record.authorized = true;
    store.active = Some(record.clone());
    write_store(state_dir, &store).map_err(protocol_failed)?;
    Ok(StartResult {
        start_token,
        accepted: true,
        runner_pid: record.runner_pid,
    })
}

fn prepare_local_job_script(
    config: &ClusterConfig,
    state_dir: &Path,
    job_id: u64,
    spec: &JobSpec,
) -> Result<PathBuf, ProtocolError> {
    let local_job_dir = state_dir.join("jobs").join(job_id.to_string());
    fs::create_dir_all(&local_job_dir).map_err(protocol_failed)?;
    fs::set_permissions(&local_job_dir, fs::Permissions::from_mode(0o700))
        .map_err(protocol_failed)?;
    let local_script = local_job_dir.join("script.sh");
    let Some(snapshot) = spec.snapshot.as_ref() else {
        return Ok(local_script);
    };
    if local_script.exists() {
        verify_file(&local_script, snapshot).map_err(|_| ProtocolError::StorageUnavailable)?;
        return Ok(local_script);
    }
    let upload = JobSnapshotUpload {
        job_id,
        snapshot: snapshot.clone(),
    };
    let staged = job_snapshot_path(state_dir, &upload).map_err(protocol_failed)?;
    let source = if staged.exists() {
        verify_file(&staged, snapshot).map_err(|_| ProtocolError::StorageUnavailable)?;
        staged
    } else {
        // Compatibility path for an older controller that predates
        // compute-side snapshot staging.
        let shared = spec
            .shared_job_dir(&config.shared_root, job_id)
            .join("script.sh");
        verify_file(&shared, snapshot).map_err(|_| ProtocolError::StorageUnavailable)?;
        shared
    };
    copy_snapshot(&source, &local_script, snapshot).map_err(protocol_failed)?;
    Ok(local_script)
}

fn named_shares_for_job<'a>(
    config: &'a ClusterConfig,
    required_shares: Option<&[String]>,
) -> Result<Vec<&'a ShareConfig>, ProtocolError> {
    match required_shares {
        Some(required) => required
            .iter()
            .map(|share_id| {
                config
                    .shares
                    .get(share_id)
                    .ok_or(ProtocolError::InvalidRequest)
            })
            .collect(),
        None => Ok(config.shares.values().collect()),
    }
}

fn cancel_job(
    controller: ControllerEpoch,
    token: StartToken,
    job_id: u64,
    force: bool,
    state_dir: &Path,
) -> Result<(), ProtocolError> {
    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
    let record = store
        .active
        .as_mut()
        .filter(|record| record.start_token == token && record.job_id == job_id)
        .ok_or(ProtocolError::NotFound)?;
    if record.terminal() {
        return Ok(());
    }
    record.cancel_requested = true;
    if record.termination_cause.is_none() {
        record.termination_cause = Some(JobState::Cancelled);
        record.end_reason = Some("cancelled by user".into());
        record.force_cancel = force;
    } else if record.termination_cause == Some(JobState::Cancelled) {
        record.force_cancel |= force;
    }
    store.controller = Some(controller);
    write_store(state_dir, &store).map_err(protocol_failed)
}

fn fence(controller: ControllerEpoch, state_dir: &Path) -> Result<(), ProtocolError> {
    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
    store.controller = Some(controller);
    write_store(state_dir, &store).map_err(protocol_failed)
}

fn validate_receipt(
    record: &AgentRecord,
    controller: ControllerEpoch,
    token: StartToken,
    job_id: u64,
    node_id: &str,
) -> Result<(), ProtocolError> {
    if record.controller.controller_uuid != controller.controller_uuid
        || record.controller.epoch > controller.epoch
    {
        return Err(ProtocolError::Failed(
            "execution receipt belongs to another controller or a newer epoch".into(),
        ));
    }
    if record.start_token != token || record.job_id != job_id || record.node_id != node_id {
        return Err(ProtocolError::Conflict);
    }
    Ok(())
}

fn recover_job(
    controller: ControllerEpoch,
    token: StartToken,
    job_id: u64,
    _config: &ClusterConfig,
    state_dir: &Path,
    node_id: &str,
) -> Result<ExecutionStatus, ProtocolError> {
    {
        let _lock = StateLock::acquire_existing(state_dir).map_err(protocol_failed)?;
        let mut store = read_store(state_dir).map_err(protocol_failed)?;
        admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
        if store.log_sync_shutdown.is_some() {
            return Err(ProtocolError::Busy);
        }
        match store.active.as_ref() {
            Some(active) => validate_receipt(active, controller, token, job_id, node_id)?,
            None => {
                let mut receipt = read_execution_receipt(state_dir, job_id, token)
                    .map_err(protocol_failed)?
                    .ok_or(ProtocolError::NotFound)?;
                validate_receipt(&receipt, controller, token, job_id, node_id)?;
                receipt.controller = controller;
                store.active = Some(receipt);
            }
        }
        write_store(state_dir, &store).map_err(protocol_failed)?;
    }
    status(state_dir)
}

fn status(state_dir: &Path) -> Result<ExecutionStatus, ProtocolError> {
    let current_boot = boot_id();
    let recovery = {
        let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
        let mut store = read_store(state_dir).map_err(protocol_failed)?;
        let had_stale_barrier = store.nfs_reboot_barrier.is_some();
        refresh_nfs_reboot_barrier(&mut store, &current_boot);
        if compact_tombstones(&mut store) {
            write_store(state_dir, &store).map_err(protocol_failed)?;
        }
        if had_stale_barrier && store.nfs_reboot_barrier.is_none() {
            write_store(state_dir, &store).map_err(protocol_failed)?;
        }
        let legacy_interactive_log_pending = store.active.as_ref().is_some_and(|record| {
            record.terminal() && record.log_sync_pending && record.spec.mode == JobMode::Interactive
        });
        if legacy_interactive_log_pending {
            // Interactive output has already been streamed to the attached
            // terminal. Older records may still carry a pending shared-log
            // flag; release the node instead of blocking the next task.
            let record = store.active.as_mut().expect("checked interactive record");
            record.log_sync_pending = false;
            record.log_sync_retry_after_unix_ms = None;
            write_store(state_dir, &store).map_err(protocol_failed)?;
        }
        let Some(record) = store.active.as_mut() else {
            return Err(ProtocolError::NotFound);
        };
        if record.terminal() {
            None
        } else if boot_id_changed(&record.boot_id, &current_boot) {
            mark_lost_execution(
                record,
                "node rebooted while task was active; the task process no longer exists",
            );
            write_store(state_dir, &store).map_err(protocol_failed)?;
            None
        } else if record.task_start_gated
            && record.phase == RuntimePhase::Launching
            && !record.authorized
        {
            // start_job persists an unauthorized launch record before it
            // creates the runner. If the controller process dies in that
            // window, the runner cannot pass its authorization gate and no
            // user task can have started.
            mark_lost_execution(
                record,
                "controller disappeared before authorizing the runner; user code was not started",
            );
            write_store(state_dir, &store).map_err(protocol_failed)?;
            None
        } else {
            let runner = match (record.runner_pid, record.runner_start_id.as_deref()) {
                (Some(pid), Some(start_id)) => process_identity(pid, start_id),
                _ => ProcessIdentity::Unverifiable,
            };
            match runner {
                ProcessIdentity::Match => None,
                ProcessIdentity::Gone | ProcessIdentity::Reused => {
                    match (record.child_pid, record.child_start_id.as_deref()) {
                        (Some(pid), Some(start_id)) => {
                            Some((record.job_id, record.start_token, pid, start_id.to_owned()))
                        }
                        _ if record.task_start_gated
                            && matches!(
                                record.phase,
                                RuntimePhase::Launching | RuntimePhase::Unknown
                            )
                            && record.child_pid.is_none()
                            && record.child_start_id.is_none() =>
                        {
                            mark_lost_execution(
                                record,
                                "runner disappeared before releasing the task start gate; user code was not started",
                            );
                            write_store(state_dir, &store).map_err(protocol_failed)?;
                            None
                        }
                        _ => {
                            record.phase = RuntimePhase::Unknown;
                            record.end_reason = Some("runner disappeared before the task process identity was saved; manual reconciliation is required".into());
                            write_store(state_dir, &store).map_err(protocol_failed)?;
                            None
                        }
                    }
                }
                ProcessIdentity::Unverifiable => {
                    record.phase = RuntimePhase::Unknown;
                    record.end_reason = Some(
                        "runner process identity could not be verified; the node remains reserved"
                            .into(),
                    );
                    write_store(state_dir, &store).map_err(protocol_failed)?;
                    None
                }
            }
        }
    };

    if let Some((job_id, token, child_pid, child_start_id)) = recovery {
        let stopped = runner::stop_orphan_task_group(child_pid, &child_start_id);
        let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
        let mut store = read_store(state_dir).map_err(protocol_failed)?;
        if let Some(record) = store.active.as_mut().filter(|record| {
            record.job_id == job_id && record.start_token == token && !record.terminal()
        }) {
            if stopped {
                mark_lost_execution(
                    record,
                    "runner disappeared; its task process group was stopped during recovery",
                );
            } else {
                record.phase = RuntimePhase::Unknown;
                record.end_reason = Some("runner disappeared, but the task process group could not be safely verified or stopped; manual reconciliation is required".into());
            }
        }
        write_store(state_dir, &store).map_err(protocol_failed)?;
    }

    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let store = read_store(state_dir).map_err(protocol_failed)?;
    store
        .active
        .map(|record| record.status())
        .ok_or(ProtocolError::NotFound)
}

fn mark_lost_execution(record: &mut AgentRecord, reason: &str) {
    let user_code_never_started = record.task_start_gated
        && matches!(
            record.phase,
            RuntimePhase::Launching | RuntimePhase::Unknown
        )
        && record.child_pid.is_none()
        && record.child_start_id.is_none();
    let cancelled_or_timed_out = record.termination_cause;
    if cancelled_or_timed_out.is_none() {
        record.end_reason = Some(reason.to_owned());
    }
    record.terminal_state = Some(cancelled_or_timed_out.unwrap_or(JobState::NodeLost));
    record.phase = RuntimePhase::Idle;
    record.child_pid = None;
    record.child_start_id = None;
    record.log_sync_pending = !user_code_never_started;
    record.log_sync_retry_after_unix_ms = None;
}

fn commit_log_sync_result(
    state_dir: &Path,
    snapshot: AgentRecord,
    sync: io::Result<()>,
) -> Result<(), ProtocolError> {
    let _lock = match StateLock::acquire_existing(state_dir) {
        Ok(lock) => lock,
        Err(AgentError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(protocol_failed(error)),
    };
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    let Some(record) = store.active.as_mut().filter(|record| {
        record.job_id == snapshot.job_id && record.start_token == snapshot.start_token
    }) else {
        return Ok(());
    };
    record.share_uuid = snapshot.share_uuid;
    record.storage_node_id = snapshot.storage_node_id;
    record.storage_host = snapshot.storage_host;
    record.storage_source_root = snapshot.storage_source_root;
    let mut cleanup_record = None;
    match sync {
        Ok(()) => {
            record.log_sync_pending = false;
            record.log_sync_retry_after_unix_ms = None;
            cleanup_record = Some(record.clone());
        }
        Err(_) => {
            // Another publisher may have succeeded after this attempt took
            // its snapshot. Completion is monotonic for one execution token.
            record.log_sync_retry_after_unix_ms = record
                .log_sync_pending
                .then(|| now_ms().saturating_add(LOG_SYNC_RETRY_DELAY_MS));
        }
    }
    write_store(state_dir, &store).map_err(protocol_failed)?;
    drop(_lock);
    if let Some(record) = cleanup_record {
        // Shared logs are durable now. Preserve execution receipts, but bound
        // the duplicate local log spool on this Agent.
        let _ = runner::prune_synced_log_payloads(state_dir, &record);
    }
    Ok(())
}

fn hydrate_record_storage_identity(record: &mut AgentRecord, config: &ClusterConfig) {
    if record.share_uuid.is_some()
        && record.storage_node_id.is_some()
        && record.storage_host.is_some()
        && record.storage_source_root.is_some()
    {
        // A completed task retains its output locally while NFS endpoints move.
        // Only rebind the host when the storage namespace and paths are unchanged.
        if record.terminal()
            && record.log_sync_pending
            && record
                .share_uuid
                .as_deref()
                .is_some_and(|uuid| uuid.eq_ignore_ascii_case(&config.share_uuid))
            && record.storage_node_id.as_deref() == Some(config.storage_server.as_str())
            && Path::new(&record.shared_root) == config.shared_root
            && record.storage_source_root.as_deref().map(Path::new)
                == Some(config.primary_source_root())
            && let Some(storage) = config.nodes.get(config.storage_server.as_str())
        {
            record.storage_host = Some(storage.host.clone());
        }
        return;
    }
    if Path::new(&record.shared_root) != config.shared_root {
        return;
    }
    let Some(storage) = config.nodes.get(config.storage_server.as_str()) else {
        return;
    };
    record.share_uuid = Some(config.share_uuid.clone());
    record.storage_node_id = Some(config.storage_server.to_string());
    record.storage_host = Some(storage.host.clone());
    record.storage_source_root = Some(config.primary_source_root().to_string_lossy().into_owned());
}

pub fn run_runner(state_dir: &Path, job_id: u64, token: StartToken) -> i32 {
    match runner::run(state_dir, job_id, token) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("runner error: {error}");
            1
        }
    }
}

/// Attach the current terminal to an authorized interactive task on this node.
pub fn serve_attach_stdio<R, W>(
    input: &mut R,
    output: &mut W,
    state_dir: &Path,
    node_id: &str,
    job_id: u64,
    start_token: StartToken,
) -> Result<(), AgentError>
where
    R: Read + std::os::fd::AsRawFd,
    W: Write + std::os::fd::AsRawFd,
{
    runner::serve_attach_stdio(input, output, state_dir, node_id, job_id, start_token)
}

pub(crate) fn load_active(
    state_dir: &Path,
    job_id: u64,
    token: StartToken,
) -> Result<AgentRecord, AgentError> {
    let _lock = StateLock::acquire(state_dir)?;
    let store = read_store(state_dir)?;
    store
        .active
        .filter(|record| record.job_id == job_id && record.start_token == token)
        .ok_or_else(|| AgentError::State("active execution identity changed".into()))
}

pub(crate) fn write_active(state_dir: &Path, record: AgentRecord) -> Result<(), AgentError> {
    let _lock = StateLock::acquire(state_dir)?;
    let mut store = read_store(state_dir)?;
    if !store.active.as_ref().is_some_and(|current| {
        current.job_id == record.job_id && current.start_token == record.start_token
    }) {
        return Err(AgentError::State(
            "active execution identity changed".into(),
        ));
    }
    let mut record = record;
    if let Some(current) = store.active.as_ref() {
        record.cancel_requested |= current.cancel_requested;
        record.force_cancel |= current.force_cancel;
        if record.termination_cause.is_none() {
            record.termination_cause = current.termination_cause;
        }
        if record.end_reason.is_none() {
            record.end_reason = current.end_reason.clone();
        }
        record.log_sync_pending &= current.log_sync_pending;
        if record.log_sync_pending {
            record.log_sync_retry_after_unix_ms = record
                .log_sync_retry_after_unix_ms
                .or(current.log_sync_retry_after_unix_ms);
        } else {
            record.log_sync_retry_after_unix_ms = None;
        }
    }
    store.active = Some(record);
    write_store(state_dir, &store)
}

pub(crate) fn mark_termination_cause(
    state_dir: &Path,
    job_id: u64,
    token: StartToken,
    state: JobState,
    reason: &str,
) -> Result<(), AgentError> {
    let _lock = StateLock::acquire(state_dir)?;
    let mut store = read_store(state_dir)?;
    let record = store
        .active
        .as_mut()
        .filter(|record| record.job_id == job_id && record.start_token == token)
        .ok_or_else(|| AgentError::State("active execution identity changed".into()))?;
    if record.terminal() {
        return Ok(());
    }
    if record.termination_cause.is_none() {
        record.termination_cause = Some(state);
        record.end_reason = Some(reason.to_owned());
        record.cancel_requested = true;
    }
    write_store(state_dir, &store)
}

pub(crate) fn finalize_active(
    state_dir: &Path,
    job_id: u64,
    token: StartToken,
    state: JobState,
    exit_code: Option<i32>,
    reason: Option<String>,
) -> Result<AgentRecord, AgentError> {
    finalize_active_with_log_sync(state_dir, job_id, token, state, exit_code, reason, true)
}

pub(crate) fn finalize_active_with_log_sync(
    state_dir: &Path,
    job_id: u64,
    token: StartToken,
    state: JobState,
    exit_code: Option<i32>,
    reason: Option<String>,
    log_sync_pending: bool,
) -> Result<AgentRecord, AgentError> {
    let _lock = StateLock::acquire(state_dir)?;
    let mut store = read_store(state_dir)?;
    let record = store
        .active
        .as_mut()
        .filter(|record| record.job_id == job_id && record.start_token == token)
        .ok_or_else(|| AgentError::State("active execution identity changed".into()))?;
    let final_state = record.termination_cause.unwrap_or(state);
    if record.termination_cause.is_none() {
        record.end_reason = reason;
    }
    record.terminal_state = Some(final_state);
    record.exit_code = exit_code;
    record.phase = RuntimePhase::Idle;
    record.child_pid = None;
    record.child_start_id = None;
    record.log_sync_pending = log_sync_pending;
    record.log_sync_retry_after_unix_ms = None;
    let output = record.clone();
    write_store(state_dir, &store)?;
    Ok(output)
}

pub(crate) fn active_record(
    state_dir: &Path,
    job_id: u64,
    token: StartToken,
) -> Result<AgentRecord, AgentError> {
    load_active(state_dir, job_id, token)
}

pub(crate) fn wait_for_active_execution(
    state_dir: &Path,
    job_id: u64,
    token: StartToken,
    timeout: std::time::Duration,
) -> Result<AgentRecord, AgentError> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        {
            let _lock = StateLock::acquire(state_dir)?;
            let store = read_store(state_dir)?;
            match store.active {
                Some(record) if record.job_id == job_id && record.start_token == token => {
                    return Ok(record);
                }
                Some(record) if !record.terminal() => {
                    return Err(AgentError::State(
                        "a different execution identity is active".into(),
                    ));
                }
                _ => {}
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(AgentError::State(
                "active execution identity did not become ready for attachment".into(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

pub(crate) fn local_script_path(state_dir: &Path, job_id: u64) -> PathBuf {
    state_dir
        .join("jobs")
        .join(job_id.to_string())
        .join("script.sh")
}

fn admit_epoch(store: &mut AgentStore, request: ControllerEpoch) -> Result<(), String> {
    if store.reset_fence || store.pending_archive.is_some() || store.pending_handoff.is_some() {
        return Err(
            "agent administrative transition must be resumed before controller requests".into(),
        );
    }
    if store.controller.is_none() && !store.retired_controllers.is_empty() {
        return Err("retired agent requires an explicit idle claim".into());
    }
    if let Some(current) = store.controller {
        if current.controller_uuid != request.controller_uuid {
            return Err(
                "a different controller owns this agent; explicit recovery is required".into(),
            );
        }
        if request.epoch < current.epoch {
            return Err(format!(
                "request epoch {} is older than accepted epoch {}",
                request.epoch, current.epoch
            ));
        }
    }
    if store
        .controller
        .is_none_or(|current| request.epoch > current.epoch)
    {
        store.controller = Some(request);
    }
    Ok(())
}

#[cfg(test)]
fn verify_share(config: &ClusterConfig, local_node_id: &str) -> Result<(), AgentError> {
    let mount_output = current_mount_output()?;
    verify_share_with_mount_output(config, local_node_id, &mount_output)
}

fn verify_job_shares(
    config: &ClusterConfig,
    local_node_id: &str,
    required_shares: Option<&[String]>,
) -> Result<(), ProtocolError> {
    verify_job_shares_with_mount_provider(config, local_node_id, required_shares, || {
        current_mount_output().map_err(protocol_failed)
    })
}

fn verify_job_shares_with_mount_provider(
    config: &ClusterConfig,
    local_node_id: &str,
    required_shares: Option<&[String]>,
    mount_provider: impl FnOnce() -> Result<String, ProtocolError>,
) -> Result<(), ProtocolError> {
    let mount_output = mount_provider()?;
    verify_share_with_mount_output(config, local_node_id, &mount_output)
        .map_err(|_| ProtocolError::StorageUnavailable)?;
    for share in named_shares_for_job(config, required_shares)? {
        verify_named_share_with_mount_output(config, local_node_id, share, &mount_output)
            .map_err(|_| ProtocolError::StorageUnavailable)?;
    }
    Ok(())
}

fn current_mount_output() -> Result<String, AgentError> {
    let mounts = Command::new("/sbin/mount").output()?;
    if !mounts.status.success() {
        return Err(AgentError::State(format!(
            "could not inspect mounted filesystems: {}",
            String::from_utf8_lossy(&mounts.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&mounts.stdout).into_owned())
}

fn verify_share_with_mount_output(
    config: &ClusterConfig,
    local_node_id: &str,
    mount_output: &str,
) -> Result<(), AgentError> {
    let Some(storage) = config.nodes.get(config.storage_server.as_str()) else {
        return Err(AgentError::SharedStorage);
    };
    let expected_nfs_mount = primary_nfs_mount_matches(
        mount_output,
        &storage.host,
        config.primary_source_root(),
        &config.shared_root,
    );
    if local_node_id != config.storage_server.as_str() {
        return if expected_nfs_mount {
            Ok(())
        } else {
            Err(AgentError::SharedStorage)
        };
    }
    let marker = read_share_marker(&config.shared_root.join(".macluster-share-id"))?;
    if marker.trim() != config.share_uuid {
        return Err(AgentError::SharedStorage);
    }
    let (filesystem, flags) = filesystem_info(&config.shared_root)?;
    if share_mount_valid(
        local_node_id,
        config.storage_server.as_str(),
        &filesystem,
        flags,
        expected_nfs_mount,
    ) {
        Ok(())
    } else {
        Err(AgentError::SharedStorage)
    }
}

fn verify_record_primary_share(record: &AgentRecord) -> Result<(), AgentError> {
    let Some(share_uuid) = record.share_uuid.as_deref() else {
        return Err(AgentError::SharedStorage);
    };
    let Some(storage_node_id) = record.storage_node_id.as_deref() else {
        return Err(AgentError::SharedStorage);
    };
    let Some(storage_host) = record.storage_host.as_deref() else {
        return Err(AgentError::SharedStorage);
    };
    let Some(source_root) = record.storage_source_root.as_deref() else {
        return Err(AgentError::SharedStorage);
    };
    let root = Path::new(&record.shared_root);
    let mounts = Command::new("/sbin/mount").output()?;
    let mount_output = String::from_utf8_lossy(&mounts.stdout);
    let expected_nfs_mount =
        primary_nfs_mount_matches(&mount_output, storage_host, Path::new(source_root), root);
    if record.node_id != storage_node_id {
        return if expected_nfs_mount {
            Ok(())
        } else {
            Err(AgentError::SharedStorage)
        };
    }
    let marker = read_share_marker(&root.join(".macluster-share-id"))?;
    if marker.trim() != share_uuid {
        return Err(AgentError::SharedStorage);
    }
    let (filesystem, flags) = filesystem_info(root)?;
    if share_mount_valid(
        &record.node_id,
        storage_node_id,
        &filesystem,
        flags,
        expected_nfs_mount,
    ) {
        Ok(())
    } else {
        Err(AgentError::SharedStorage)
    }
}

fn primary_nfs_mount_matches(
    mount_output: &str,
    storage_host: &str,
    source_root: &Path,
    mount_root: &Path,
) -> bool {
    let expected = format!(
        "{storage_host}:{} on {} (nfs",
        source_root.display(),
        mount_root.display()
    );
    mount_output
        .lines()
        .filter(|line| line.starts_with(&expected))
        .count()
        == 1
}

fn named_nfs_mount_matches(
    mount_output: &str,
    server_host: &str,
    source_root: &Path,
    mount_root: &Path,
) -> bool {
    let expected = format!(
        "{server_host}:{} on {} (nfs",
        source_root.display(),
        mount_root.display()
    );
    mount_output
        .lines()
        .filter(|line| line.starts_with(&expected))
        .count()
        == 1
}

fn read_share_marker(path: &Path) -> Result<String, AgentError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AgentError::SharedStorage);
    }
    Ok(fs::read_to_string(path)?)
}

#[cfg(target_vendor = "apple")]
fn filesystem_info(path: &Path) -> io::Result<(String, u32)> {
    use std::mem::MaybeUninit;

    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let mut info = MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    let filesystem = unsafe { CStr::from_ptr(info.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok((filesystem, info.f_flags))
}

#[cfg(not(target_vendor = "apple"))]
fn filesystem_info(_path: &Path) -> io::Result<(String, u32)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "macOS filesystem metadata is unavailable",
    ))
}

fn share_mount_valid(
    local_node_id: &str,
    storage_node_id: &str,
    filesystem: &str,
    flags: u32,
    expected_nfs_mount: bool,
) -> bool {
    if filesystem == "nfs" {
        expected_nfs_mount
    } else {
        local_node_id == storage_node_id && flags & (libc::MNT_LOCAL as u32) != 0
    }
}

fn verify_file(path: &Path, snapshot: &SnapshotRef) -> Result<(), AgentError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() != snapshot.size_bytes || metadata.len() > MAX_SNAPSHOT_BYTES {
        return Err(AgentError::SnapshotMismatch);
    }
    let bytes = fs::read(path)?;
    if sha256_hex(&bytes).map_err(|error| AgentError::State(error.to_string()))? != snapshot.sha256
    {
        return Err(AgentError::SnapshotMismatch);
    }
    Ok(())
}

fn copy_snapshot(source: &Path, target: &Path, snapshot: &SnapshotRef) -> Result<(), AgentError> {
    if target.exists() {
        verify_file(target, snapshot)?;
        return Ok(());
    }
    verify_file(source, snapshot)?;
    let temp = target.with_extension(format!("{}.tmp", Id128::random()));
    let result = (|| -> io::Result<()> {
        let mut input = File::open(source)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        fs::rename(&temp, target)?;
        File::open(target.parent().expect("job dir exists"))?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result?;
    verify_file(target, snapshot)
}

fn read_store(state_dir: &Path) -> Result<AgentStore, AgentError> {
    let path = state_dir.join("agent-state.json");
    if !path.exists() {
        return Ok(AgentStore::default());
    }
    serde_json::from_slice(&fs::read(path)?).map_err(|error| AgentError::State(error.to_string()))
}

fn write_store(state_dir: &Path, store: &AgentStore) -> Result<(), AgentError> {
    fs::create_dir_all(state_dir)?;
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
    // The receipt is durable before a Running/authorized main record can be
    // committed and before the runner releases its user-code start gate.
    if let Some(active) = &store.active {
        write_execution_receipt(state_dir, active)?;
    }
    let mut compacted = store.clone();
    compact_tombstones(&mut compacted);
    let bytes =
        serde_json::to_vec(&compacted).map_err(|error| AgentError::State(error.to_string()))?;
    let path = state_dir.join("agent-state.json");
    let temp = state_dir.join(format!(".agent-state-{}.tmp", Id128::random()));
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result?;
    Ok(())
}

fn compact_tombstones(store: &mut AgentStore) -> bool {
    let excess = store.tombstones.len().saturating_sub(MAX_AGENT_TOMBSTONES);
    if excess == 0 {
        return false;
    }
    store.tombstones.drain(..excess);
    true
}

fn execution_receipt_path(state: &Path, job_id: u64, token: StartToken) -> PathBuf {
    state
        .join("jobs")
        .join(job_id.to_string())
        .join(format!("execution-{token}.json"))
}

fn read_execution_receipt(
    state: &Path,
    job_id: u64,
    token: StartToken,
) -> Result<Option<AgentRecord>, AgentError> {
    let path = execution_receipt_path(state, job_id, token);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > macluster_protocol::framing::MAX_FRAME_BYTES as u64
    {
        return Err(AgentError::State("invalid execution receipt file".into()));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| AgentError::State(error.to_string()))
}

fn write_execution_receipt(state: &Path, record: &AgentRecord) -> Result<(), AgentError> {
    let path = execution_receipt_path(state, record.job_id, record.start_token);
    let parent = path.parent().expect("job directory");
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    let temporary = parent.join(format!(".execution-{}.tmp", Id128::random()));
    let result = (|| -> Result<(), AgentError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(
            &serde_json::to_vec(record).map_err(|error| AgentError::State(error.to_string()))?,
        )?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        File::open(parent)?.sync_all()?;
        // Persist the job-directory entry before a task can pass its start gate.
        File::open(parent.parent().expect("jobs directory"))?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

struct StateLock(File);
impl StateLock {
    fn acquire_existing(state_dir: &Path) -> Result<Self, AgentError> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(state_dir.join("agent.lock"))?;
        if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self(lock))
    }

    fn acquire(state_dir: &Path) -> Result<Self, AgentError> {
        fs::create_dir_all(state_dir)?;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(state_dir.join("agent.lock"))?;
        let result = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) };
        if result != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self(lock))
    }
}
impl Drop for StateLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN);
        }
    }
}

fn protocol_failed(error: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::Failed(error.to_string())
}

fn check_local_storage(config: &ClusterConfig, local_node_id: &str) -> Result<(), ProtocolError> {
    if config.storage_server.as_str() != local_node_id {
        return Err(ProtocolError::NotPermitted);
    }
    let root = config.primary_source_root();
    let marker = root.join(".macluster-share-id");
    let metadata = fs::symlink_metadata(&marker).map_err(protocol_failed)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(ProtocolError::Failed(
            "primary storage marker is not a regular file".into(),
        ));
    }
    let value = fs::read_to_string(&marker).map_err(protocol_failed)?;
    if value.trim() != config.share_uuid {
        return Err(ProtocolError::Failed(
            "primary storage marker UUID does not match".into(),
        ));
    }
    #[cfg(target_vendor = "apple")]
    {
        use std::os::unix::ffi::OsStrExt;
        let path =
            CString::new(root.as_os_str().as_bytes()).map_err(|error| protocol_failed(error))?;
        let mut info = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
            return Err(protocol_failed(io::Error::last_os_error()));
        }
        let info = unsafe { info.assume_init() };
        let filesystem = unsafe { CStr::from_ptr(info.f_fstypename.as_ptr()) }.to_string_lossy();
        if filesystem == "nfs" || info.f_flags & (libc::MNT_LOCAL as u32) == 0 {
            return Err(ProtocolError::Failed(
                "storage server primary root is not on a local filesystem".into(),
            ));
        }
    }
    Ok(())
}

fn authorize_storage_snapshot(
    config: &ClusterConfig,
    local_node_id: &str,
    state_dir: &Path,
    controller: ControllerEpoch,
) -> Result<(), ProtocolError> {
    if config.storage_server.as_str() != local_node_id {
        return Err(ProtocolError::NotPermitted);
    }
    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
    store.controller = Some(controller);
    write_store(state_dir, &store).map_err(protocol_failed)
}

fn validate_snapshot_upload(upload: &SnapshotUpload) -> Result<(), ProtocolError> {
    if upload.job_id == 0 {
        return Err(ProtocolError::InvalidRequest);
    }
    if upload.snapshot.size_bytes > MAX_SNAPSHOT_BYTES
        || upload.snapshot.sha256.len() != 64
        || !upload
            .snapshot
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || upload.snapshot.sha256 != upload.snapshot.sha256.to_ascii_lowercase()
    {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

fn ensure_snapshot_upload_root(state_dir: &Path) -> Result<PathBuf, ProtocolError> {
    let root = state_dir.join("snapshot-uploads");
    fs::create_dir_all(&root).map_err(protocol_failed)?;
    let metadata = fs::symlink_metadata(&root).map_err(protocol_failed)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ProtocolError::Failed(
            "snapshot upload root is unsafe".into(),
        ));
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).map_err(protocol_failed)?;
    Ok(root)
}

fn snapshot_upload_path(
    state_dir: &Path,
    upload: &SnapshotUpload,
) -> Result<PathBuf, ProtocolError> {
    validate_snapshot_upload(upload)?;
    Ok(ensure_snapshot_upload_root(state_dir)?
        .join(format!("{}-{}.part", upload.job_id, upload.snapshot.sha256)))
}

fn begin_snapshot_upload(state_dir: &Path, upload: &SnapshotUpload) -> Result<(), ProtocolError> {
    let path = snapshot_upload_path(state_dir, upload)?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(protocol_failed)?;
    file.sync_all().map_err(protocol_failed)?;
    File::open(
        path.parent()
            .ok_or_else(|| ProtocolError::Failed("snapshot upload path has no parent".into()))?,
    )
    .and_then(|directory| directory.sync_all())
    .map_err(protocol_failed)
}

fn write_snapshot_chunk(
    state_dir: &Path,
    upload: &SnapshotUpload,
    offset: u64,
    data_hex: &str,
) -> Result<(), ProtocolError> {
    let data = hex_decode(data_hex).map_err(protocol_failed)?;
    if data.is_empty() || data.len() > SNAPSHOT_UPLOAD_CHUNK_BYTES {
        return Err(ProtocolError::InvalidRequest);
    }
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(ProtocolError::InvalidRequest)?;
    if end > upload.snapshot.size_bytes {
        return Err(ProtocolError::InvalidRequest);
    }
    let path = snapshot_upload_path(state_dir, upload)?;
    let metadata = fs::symlink_metadata(&path).map_err(protocol_failed)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > upload.snapshot.size_bytes
        || offset > metadata.len()
    {
        return Err(ProtocolError::InvalidRequest);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(protocol_failed)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(protocol_failed)?;
    file.write_all(&data).map_err(protocol_failed)?;
    file.sync_all().map_err(protocol_failed)
}

fn commit_snapshot_upload(
    config: &ClusterConfig,
    local_node_id: &str,
    state_dir: &Path,
    upload: &SnapshotUpload,
) -> Result<(), ProtocolError> {
    if config.storage_server.as_str() != local_node_id {
        return Err(ProtocolError::NotPermitted);
    }
    validate_snapshot_upload(upload)?;
    let source = snapshot_upload_path(state_dir, upload)?;
    verify_file(&source, &upload.snapshot)
        .map_err(|_| protocol_failed("staged snapshot digest or size does not match"))?;
    let mut target = config.primary_source_root().join("jobs");
    if let Some(namespace) = upload.storage_namespace {
        target.push(namespace.to_string());
    }
    target.push(upload.job_id.to_string());
    fs::create_dir_all(&target).map_err(protocol_failed)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).map_err(protocol_failed)?;
    let destination = target.join("script.sh");
    if destination.exists() {
        verify_file(&destination, &upload.snapshot)
            .map_err(|_| protocol_failed("published snapshot digest or size does not match"))?;
    } else {
        let temp = target.join(format!(".script-{}.tmp", Id128::random()));
        let result = (|| -> io::Result<()> {
            let mut input = File::open(&source)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temp)?;
            io::copy(&mut input, &mut output)?;
            output.sync_all()?;
            fs::rename(&temp, &destination)?;
            File::open(&target)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result.map_err(protocol_failed)?;
        verify_file(&destination, &upload.snapshot)
            .map_err(|_| protocol_failed("published snapshot digest or size does not match"))?;
    }
    fs::remove_file(source).map_err(protocol_failed)
}

fn authorize_job_snapshot(
    config: &ClusterConfig,
    local_node_id: &str,
    state_dir: &Path,
    controller: ControllerEpoch,
) -> Result<(), ProtocolError> {
    let node = config
        .nodes
        .get(local_node_id)
        .ok_or(ProtocolError::NotPermitted)?;
    if node.transport == macluster_core::config::Transport::Storage {
        return Err(ProtocolError::NotPermitted);
    }
    let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
    let mut store = read_store(state_dir).map_err(protocol_failed)?;
    admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
    store.controller = Some(controller);
    write_store(state_dir, &store).map_err(protocol_failed)
}

fn validate_job_snapshot_upload(upload: &JobSnapshotUpload) -> Result<(), ProtocolError> {
    if upload.job_id == 0 {
        return Err(ProtocolError::InvalidRequest);
    }
    if upload.snapshot.size_bytes > MAX_SNAPSHOT_BYTES
        || upload.snapshot.sha256.len() != 64
        || !upload
            .snapshot
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || upload.snapshot.sha256 != upload.snapshot.sha256.to_ascii_lowercase()
    {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

fn ensure_job_snapshot_root(state_dir: &Path) -> Result<PathBuf, ProtocolError> {
    let root = state_dir.join("job-snapshots");
    fs::create_dir_all(&root).map_err(protocol_failed)?;
    let metadata = fs::symlink_metadata(&root).map_err(protocol_failed)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ProtocolError::Failed("job snapshot root is unsafe".into()));
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).map_err(protocol_failed)?;
    Ok(root)
}

fn job_snapshot_upload_path(
    state_dir: &Path,
    upload: &JobSnapshotUpload,
) -> Result<PathBuf, ProtocolError> {
    validate_job_snapshot_upload(upload)?;
    Ok(ensure_job_snapshot_root(state_dir)?
        .join(format!("{}-{}.part", upload.job_id, upload.snapshot.sha256)))
}

fn job_snapshot_path(
    state_dir: &Path,
    upload: &JobSnapshotUpload,
) -> Result<PathBuf, ProtocolError> {
    validate_job_snapshot_upload(upload)?;
    Ok(ensure_job_snapshot_root(state_dir)?
        .join(format!("{}-{}.sh", upload.job_id, upload.snapshot.sha256)))
}

fn begin_job_snapshot_upload(
    state_dir: &Path,
    upload: &JobSnapshotUpload,
) -> Result<(), ProtocolError> {
    let path = job_snapshot_upload_path(state_dir, upload)?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(protocol_failed)?;
    file.sync_all().map_err(protocol_failed)?;
    File::open(
        path.parent()
            .ok_or_else(|| ProtocolError::Failed("job snapshot path has no parent".into()))?,
    )
    .and_then(|directory| directory.sync_all())
    .map_err(protocol_failed)
}

fn write_job_snapshot_chunk(
    state_dir: &Path,
    upload: &JobSnapshotUpload,
    offset: u64,
    data_hex: &str,
) -> Result<(), ProtocolError> {
    let data = hex_decode(data_hex).map_err(protocol_failed)?;
    if data.is_empty() || data.len() > SNAPSHOT_UPLOAD_CHUNK_BYTES {
        return Err(ProtocolError::InvalidRequest);
    }
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(ProtocolError::InvalidRequest)?;
    if end > upload.snapshot.size_bytes {
        return Err(ProtocolError::InvalidRequest);
    }
    let path = job_snapshot_upload_path(state_dir, upload)?;
    let metadata = fs::symlink_metadata(&path).map_err(protocol_failed)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > upload.snapshot.size_bytes
        || offset > metadata.len()
    {
        return Err(ProtocolError::InvalidRequest);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(protocol_failed)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(protocol_failed)?;
    file.write_all(&data).map_err(protocol_failed)?;
    file.sync_all().map_err(protocol_failed)
}

fn commit_job_snapshot_upload(
    state_dir: &Path,
    upload: &JobSnapshotUpload,
) -> Result<(), ProtocolError> {
    validate_job_snapshot_upload(upload)?;
    let source = job_snapshot_upload_path(state_dir, upload)?;
    verify_file(&source, &upload.snapshot)
        .map_err(|_| protocol_failed("staged job snapshot digest or size does not match"))?;
    let destination = job_snapshot_path(state_dir, upload)?;
    if destination.exists() {
        verify_file(&destination, &upload.snapshot)
            .map_err(|_| protocol_failed("existing job snapshot digest or size does not match"))?;
        fs::remove_file(source).map_err(protocol_failed)?;
        return Ok(());
    }
    fs::rename(&source, &destination).map_err(protocol_failed)?;
    File::open(
        destination
            .parent()
            .ok_or_else(|| ProtocolError::Failed("job snapshot path has no parent".into()))?,
    )
    .and_then(|directory| directory.sync_all())
    .map_err(protocol_failed)?;
    verify_file(&destination, &upload.snapshot)
        .map_err(|_| protocol_failed("committed job snapshot digest or size does not match"))
}

fn stage_inline_job_snapshot(
    controller: ControllerEpoch,
    state_dir: &Path,
    job_id: u64,
    snapshot: Option<&SnapshotRef>,
    data_hex: &str,
) -> Result<(), ProtocolError> {
    let snapshot = snapshot.ok_or(ProtocolError::InvalidRequest)?;
    let data = hex_decode(data_hex).map_err(protocol_failed)?;
    if data.len() > MAX_INLINE_JOB_SNAPSHOT_BYTES || data.len() as u64 != snapshot.size_bytes {
        return Err(ProtocolError::InvalidRequest);
    }
    if sha256_hex(&data).map_err(protocol_failed)? != snapshot.sha256 {
        return Err(protocol_failed("inline job snapshot digest does not match"));
    }
    let upload = JobSnapshotUpload {
        job_id,
        snapshot: snapshot.clone(),
    };
    validate_job_snapshot_upload(&upload)?;
    {
        let _lock = StateLock::acquire(state_dir).map_err(protocol_failed)?;
        let mut store = read_store(state_dir).map_err(protocol_failed)?;
        admit_epoch(&mut store, controller).map_err(ProtocolError::Failed)?;
    }
    let destination = job_snapshot_path(state_dir, &upload)?;
    if destination.exists() {
        verify_file(&destination, &upload.snapshot)
            .map_err(|_| protocol_failed("existing job snapshot digest or size does not match"))?;
        return Ok(());
    }
    let parent = destination
        .parent()
        .ok_or_else(|| ProtocolError::Failed("job snapshot path has no parent".into()))?;
    let temp = parent.join(format!(".inline-{}-{}.tmp", job_id, Id128::random()));
    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)?;
        file.write_all(&data)?;
        drop(file);
        fs::rename(&temp, &destination)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result.map_err(protocol_failed)
}

#[cfg(test)]
fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn hex_decode(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 || value.len() > SNAPSHOT_UPLOAD_CHUNK_BYTES.saturating_mul(2) {
        return Err("snapshot chunk is not valid bounded hex".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_digit(pair[0])?;
            let low = hex_digit(pair[1])?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("snapshot chunk is not valid hex".into()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessIdentity {
    Match,
    Gone,
    Reused,
    Unverifiable,
}

#[cfg(target_vendor = "apple")]
fn process_start_identity(pid: u32) -> Option<String> {
    use std::mem::{MaybeUninit, size_of};

    #[repr(C)]
    #[allow(dead_code)]
    struct ProcBsdInfo {
        flags: u32,
        status: u32,
        xstatus: u32,
        pid: u32,
        ppid: u32,
        uid: u32,
        gid: u32,
        ruid: u32,
        rgid: u32,
        svuid: u32,
        svgid: u32,
        reserved: u32,
        comm: [libc::c_char; 16],
        name: [libc::c_char; 32],
        nfiles: u32,
        pgid: u32,
        pjobc: u32,
        e_tdev: u32,
        e_tpgid: u32,
        nice: i32,
        start_sec: u64,
        start_usec: u64,
    }
    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: i32,
        ) -> i32;
    }
    const PROC_PIDTBSDINFO: i32 = 3;
    let mut info = MaybeUninit::<ProcBsdInfo>::uninit();
    let returned = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size_of::<ProcBsdInfo>() as i32,
        )
    };
    if returned != size_of::<ProcBsdInfo>() as i32 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    (info.pid == pid).then(|| format!("{}:{}", info.start_sec, info.start_usec))
}

#[cfg(not(target_vendor = "apple"))]
fn process_start_identity(_pid: u32) -> Option<String> {
    None
}

fn wait_for_process_start_identity(pid: u32) -> Option<String> {
    for _ in 0..100 {
        if let Some(identity) = process_start_identity(pid) {
            return Some(identity);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    None
}

fn process_identity(pid: u32, expected_start_id: &str) -> ProcessIdentity {
    match process_start_identity(pid) {
        Some(actual) if actual == expected_start_id => ProcessIdentity::Match,
        Some(_) => ProcessIdentity::Reused,
        None if unsafe { libc::kill(pid as i32, 0) } == 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) =>
        {
            ProcessIdentity::Unverifiable
        }
        None => ProcessIdentity::Gone,
    }
}

fn boot_id() -> String {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return cached.clone();
    }
    let value = Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.boottime"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(value) = value {
        let _ = CACHE.set(value.clone());
        value
    } else {
        "unknown".into()
    }
}

fn boot_id_changed(previous: &str, current: &str) -> bool {
    if previous == "unknown" || current == "unknown" {
        return false;
    }
    match (boot_time_seconds(previous), boot_time_seconds(current)) {
        (Some(previous), Some(current)) => previous != current,
        // Preserve compatibility with older/platform-specific identifiers
        // that do not use the macOS kern.boottime representation.
        _ => previous != current,
    }
}

fn boot_time_seconds(value: &str) -> Option<u64> {
    let value = value.split_once("sec = ")?.1;
    let seconds = value
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    (!seconds.is_empty())
        .then(|| seconds.parse().ok())
        .flatten()
}

pub fn default_state_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/Users/unknown"))
        .join("Library/Application Support/macluster/agent")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use macluster_protocol::{
        identifiers::{ControllerUuid, NodeId, QueueName},
        smb_credential::{
            SecretString, SmbCredentialKey, SmbCredentialProvision, SmbKeychainEndpoint,
            StoredSmbCredential,
        },
        types::{FanPolicy, JobSnapshotUpload, SnapshotRef, SnapshotUpload},
    };
    use std::collections::BTreeMap;
    #[cfg(target_vendor = "apple")]
    use std::os::unix::process::CommandExt;

    const TEST_SHARE_UUID: &str = "00000000-0000-4000-8000-000000000001";
    const TEST_STORAGE_MACHINE_UUID: &str = "00000000-0000-4000-8000-000000000002";
    const TEST_WORKER_MACHINE_UUID: &str = "00000000-0000-4000-8000-000000000003";

    #[derive(Default)]
    struct FakeSmbKeychain {
        present: std::sync::Mutex<std::collections::BTreeSet<SmbKeychainEndpoint>>,
        stores: std::sync::Mutex<Vec<(SmbKeychainEndpoint, u64)>>,
        deletes: std::sync::Mutex<Vec<SmbKeychainEndpoint>>,
    }

    impl SmbNodeKeychainRunner for FakeSmbKeychain {
        fn has(&self, endpoint: &SmbKeychainEndpoint) -> Result<bool, String> {
            Ok(self.present.lock().unwrap().contains(endpoint))
        }

        fn store(
            &self,
            endpoint: &SmbKeychainEndpoint,
            _cluster_uuid: Id128,
            generation: u64,
            _password: &SecretString,
        ) -> Result<(), String> {
            self.stores
                .lock()
                .unwrap()
                .push((endpoint.clone(), generation));
            self.present.lock().unwrap().insert(endpoint.clone());
            Ok(())
        }

        fn delete(&self, endpoint: &SmbKeychainEndpoint) -> Result<bool, String> {
            self.deletes.lock().unwrap().push(endpoint.clone());
            Ok(self.present.lock().unwrap().remove(endpoint))
        }
    }

    fn smb_test_endpoint() -> SmbKeychainEndpoint {
        SmbKeychainEndpoint {
            server: "192.0.2.20".into(),
            account: "smb-user".into(),
        }
    }

    fn smb_test_provision(generation: u64) -> SmbCredentialProvision {
        SmbCredentialProvision {
            key: SmbCredentialKey {
                cluster_uuid: Id128::random(),
                server_id: NodeId::new("nas-01").unwrap(),
                server_host: "192.0.2.20".into(),
                account: "smb-user".into(),
            },
            credential: StoredSmbCredential {
                generation,
                password: SecretString::new("test-secret"),
            },
        }
    }

    fn smb_test_state() -> (std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "macluster-agent-smb-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        let state = root.join("smb-state");
        std::fs::create_dir_all(&state).unwrap();
        (root, state)
    }

    #[test]
    fn smb_credential_missing_remote_item_is_injected_and_creates_state() {
        let (root, state) = smb_test_state();
        let runner = FakeSmbKeychain::default();
        let provision = smb_test_provision(3);

        reconcile_smb_credentials_with(
            &state,
            provision.key.cluster_uuid,
            &[provision.clone()],
            &[],
            &runner,
        )
        .unwrap();

        assert_eq!(
            runner.stores.lock().unwrap().as_slice(),
            [(smb_test_endpoint(), 3)]
        );
        let saved = macluster_core::smb_credentials_state::NodeKeychainState::load(&state).unwrap();
        assert_eq!(
            saved.entries[&macluster_core::smb_credentials_state::entry_key(&smb_test_endpoint())]
                .generation,
            3
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn smb_credential_same_generation_present_item_does_not_rewrite_the_keychain() {
        let (root, state) = smb_test_state();
        let runner = FakeSmbKeychain::default();
        let provision = smb_test_provision(4);
        runner.present.lock().unwrap().insert(smb_test_endpoint());
        macluster_core::smb_credentials_state::record_generation(
            &state,
            provision.key.cluster_uuid,
            &smb_test_endpoint(),
            4,
        )
        .unwrap();

        reconcile_smb_credentials_with(
            &state,
            provision.key.cluster_uuid,
            &[provision],
            &[],
            &runner,
        )
        .unwrap();
        assert!(runner.stores.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn smb_credential_higher_generation_replaces_and_obsolete_endpoint_is_deleted() {
        let (root, state) = smb_test_state();
        let runner = FakeSmbKeychain::default();
        let provision = smb_test_provision(5);
        runner.present.lock().unwrap().insert(smb_test_endpoint());
        macluster_core::smb_credentials_state::record_generation(
            &state,
            provision.key.cluster_uuid,
            &smb_test_endpoint(),
            4,
        )
        .unwrap();
        let obsolete = SmbKeychainEndpoint {
            server: "192.0.2.21".into(),
            account: "old".into(),
        };
        runner.present.lock().unwrap().insert(obsolete.clone());

        reconcile_smb_credentials_with(
            &state,
            provision.key.cluster_uuid,
            &[provision],
            &[obsolete.clone()],
            &runner,
        )
        .unwrap();
        assert_eq!(runner.stores.lock().unwrap().len(), 1);
        assert_eq!(runner.deletes.lock().unwrap().as_slice(), [obsolete]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unsupported_fan_policy_is_reported_as_capability_not_agent_error() {
        let status = FanControlStatus {
            policy: FanPolicy::System,
            supported: false,
            active: false,
            average_temperature_deci_celsius: None,
            actual_rpm: None,
            target_rpm: None,
            message: Some("AppleSMC did not report controllable fans".into()),
        };

        assert!(
            validate_fan_helper_policy(
                FanHelperCommand::Set {
                    policy: FanPolicy::Power,
                },
                &status,
            )
            .is_ok()
        );
    }

    #[test]
    fn unavailable_fan_helper_is_not_a_fatal_status_query_error() {
        let status = query_fan_status_with(|| {
            Err(ProtocolError::Failed(
                "fan helper is unavailable: Connection refused (os error 61)".into(),
            ))
        })
        .unwrap();

        assert_eq!(status.policy, FanPolicy::System);
        assert!(!status.supported);
        assert!(!status.active);
        assert_eq!(
            status.message.as_deref(),
            Some("fan helper is unavailable: Connection refused (os error 61)")
        );
    }

    #[test]
    fn supported_fan_policy_must_match_the_requested_policy() {
        let status = FanControlStatus {
            policy: FanPolicy::System,
            supported: true,
            active: false,
            average_temperature_deci_celsius: None,
            actual_rpm: None,
            target_rpm: None,
            message: Some("fan controller stayed in system mode".into()),
        };

        assert_eq!(
            validate_fan_helper_policy(
                FanHelperCommand::Set {
                    policy: FanPolicy::Power,
                },
                &status,
            )
            .unwrap_err(),
            "fan controller stayed in system mode"
        );
    }

    fn nfs_reconcile_config() -> ClusterConfig {
        ClusterConfig::parse(&format!(
            r#"
[cluster]
name = "nfs-reconcile"
default_queue = "workers"
shared_root = "/mnt/primary"
storage_source_root = "/srv/primary"
share_uuid = "{TEST_SHARE_UUID}"
storage_server = "storage"
protocol_version = 1

[queues.workers]
nodes = ["worker"]
scheduler = "fifo"

[nodes.storage]
host = "192.0.2.1"
transport = "ssh"
machine_uuid = "{TEST_STORAGE_MACHINE_UUID}"
execution_uid = 501

[nodes.worker]
host = "192.0.2.2"
transport = "ssh"
machine_uuid = "{TEST_WORKER_MACHINE_UUID}"
execution_uid = 501

[shares.data]
server = "storage"
source_root = "/srv/data"
mount_root = "/mnt/data"
share_uuid = "00000000-0000-4000-8000-000000000004"

[shares.local]
server = "worker"
source_root = "/srv/local"
mount_root = "/mnt/local"
share_uuid = "00000000-0000-4000-8000-000000000005"
"#
        ))
        .unwrap()
    }

    fn snapshot_upload_config(root: &std::path::Path) -> ClusterConfig {
        ClusterConfig::parse(&format!(
            r#"
[cluster]
name = "snapshot-relay"
login_node = "storage"
default_queue = "workers"
shared_root = "{}"
storage_source_root = "{}"
share_uuid = "{TEST_SHARE_UUID}"
storage_server = "storage"
protocol_version = 1

[queues.workers]
nodes = ["worker"]
scheduler = "fifo"

[nodes.storage]
host = "127.0.0.1"
transport = "local"
machine_uuid = "{TEST_STORAGE_MACHINE_UUID}"
execution_uid = 501

[nodes.worker]
host = "192.0.2.2"
transport = "ssh"
"#,
            root.join("shared").display(),
            root.join("source").display(),
        ))
        .unwrap()
    }

    #[test]
    fn storage_agent_publishes_chunked_snapshot_to_primary_root() {
        let root =
            std::env::temp_dir().join(format!("macluster-snapshot-relay-{}", Id128::random()));
        let state = root.join("state");
        fs::create_dir_all(root.join("source")).unwrap();
        let config = snapshot_upload_config(&root);
        let namespace = Id128::random();
        let body = b"#!/bin/bash\nprintf relayed\n";
        let upload = SnapshotUpload {
            job_id: 42,
            storage_namespace: Some(namespace),
            snapshot: SnapshotRef {
                sha256: sha256_hex(body).unwrap(),
                size_bytes: body.len() as u64,
            },
        };

        begin_snapshot_upload(&state, &upload).unwrap();
        let split = 8;
        write_snapshot_chunk(&state, &upload, 0, &hex_encode(&body[..split])).unwrap();
        write_snapshot_chunk(&state, &upload, split as u64, &hex_encode(&body[split..])).unwrap();
        commit_snapshot_upload(&config, "storage", &state, &upload).unwrap();

        let destination = root
            .join("source/jobs")
            .join(namespace.to_string())
            .join("42/script.sh");
        assert_eq!(fs::read(destination).unwrap(), body);
        assert!(!snapshot_upload_path(&state, &upload).unwrap().exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_the_configured_storage_agent_can_publish_snapshots() {
        let root =
            std::env::temp_dir().join(format!("macluster-snapshot-owner-{}", Id128::random()));
        fs::create_dir_all(root.join("source")).unwrap();
        let config = snapshot_upload_config(&root);
        let upload = SnapshotUpload {
            job_id: 7,
            storage_namespace: None,
            snapshot: SnapshotRef {
                sha256: sha256_hex(b"").unwrap(),
                size_bytes: 0,
            },
        };

        assert!(matches!(
            commit_snapshot_upload(&config, "worker", &root.join("state"), &upload),
            Err(ProtocolError::NotPermitted)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compute_agent_stages_job_script_without_reading_shared_storage() {
        let root = std::env::temp_dir().join(format!("macluster-job-snapshot-{}", Id128::random()));
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();
        let config = snapshot_upload_config(&root);
        let body = b"#!/bin/bash\nprintf local-snapshot\n";
        let upload = JobSnapshotUpload {
            job_id: 43,
            snapshot: SnapshotRef {
                sha256: sha256_hex(body).unwrap(),
                size_bytes: body.len() as u64,
            },
        };

        begin_job_snapshot_upload(&state, &upload).unwrap();
        let split = 9;
        write_job_snapshot_chunk(&state, &upload, 0, &hex_encode(&body[..split])).unwrap();
        write_job_snapshot_chunk(&state, &upload, split as u64, &hex_encode(&body[split..]))
            .unwrap();
        commit_job_snapshot_upload(&state, &upload).unwrap();

        let staged = job_snapshot_path(&state, &upload).unwrap();
        assert_eq!(fs::read(&staged).unwrap(), body);
        assert!(!job_snapshot_upload_path(&state, &upload).unwrap().exists());

        let spec = JobSpec {
            storage_namespace: None,
            required_shares: Some(Vec::new()),
            queue: QueueName::new("workers").unwrap(),
            node: None,
            name: "local-snapshot".into(),
            cwd: root
                .join("missing-shared-cwd")
                .to_string_lossy()
                .into_owned(),
            stdout_path: "stdout.log".into(),
            stderr_path: "stderr.log".into(),
            walltime_secs: None,
            env: BTreeMap::new(),
            mode: JobMode::Batch,
            snapshot: Some(upload.snapshot),
        };
        let local = prepare_local_job_script(&config, &state, upload.job_id, &spec)
            .expect("prepare script");
        assert_eq!(fs::read(local).unwrap(), body);
        assert!(!config.shared_root.join("jobs/43/script.sh").exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn job_share_selection_checks_only_requested_shares_and_preserves_legacy_behavior() {
        let config = nfs_reconcile_config();
        let required = vec!["data".to_owned()];
        let selected = named_shares_for_job(&config, Some(&required)).unwrap();
        assert_eq!(
            selected
                .iter()
                .map(|share| share.mount_root.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            ["/mnt/data"]
        );

        let legacy = named_shares_for_job(&config, None).unwrap();
        assert_eq!(legacy.len(), 2, "legacy jobs keep all-share validation");

        assert!(named_shares_for_job(&config, Some(&["removed".into()])).is_err());
    }

    #[test]
    fn nfs_reconciliation_mount_plan_includes_primary_and_remote_named_shares_only() {
        let mut config = nfs_reconcile_config();
        config.nodes.insert(
            "nas".into(),
            NodeConfig {
                host: "192.0.2.5".into(),
                transport: Transport::Storage,
                remote_binary: String::new(),
                ssh_user: None,
                ssh_port: None,
                ssh_identity_file: None,
                remote_config: None,
                machine_uuid: None,
                execution_uid: None,
            },
        );
        config.shares.insert(
            "smb".into(),
            ShareConfig {
                protocol: macluster_core::storage_uri::StorageProtocol::Smb,
                server: "storage".parse().unwrap(),
                source_root: "/smb/data".into(),
                mount_root: "/mnt/smb-data".into(),
                share_uuid: "00000000-0000-4000-8000-000000000006".into(),
                smb_user: Some("smb-user".into()),
                allow_existing_contents: false,
            },
        );
        config.shares.insert(
            "external".into(),
            ShareConfig {
                protocol: macluster_core::storage_uri::StorageProtocol::Nfs,
                server: "nas".parse().unwrap(),
                source_root: "/srv/external".into(),
                mount_root: "/mnt/external".into(),
                share_uuid: "00000000-0000-4000-8000-000000000007".into(),
                smb_user: None,
                allow_existing_contents: false,
            },
        );
        let mounts = desired_client_nfs_mounts(&config, "worker").unwrap();

        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].source, "192.0.2.1:/srv/primary");
        assert_eq!(mounts[0].target, "/mnt/primary");
        assert_eq!(mounts[0].share_uuid, TEST_SHARE_UUID);
        assert_eq!(mounts[1].source, "192.0.2.1:/srv/data");
        assert_eq!(mounts[1].target, "/mnt/data");
        assert_eq!(mounts[1].alias.as_deref(), Some("/srv/data"));
        assert_eq!(mounts[2].source, "192.0.2.5:/srv/external");
        assert_eq!(mounts[2].target, "/mnt/external");
        assert_eq!(mounts[2].alias, None);
        assert_eq!(mounts[2].profile, NfsMountProfile::Bulk);
    }

    #[test]
    fn nfs_reconciliation_preserves_a_newer_mount_that_replaced_an_old_cleanup_target() {
        let config = nfs_reconcile_config();
        let desired_mounts = desired_client_nfs_mounts(&config, "worker").unwrap();
        let obsolete_mounts = vec![NfsMount {
            source: "192.0.2.9:/old-data".into(),
            target: "/mnt/data".into(),
            share_uuid: "00000000-0000-4000-8000-000000000009".into(),
            alias: None,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        }];
        let obsolete_aliases = vec![NfsAlias {
            path: "/srv/data".into(),
            target: "/mnt/data".into(),
        }];
        let obsolete_markers = vec![NfsShareMarker {
            source_root: "/srv/data".into(),
            share_uuid: "00000000-0000-4000-8000-000000000009".into(),
            alias_target: None,
        }];
        let mounts = "192.0.2.1:/srv/data on /mnt/data (nfs, nodev)\n";

        let (mounts, aliases, markers, exports) = superseded_nfs_cleanup_plan(
            &config,
            mounts,
            obsolete_mounts,
            obsolete_aliases,
            obsolete_markers,
            Vec::new(),
            &desired_mounts,
        );

        assert!(mounts.is_empty());
        assert!(aliases.is_empty());
        assert!(markers.is_empty());
        assert!(exports.is_empty());

        let unrelated_mount = "192.0.2.9:/other on /mnt/data (nfs, nodev)\n";
        let (mounts, aliases, markers, exports) = superseded_nfs_cleanup_plan(
            &config,
            unrelated_mount,
            vec![NfsMount {
                source: "192.0.2.9:/old-data".into(),
                target: "/mnt/data".into(),
                share_uuid: "00000000-0000-4000-8000-000000000009".into(),
                alias: None,
                allow_existing_contents: false,
                profile: NfsMountProfile::LowLatency,
            }],
            vec![NfsAlias {
                path: "/srv/data".into(),
                target: "/mnt/data".into(),
            }],
            vec![NfsShareMarker {
                source_root: "/srv/data".into(),
                share_uuid: "00000000-0000-4000-8000-000000000009".into(),
                alias_target: None,
            }],
            Vec::new(),
            &desired_mounts,
        );

        assert_eq!(
            mounts.len(),
            1,
            "unexpected mounts are still checked strictly"
        );
        assert!(aliases.is_empty(), "desired aliases must be preserved");
        assert!(exports.is_empty());
        assert!(
            markers.is_empty(),
            "markers at a desired source stay intact"
        );
    }

    #[test]
    fn nfs_reconciliation_rejects_foreign_cluster_or_changed_node_identity() {
        let current = nfs_reconcile_config();
        let same = nfs_reconcile_config();
        assert!(validate_reconcile_config_identity(&current, &same, "worker").is_ok());

        let mut foreign_cluster = same.clone();
        foreign_cluster.share_uuid = "00000000-0000-4000-8000-000000000099".into();
        assert!(validate_reconcile_config_identity(&current, &foreign_cluster, "worker").is_err());

        let mut changed_machine = same.clone();
        changed_machine
            .nodes
            .get_mut("worker")
            .unwrap()
            .machine_uuid = Some("00000000-0000-4000-8000-000000000098".into());
        assert!(validate_reconcile_config_identity(&current, &changed_machine, "worker").is_err());

        let mut changed_uid = same;
        changed_uid.nodes.get_mut("worker").unwrap().execution_uid = Some(502);
        assert!(validate_reconcile_config_identity(&current, &changed_uid, "worker").is_err());
    }

    #[test]
    fn nfs_reconciliation_waits_for_active_jobs_and_output_sync() {
        let (root, state_dir, _, _shared) = status_fixture("reconcile-busy", "boot", None, false);
        let mut store = read_store(&state_dir).unwrap();
        assert!(nfs_reconciliation_blocked(&store));

        let active = store.active.as_mut().unwrap();
        active.terminal_state = Some(JobState::Completed);
        active.phase = RuntimePhase::Idle;
        assert!(!nfs_reconciliation_blocked(&store));
        store.active.as_mut().unwrap().log_sync_pending = true;
        assert!(nfs_reconciliation_blocked(&store));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nfs_reboot_barrier_rejects_active_execution_and_pending_logs() {
        for (label, terminal, log_sync_pending) in [
            ("running", None, false),
            ("terminal-sync", Some(JobState::Completed), true),
        ] {
            let (root, state_dir, _, _) =
                status_fixture(label, "boot-current", terminal, log_sync_pending);
            let controller = read_store(&state_dir).unwrap().controller.unwrap();
            let mut submitted = false;

            let error = reboot_for_nfs_repair_with(
                controller,
                &state_dir,
                "boot-current",
                |_operation_id, _boot_id| {
                    submitted = true;
                    Ok(())
                },
            )
            .unwrap_err();

            assert_eq!(error, ProtocolError::Busy);
            assert!(!submitted);
            assert!(read_store(&state_dir).unwrap().nfs_reboot_barrier.is_none());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn nfs_reboot_barrier_persists_only_after_idle_and_clears_on_failure() {
        let (root, state_dir, _, _) = status_fixture(
            "idle-reboot",
            "boot-current",
            Some(JobState::Completed),
            false,
        );
        let controller = read_store(&state_dir).unwrap().controller.unwrap();
        let mut submitted = None;

        reboot_for_nfs_repair_with(
            controller,
            &state_dir,
            "boot-current",
            |operation_id, boot_id| {
                submitted = Some((operation_id.to_owned(), boot_id.to_owned()));
                Ok(())
            },
        )
        .unwrap();

        let barrier = read_store(&state_dir)
            .unwrap()
            .nfs_reboot_barrier
            .expect("successful helper submission keeps the barrier");
        assert_eq!(
            submitted.as_ref().map(|(id, _)| id),
            Some(&barrier.operation_id)
        );
        assert_eq!(barrier.boot_id, "boot-current");
        assert!(nfs_reboot_blocks_jobs(
            &read_store(&state_dir).unwrap(),
            "boot-current"
        ));

        let mut store = read_store(&state_dir).unwrap();
        refresh_nfs_reboot_barrier(&mut store, "boot-next");
        assert!(store.nfs_reboot_barrier.is_none());
        fs::remove_dir_all(root).unwrap();

        let (root, state_dir, _, _) = status_fixture(
            "failed-reboot",
            "boot-current",
            Some(JobState::Completed),
            false,
        );
        let controller = read_store(&state_dir).unwrap().controller.unwrap();
        let error = reboot_for_nfs_repair_with(
            controller,
            &state_dir,
            "boot-current",
            |_operation_id, _boot_id| Err("helper rejected reboot".into()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("helper rejected reboot"));
        assert!(read_store(&state_dir).unwrap().nfs_reboot_barrier.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    pub(super) fn status_fixture(
        label: &str,
        boot_id: &str,
        terminal_state: Option<JobState>,
        log_sync_pending: bool,
    ) -> (PathBuf, PathBuf, StartToken, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "macluster-agent-status-{label}-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        let state_dir = root.join("agent");
        let shared = root.join("shared");
        let local_job_dir = state_dir.join("jobs/1");
        let shared_job_dir = shared.join("jobs/1");
        fs::create_dir_all(&local_job_dir).unwrap();
        fs::create_dir_all(&shared_job_dir).unwrap();
        fs::write(
            shared.join(".macluster-share-id"),
            format!("{TEST_SHARE_UUID}\n"),
        )
        .unwrap();
        fs::write(local_job_dir.join("stdout.log"), b"saved stdout\n").unwrap();
        fs::write(local_job_dir.join("stderr.log"), b"saved stderr\n").unwrap();
        let shared = shared.canonicalize().unwrap();
        let token = StartToken(Id128::random());
        let spec = JobSpec {
            storage_namespace: None,
            required_shares: Some(Vec::new()),
            queue: QueueName::new("mini01").unwrap(),
            node: None,
            name: "status-recovery".into(),
            cwd: shared.to_string_lossy().into_owned(),
            stdout_path: shared
                .join("jobs/%j/stdout.log")
                .to_string_lossy()
                .into_owned(),
            stderr_path: shared
                .join("jobs/%j/stderr.log")
                .to_string_lossy()
                .into_owned(),
            walltime_secs: None,
            env: BTreeMap::new(),
            mode: JobMode::Batch,
            snapshot: None,
        };
        let record = AgentRecord {
            controller: ControllerEpoch {
                controller_uuid: ControllerUuid(Id128::random()),
                epoch: 1,
            },
            start_token: token,
            job_id: 1,
            node_id: "mini01-a".into(),
            shared_root: shared.to_string_lossy().into_owned(),
            tool_paths: Vec::new(),
            named_shares: Vec::new(),
            spec,
            phase: if terminal_state.is_some() {
                RuntimePhase::Idle
            } else {
                RuntimePhase::Running
            },
            authorized: true,
            runner_pid: Some(999_999),
            runner_start_id: Some("old-runner".into()),
            child_pid: None,
            child_start_id: None,
            task_start_gated: true,
            share_uuid: Some(TEST_SHARE_UUID.into()),
            storage_node_id: Some("mini01-a".into()),
            storage_host: Some("127.0.0.1".into()),
            storage_source_root: Some(shared.to_string_lossy().into_owned()),
            terminal_state,
            termination_cause: None,
            exit_code: None,
            end_reason: None,
            cancel_requested: false,
            force_cancel: false,
            boot_id: boot_id.into(),
            log_sync_pending,
            log_sync_retry_after_unix_ms: None,
            started_unix_ms: 1,
        };
        write_store(
            &state_dir,
            &AgentStore {
                controller: Some(record.controller),
                active: Some(record),
                tombstones: Vec::new(),
                log_sync_shutdown: None,
                ..AgentStore::default()
            },
        )
        .unwrap();
        (root, state_dir, token, shared)
    }

    pub(super) fn status_config(shared_root: &Path) -> ClusterConfig {
        ClusterConfig::parse(&format!(
            "[cluster]\nname = \"test\"\ndefault_queue = \"mini01\"\nshared_root = \"{}\"\nshare_uuid = \"{}\"\nstorage_server = \"mini01-a\"\nprotocol_version = 1\n\n[queues.mini01]\nnodes = [\"mini01-a\"]\nscheduler = \"fifo\"\n\n[nodes.mini01-a]\nhost = \"127.0.0.1\"\ntransport = \"ssh\"\n",
            shared_root.display(),
            TEST_SHARE_UUID
        ))
        .unwrap()
    }

    #[test]
    fn terminal_tombstones_are_bounded_without_touching_active_execution() {
        let (root, state_dir, _, _) = status_fixture(
            "bounded-tombstones",
            "boot-current",
            Some(JobState::Completed),
            false,
        );
        let mut store = read_store(&state_dir).unwrap();
        let active = store.active.clone().unwrap();
        store.tombstones = (0..(MAX_AGENT_TOMBSTONES * 4))
            .map(|_| active.clone())
            .collect();

        write_store(&state_dir, &store).unwrap();

        let persisted = read_store(&state_dir).unwrap();
        assert!(persisted.active.is_some());
        assert_eq!(persisted.tombstones.len(), MAX_AGENT_TOMBSTONES);
        fs::remove_dir_all(root).unwrap();
    }

    // Recovery and publication are deliberately separate now. These tests
    // exercise a completed publication in-process; the CLI integration tests
    // cover actual asynchronous scheduling and watchdog behavior.
    fn status_with_publication_for_test(
        state_dir: &Path,
        config: &ClusterConfig,
        local_node_id: &str,
    ) -> Result<ExecutionStatus, ProtocolError> {
        let response = status(state_dir)?;
        if response.terminal_state.is_some() && response.log_sync_pending {
            let mut snapshot = read_store(state_dir).unwrap().active.unwrap();
            hydrate_record_storage_identity(&mut snapshot, config);
            let result = verify_share(config, local_node_id)
                .map_err(|error| io::Error::other(error.to_string()))
                .and_then(|()| runner::sync_pending_logs(state_dir, &snapshot, || {}));
            commit_log_sync_result(state_dir, snapshot, result)?;
        }
        status(state_dir)
    }

    #[test]
    fn terminal_log_identity_follows_storage_address_only_with_the_same_namespace() {
        let (root, state_dir, _, shared) = status_fixture(
            "readdress-storage",
            &boot_id(),
            Some(JobState::Completed),
            true,
        );
        let original = read_store(&state_dir).unwrap().active.unwrap();
        let mut config = status_config(&shared);
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.20".into();
        let mut migrated = original.clone();
        hydrate_record_storage_identity(&mut migrated, &config);
        assert_eq!(migrated.storage_host.as_deref(), Some("192.0.2.20"));
        assert!(migrated.log_sync_pending);
        assert_eq!(migrated.start_token, original.start_token);
        let mut running = original.clone();
        running.terminal_state = None;
        running.phase = RuntimePhase::Running;
        hydrate_record_storage_identity(&mut running, &config);
        assert_eq!(running.storage_host.as_deref(), Some("127.0.0.1"));
        config.share_uuid = "00000000-0000-4000-8000-000000000099".into();
        let mut wrong_cluster = original;
        hydrate_record_storage_identity(&mut wrong_cluster, &config);
        assert_eq!(wrong_cluster.storage_host.as_deref(), Some("127.0.0.1"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_identity_requires_the_registered_machine_and_execution_user() {
        let node = ClusterConfig::parse(
            r#"
[cluster]
name = "test"
default_queue = "mini01"
shared_root = "/Users/Shared/macluster"
share_uuid = "00000000-0000-4000-8000-000000000001"
storage_server = "login"
protocol_version = 1

[queues.mini01]
nodes = ["login"]
scheduler = "fifo"

[nodes.login]
host = "192.0.2.3"
transport = "local"
machine_uuid = "00000000-0000-4000-8000-000000000003"
execution_uid = 501
"#,
        )
        .unwrap()
        .nodes["login"]
            .clone();

        assert!(validate_node_identity(&node, "00000000-0000-4000-8000-000000000003", 501).is_ok());
        assert!(
            validate_node_identity(&node, "00000000-0000-4000-8000-000000000004", 501).is_err()
        );
        assert!(
            validate_node_identity(&node, "00000000-0000-4000-8000-000000000003", 502).is_err()
        );
    }

    #[test]
    fn runner_identity_rejects_a_reused_pid() {
        let pid = std::process::id();
        let start_id =
            process_start_identity(pid).expect("proc_pidinfo must identify this process");
        assert_eq!(process_identity(pid, &start_id), ProcessIdentity::Match);
        assert_eq!(process_identity(pid, "0:0"), ProcessIdentity::Reused);
    }

    #[test]
    fn execution_receipt_recovers_lost_main_state_without_restarting_user_code() {
        let (root, state, token, shared) =
            status_fixture("receipt-recovery", "previous-boot", None, false);
        let controller = read_store(&state).unwrap().active.unwrap().controller;
        fs::remove_file(state.join("agent-state.json")).unwrap();
        let result = handle_operation(
            Operation::RecoverJob {
                controller,
                start_token: token,
                job_id: 1,
            },
            &status_config(&shared),
            &state,
            "mini01-a",
        )
        .unwrap();
        let ResponseBody::Execution(status) = result else {
            panic!("expected recovered execution");
        };
        assert_eq!(status.terminal_state, Some(JobState::NodeLost));
        assert!(status.log_sync_pending);
        assert_eq!(
            read_store(&state).unwrap().active.unwrap().start_token,
            token
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn receipt_recovery_refuses_an_unrelated_controller() {
        let (root, state, token, shared) =
            status_fixture("receipt-controller", "previous-boot", None, false);
        let mut controller = read_store(&state).unwrap().active.unwrap().controller;
        controller.controller_uuid = ControllerUuid(Id128::random());
        fs::remove_file(state.join("agent-state.json")).unwrap();
        assert!(
            handle_operation(
                Operation::RecoverJob {
                    controller,
                    start_token: token,
                    job_id: 1
                },
                &status_config(&shared),
                &state,
                "mini01-a"
            )
            .is_err()
        );
        assert!(read_store(&state).unwrap().active.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn receipt_recovery_stops_a_verified_orphan_after_main_state_is_deleted() {
        let (root, state, token, shared) =
            status_fixture("receipt-orphan", &boot_id(), None, false);
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let mut store = read_store(&state).unwrap();
        let record = store.active.as_mut().unwrap();
        record.child_pid = Some(child.id());
        record.child_start_id = Some(wait_for_process_start_identity(child.id()).unwrap());
        let controller = record.controller;
        write_store(&state, &store).unwrap();
        fs::remove_file(state.join("agent-state.json")).unwrap();
        let result = recover_job(
            controller,
            token,
            1,
            &status_config(&shared),
            &state,
            "mini01-a",
        )
        .unwrap();
        assert_eq!(result.terminal_state, Some(JobState::NodeLost));
        assert!(result.log_sync_pending);
        assert!(child.wait().is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn status_recovers_a_previous_boot_and_publishes_surviving_logs() {
        let (root, state_dir, _token, shared) =
            status_fixture("previous-boot", "old-boot", None, false);

        let config = status_config(&shared);
        let status = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();

        assert_eq!(status.terminal_state, Some(JobState::NodeLost));
        assert!(!status.log_sync_pending);
        assert_eq!(
            fs::read(shared.join("jobs/1/stdout.log")).unwrap(),
            b"saved stdout\n"
        );
        assert_eq!(
            fs::read(shared.join("jobs/1/stderr.log")).unwrap(),
            b"saved stderr\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn stale_failed_retry_cannot_resurrect_successful_log_sync() {
        let (root, state_dir, _token, _shared) = status_fixture(
            "sync-commit-race",
            &boot_id(),
            Some(JobState::Completed),
            true,
        );
        let mut store = read_store(&state_dir).unwrap();
        let snapshot = store.active.clone().unwrap();
        store.active.as_mut().unwrap().log_sync_pending = false;
        write_store(&state_dir, &store).unwrap();

        commit_log_sync_result(
            &state_dir,
            snapshot,
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another publisher holds the lock",
            )),
        )
        .unwrap();

        let record = read_store(&state_dir).unwrap().active.unwrap();
        assert!(!record.log_sync_pending);
        assert!(record.log_sync_retry_after_unix_ms.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn status_retries_pending_log_sync_idempotently() {
        let current_boot = boot_id();
        let (root, state_dir, _token, shared) = status_fixture(
            "pending-logs",
            &current_boot,
            Some(JobState::Completed),
            true,
        );
        let config = status_config(&shared);

        let first = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();
        let second = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();

        assert!(!first.log_sync_pending);
        assert!(!second.log_sync_pending);
        assert_eq!(
            fs::read(shared.join("jobs/1/stdout.log")).unwrap(),
            b"saved stdout\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn status_releases_legacy_interactive_log_pending_records() {
        let current_boot = boot_id();
        let (root, state_dir, _token, _shared) = status_fixture(
            "legacy-interactive-logs",
            &current_boot,
            Some(JobState::Completed),
            true,
        );
        let mut store = read_store(&state_dir).unwrap();
        store.active.as_mut().unwrap().spec.mode = JobMode::Interactive;
        write_store(&state_dir, &store).unwrap();

        let status = status(&state_dir).unwrap();
        let record = read_store(&state_dir).unwrap().active.unwrap();

        assert!(!status.log_sync_pending);
        assert!(!record.log_sync_pending);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn status_keeps_sync_pending_when_the_shared_root_is_not_the_nfs_mount() {
        let current_boot = boot_id();
        let (root, state_dir, _token, shared) = status_fixture(
            "missing-nfs",
            &current_boot,
            Some(JobState::Completed),
            true,
        );
        let config = ClusterConfig::parse(&format!(
            "[cluster]\nname = \"test\"\ndefault_queue = \"mini01\"\nshared_root = \"{}\"\nshare_uuid = \"{}\"\nstorage_server = \"mini01-b\"\nprotocol_version = 1\n\n[queues.mini01]\nnodes = [\"mini01-a\", \"mini01-b\"]\nscheduler = \"fifo\"\n\n[nodes.mini01-a]\nhost = \"127.0.0.1\"\ntransport = \"ssh\"\n\n[nodes.mini01-b]\nhost = \"127.0.0.2\"\ntransport = \"ssh\"\n",
            shared.display(),
            TEST_SHARE_UUID
        ))
        .unwrap();

        let status = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();

        assert!(status.log_sync_pending);
        assert!(!shared.join("jobs/1/stdout.log").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn status_recovers_a_dead_runner_and_stops_its_task_group() {
        let current_boot = boot_id();
        let (root, state_dir, _token, shared) =
            status_fixture("orphaned-task", &current_boot, None, false);
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let child_start_id = wait_for_process_start_identity(child_pid).unwrap();
        let mut store = read_store(&state_dir).unwrap();
        let record = store.active.as_mut().unwrap();
        record.child_pid = Some(child_pid);
        record.child_start_id = Some(child_start_id);
        write_store(&state_dir, &store).unwrap();

        let config = status_config(&shared);
        let status = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();

        assert_eq!(status.terminal_state, Some(JobState::NodeLost));
        assert!(!status.log_sync_pending);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while child.try_wait().unwrap().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "orphaned task is still running"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn lost_gated_launch_does_not_require_logs_from_unstarted_user_code() {
        let (root, state_dir, _token, _shared) =
            status_fixture("unstarted-output", &boot_id(), None, false);
        let mut record = read_store(&state_dir).unwrap().active.unwrap();
        record.phase = RuntimePhase::Launching;
        record.child_pid = None;
        mark_lost_execution(&mut record, "runner disappeared before task start");
        assert!(!record.log_sync_pending);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn status_resolves_a_gated_launch_when_the_runner_dies_before_pid_persist() {
        let current_boot = boot_id();
        let (root, state_dir, _token, shared) =
            status_fixture("gated-launch", &current_boot, None, false);
        let mut store = read_store(&state_dir).unwrap();
        let record = store.active.as_mut().unwrap();
        record.phase = RuntimePhase::Launching;
        record.task_start_gated = true;
        record.child_pid = None;
        record.child_start_id = None;
        write_store(&state_dir, &store).unwrap();

        let config = status_config(&shared);
        let status = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();

        assert_eq!(status.terminal_state, Some(JobState::NodeLost));
        assert!(!status.log_sync_pending);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn gated_launch_recovers_after_a_transient_unknown_observation() {
        let (root, state_dir, _token, shared) =
            status_fixture("unknown-gated-launch", &boot_id(), None, false);
        let mut store = read_store(&state_dir).unwrap();
        store.active.as_mut().unwrap().phase = RuntimePhase::Unknown;
        write_store(&state_dir, &store).unwrap();
        fs::remove_file(state_dir.join("jobs/1/stdout.log")).unwrap();
        fs::remove_file(state_dir.join("jobs/1/stderr.log")).unwrap();

        let result =
            status_with_publication_for_test(&state_dir, &status_config(&shared), "mini01-a")
                .unwrap();

        fs::remove_dir_all(root).unwrap();
        assert_eq!(result.terminal_state, Some(JobState::NodeLost));
        assert!(!result.log_sync_pending);
    }

    #[test]
    fn status_resolves_an_uncommitted_unauthorized_runner_launch() {
        let current_boot = boot_id();
        let (root, state_dir, _token, shared) =
            status_fixture("unauthorized-launch", &current_boot, None, false);
        let mut store = read_store(&state_dir).unwrap();
        let record = store.active.as_mut().unwrap();
        record.phase = RuntimePhase::Launching;
        record.authorized = false;
        record.runner_pid = None;
        record.runner_start_id = None;
        record.task_start_gated = true;
        record.child_pid = None;
        record.child_start_id = None;
        write_store(&state_dir, &store).unwrap();

        let config = status_config(&shared);
        let status = status_with_publication_for_test(&state_dir, &config, "mini01-a").unwrap();

        assert_eq!(status.terminal_state, Some(JobState::NodeLost));
        assert!(!status.log_sync_pending);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn share_validation_accepts_local_storage_and_exact_nfs_clients() {
        let local = libc::MNT_LOCAL as u32;
        assert!(share_mount_valid(
            "mini01-a", "mini01-a", "apfs", local, false
        ));
        assert!(!share_mount_valid(
            "login", "mini01-a", "apfs", local, false
        ));
        assert!(share_mount_valid("login", "mini01-a", "nfs", 0, true));
        assert!(!share_mount_valid("login", "mini01-a", "nfs", 0, false));
    }

    #[test]
    fn primary_mount_validation_uses_server_source_and_client_mount_paths() {
        let output = "192.0.2.1:/Volumes/Storage/macluster on /Users/Shared/macluster (nfs, nodev, nosuid)\n";
        assert!(primary_nfs_mount_matches(
            output,
            "192.0.2.1",
            Path::new("/Volumes/Storage/macluster"),
            Path::new("/Users/Shared/macluster"),
        ));
        assert!(!primary_nfs_mount_matches(
            output,
            "192.0.2.1",
            Path::new("/Users/Shared/macluster"),
            Path::new("/Users/Shared/macluster"),
        ));
        assert!(!primary_nfs_mount_matches(
            output,
            "192.0.2.1",
            Path::new("/Volumes/Storage/macluster"),
            Path::new("/Users/Shared/other"),
        ));
    }

    #[test]
    fn named_client_health_uses_mount_table_without_reading_the_nfs_path() {
        let mut config = status_config(Path::new("/tmp/macluster-health-primary"));
        let server_id = NodeId::new("mini01-a").unwrap();
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.2".into();
        config.shares.insert(
            "external-disk".into(),
            macluster_core::config::ShareConfig {
                protocol: macluster_core::storage_uri::StorageProtocol::Nfs,
                server: server_id,
                source_root: PathBuf::from("/Volumes/archive"),
                mount_root: PathBuf::from("/definitely/missing/archive"),
                share_uuid: "00000000-0000-4000-8000-000000000099".into(),
                smb_user: None,
                allow_existing_contents: false,
            },
        );
        let mount_output =
            "192.0.2.2:/Volumes/archive on /definitely/missing/archive (nfs, nodev, nosuid)\n";

        let result = verify_named_share_with_mount_output(
            &config,
            "login-01",
            config.shares.get("external-disk").unwrap(),
            mount_output,
        );

        assert!(
            result.is_ok(),
            "mount health must not open the NFS path: {result:?}"
        );
    }

    #[test]
    fn smb_client_health_uses_the_protocol_backing_mount() {
        use macluster_core::storage_uri::StorageProtocol;
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("macluster-smb-health-{}", Id128::random()));
        let share_uuid = "00000000-0000-4000-8000-000000000098";
        let backing = root.join("mounts").join(share_uuid);
        let logical = root.join("project");
        fs::create_dir_all(&backing).unwrap();
        symlink(&backing, &logical).unwrap();
        let mut config = status_config(Path::new("/tmp/macluster-health-primary"));
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.2".into();
        config.shares.insert(
            "project".into(),
            macluster_core::config::ShareConfig {
                protocol: StorageProtocol::Smb,
                server: NodeId::new("mini01-a").unwrap(),
                source_root: PathBuf::from("/data/project"),
                mount_root: logical,
                share_uuid: share_uuid.into(),
                smb_user: Some("smb-user".into()),
                allow_existing_contents: false,
            },
        );
        let mount_output = format!(
            "//192.0.2.2/data on {} (smbfs, nodev, nosuid)\n",
            backing.display()
        );

        let result = verify_named_share_with_mount_output(
            &config,
            "login-01",
            config.shares.get("project").unwrap(),
            &mount_output,
        );
        fs::remove_dir_all(root).unwrap();

        assert!(
            result.is_ok(),
            "SMB backing mount was not recognized: {result:?}"
        );
    }

    #[test]
    fn smb_client_health_accepts_a_reused_source_mount_through_the_logical_alias() {
        use macluster_core::storage_uri::StorageProtocol;
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("macluster-smb-reuse-{}", Id128::random()));
        let backing = root.join("mounts/older-mapping");
        let logical = root.join("data");
        fs::create_dir_all(&backing).unwrap();
        symlink(&backing, &logical).unwrap();

        let mut config = status_config(Path::new("/tmp/macluster-health-primary"));
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.2".into();
        let share_uuid = "00000000-0000-4000-8000-000000000097";
        config.shares.insert(
            "project".into(),
            macluster_core::config::ShareConfig {
                protocol: StorageProtocol::Smb,
                server: NodeId::new("mini01-a").unwrap(),
                source_root: PathBuf::from("/Partition_2"),
                mount_root: logical.clone(),
                share_uuid: share_uuid.into(),
                smb_user: Some("smb-user".into()),
                allow_existing_contents: false,
            },
        );
        let mount_output = format!(
            "//smb-user@192.0.2.2/Partition_2 on {} (smbfs, nodev, nosuid)\n",
            backing.display()
        );

        let result = verify_named_share_with_mount_output(
            &config,
            "login-01",
            config.shares.get("project").unwrap(),
            &mount_output,
        );
        fs::remove_dir_all(root).unwrap();

        assert!(
            result.is_ok(),
            "a reused source mount must remain healthy through its logical symlink: {result:?}"
        );
    }

    #[test]
    fn smb_client_health_rejects_a_logical_alias_to_another_smb_source() {
        use macluster_core::storage_uri::StorageProtocol;
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("macluster-smb-mismatch-{}", Id128::random()));
        let backing = root.join("mounts/other-source");
        let logical = root.join("data");
        fs::create_dir_all(&backing).unwrap();
        symlink(&backing, &logical).unwrap();

        let mut config = status_config(Path::new("/tmp/macluster-health-primary"));
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.2".into();
        config.shares.insert(
            "project".into(),
            macluster_core::config::ShareConfig {
                protocol: StorageProtocol::Smb,
                server: NodeId::new("mini01-a").unwrap(),
                source_root: PathBuf::from("/Partition_2"),
                mount_root: logical,
                share_uuid: "00000000-0000-4000-8000-000000000096".into(),
                smb_user: Some("smb-user".into()),
                allow_existing_contents: false,
            },
        );
        let mount_output = format!(
            "//smb-user@192.0.2.2/OtherShare on {} (smbfs, nodev, nosuid)\n",
            backing.display()
        );

        let result = verify_named_share_with_mount_output(
            &config,
            "login-01",
            config.shares.get("project").unwrap(),
            &mount_output,
        );
        fs::remove_dir_all(root).unwrap();

        assert!(matches!(result, Err(AgentError::SharedStorage)));
    }

    #[test]
    fn primary_client_health_uses_mount_table_without_reading_the_nfs_path() {
        let mut config = status_config(Path::new("/definitely/missing/primary"));
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.2".into();
        config.storage_source_root = Some(PathBuf::from("/Volumes/primary"));
        let mount_output =
            "192.0.2.2:/Volumes/primary on /definitely/missing/primary (nfs, nodev, nosuid)\n";

        let result = verify_share_with_mount_output(&config, "login-01", mount_output);

        assert!(
            result.is_ok(),
            "primary mount health must not open the NFS path: {result:?}"
        );
    }

    #[test]
    fn primary_client_health_rejects_stacked_expected_mounts() {
        let mut config = status_config(Path::new("/definitely/missing/primary"));
        config.nodes.get_mut("mini01-a").unwrap().host = "192.0.2.2".into();
        config.storage_source_root = Some(PathBuf::from("/Volumes/primary"));
        let mount_output = concat!(
            "192.0.2.2:/Volumes/primary on /definitely/missing/primary (nfs, nodev, nosuid)\n",
            "192.0.2.2:/Volumes/primary on /definitely/missing/primary (nfs, nodev, nosuid)\n"
        );

        let result = verify_share_with_mount_output(&config, "login-01", mount_output);

        assert!(matches!(result, Err(AgentError::SharedStorage)));
    }

    #[test]
    fn node_health_reads_one_mount_snapshot_for_primary_and_named_shares() {
        let (root, _state_dir, _token, shared) =
            status_fixture("single-health-mount-snapshot", &boot_id(), None, false);
        let named = root.join("named-share");
        fs::create_dir_all(&named).unwrap();
        fs::write(
            named.join(".macluster-share-id"),
            "00000000-0000-4000-8000-000000000002\n",
        )
        .unwrap();
        let mut config = status_config(&shared);
        config.shares.insert(
            "named".into(),
            macluster_core::config::ShareConfig {
                protocol: macluster_core::storage_uri::StorageProtocol::Nfs,
                server: NodeId::new("mini01-a").unwrap(),
                source_root: named.clone(),
                mount_root: named,
                share_uuid: "00000000-0000-4000-8000-000000000002".into(),
                smb_user: None,
                allow_existing_contents: false,
            },
        );
        let mount_reads = std::cell::Cell::new(0);

        let health = node_health_with_mount_provider(
            &config,
            "mini01-a",
            "00000000-0000-4000-8000-000000000010".into(),
            || {
                mount_reads.set(mount_reads.get() + 1);
                Ok(String::new())
            },
        )
        .unwrap();

        assert_eq!(mount_reads.get(), 1);
        assert!(health.primary_share_ready);
        assert_eq!(health.shares.get("named"), Some(&true));
        assert_eq!(
            health.logical_cpus,
            std::thread::available_parallelism()
                .ok()
                .and_then(|count| u32::try_from(count.get()).ok())
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn node_health_embeds_injected_disk_capacity_inventory() {
        let (root, _state_dir, _token, shared) =
            status_fixture("health-storage-inventory", &boot_id(), None, false);
        let config = status_config(&shared);
        let system = macluster_protocol::types::DiskCapacity {
            mount_point: "/".into(),
            used_bytes: 50,
            total_bytes: 100,
        };
        let external = macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/data".into(),
            used_bytes: 25,
            total_bytes: 100,
        };

        let health = node_health_with_providers(
            &config,
            "mini01-a",
            "00000000-0000-4000-8000-000000000010".into(),
            || Ok(String::new()),
            || (Some(system.clone()), vec![external.clone()]),
        )
        .unwrap();

        assert_eq!(health.system_disk_capacity, Some(system));
        assert_eq!(health.external_disk_capacities, vec![external]);
        assert!(
            health
                .features
                .iter()
                .any(|feature| feature == macluster_protocol::types::STORAGE_AGENT_RELAY_FEATURE)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn job_start_checks_primary_and_required_shares_from_one_mount_snapshot() {
        let mut config = status_config(Path::new("/mnt/primary"));
        config.nodes.insert(
            "worker".into(),
            NodeConfig {
                host: "192.0.2.2".into(),
                transport: macluster_core::config::Transport::Ssh,
                remote_binary: "macluster".into(),
                ssh_user: Some("worker".into()),
                ssh_port: None,
                ssh_identity_file: None,
                remote_config: None,
                machine_uuid: None,
                execution_uid: None,
            },
        );
        config.shares.insert(
            "data".into(),
            macluster_core::config::ShareConfig {
                protocol: macluster_core::storage_uri::StorageProtocol::Nfs,
                server: NodeId::new("mini01-a").unwrap(),
                source_root: PathBuf::from("/srv/data"),
                mount_root: PathBuf::from("/mnt/data"),
                share_uuid: "00000000-0000-4000-8000-000000000004".into(),
                smb_user: None,
                allow_existing_contents: false,
            },
        );
        let mounts = concat!(
            "127.0.0.1:/mnt/primary on /mnt/primary (nfs, nodev, nosuid)\n",
            "127.0.0.1:/srv/data on /mnt/data (nfs, nodev, nosuid)\n",
        );
        let required = vec!["data".to_owned()];
        let mount_reads = std::cell::Cell::new(0);

        let result =
            verify_job_shares_with_mount_provider(&config, "worker", Some(&required), || {
                mount_reads.set(mount_reads.get() + 1);
                Ok(mounts.to_owned())
            });

        assert!(
            result.is_ok(),
            "all required NFS mappings should validate: {result:?}"
        );
        assert_eq!(mount_reads.get(), 1);
    }

    #[test]
    fn accepted_epoch_rejects_delayed_old_controller_mutations() {
        let root = std::env::temp_dir().join(format!(
            "macluster-fence-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        let controller = ControllerEpoch {
            controller_uuid: macluster_protocol::identifiers::ControllerUuid::random(),
            epoch: 4,
        };
        fence(controller, &root).unwrap();
        let stale = ControllerEpoch {
            epoch: 3,
            ..controller
        };
        assert!(matches!(fence(stale, &root), Err(ProtocolError::Failed(_))));
        let unrelated = ControllerEpoch {
            controller_uuid: macluster_protocol::identifiers::ControllerUuid::random(),
            epoch: 5,
        };
        assert!(matches!(
            fence(unrelated, &root),
            Err(ProtocolError::Failed(_))
        ));
        assert_eq!(read_store(&root).unwrap().controller, Some(controller));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn serve_stdio_reloads_replaced_config_between_requests() {
        struct SwapConfigReader {
            first: Vec<u8>,
            second: Vec<u8>,
            pos: usize,
            swapped: bool,
            config_path: PathBuf,
            updated_toml: String,
        }

        impl std::io::Read for SwapConfigReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.swapped && self.pos >= self.first.len() {
                    let tmp = self.config_path.with_extension("toml.new");
                    fs::write(&tmp, &self.updated_toml)?;
                    fs::rename(&tmp, &self.config_path)?;
                    self.swapped = true;
                    self.pos = 0;
                }
                let src = if self.swapped {
                    &self.second
                } else {
                    &self.first
                };
                if self.pos >= src.len() {
                    return Ok(0);
                }
                let n = buf.len().min(src.len() - self.pos);
                buf[..n].copy_from_slice(&src[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let root = std::env::temp_dir().join(format!(
            "macluster-agent-reload-{}-{}",
            std::process::id(),
            Id128::random()
        ));
        let shared = root.join("shared");
        let state_dir = root.join("state");
        fs::create_dir_all(&shared).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        let config_path = root.join("config.toml");

        let initial_toml = format!(
            "[cluster]\nname = \"reload\"\ndefault_queue = \"q\"\nshared_root = \"{}\"\nshare_uuid = \"00000000-0000-4000-8000-000000000001\"\nstorage_server = \"n1\"\nprotocol_version = 1\n[queues.q]\nnodes = [\"n1\"]\nscheduler = \"fifo\"\n[nodes.n1]\nhost = \"127.0.0.1\"\ntransport = \"ssh\"\n",
            shared.display()
        );
        let updated_toml = initial_toml.replace("n1", "n2");
        fs::write(&config_path, &initial_toml).unwrap();
        let initial_config = ClusterConfig::parse(&initial_toml).unwrap();

        let req1 = macluster_protocol::types::Request {
            protocol_version: macluster_protocol::types::PROTOCOL_VERSION,
            request_id: macluster_protocol::identifiers::RequestId::random(),
            operation: macluster_protocol::types::Operation::Ping,
        };
        let req2 = macluster_protocol::types::Request {
            protocol_version: macluster_protocol::types::PROTOCOL_VERSION,
            request_id: macluster_protocol::identifiers::RequestId::random(),
            operation: macluster_protocol::types::Operation::Ping,
        };
        let mut first = Vec::new();
        let mut second = Vec::new();
        macluster_protocol::framing::write_frame(&mut first, &req1).unwrap();
        macluster_protocol::framing::write_frame(&mut second, &req2).unwrap();

        let mut reader = SwapConfigReader {
            first,
            second,
            pos: 0,
            swapped: false,
            config_path: config_path.clone(),
            updated_toml,
        };
        let mut output = Vec::new();
        serve_stdio_with_config_path(
            &mut reader,
            &mut output,
            &initial_config,
            &state_dir,
            "n1",
            &config_path,
        )
        .unwrap();

        let mut cursor = std::io::Cursor::new(output);
        let resp1: macluster_protocol::types::Response =
            macluster_protocol::framing::read_frame(&mut cursor)
                .unwrap()
                .unwrap();
        let resp2: macluster_protocol::types::Response =
            macluster_protocol::framing::read_frame(&mut cursor)
                .unwrap()
                .unwrap();
        assert!(matches!(resp1.result, Ok(ResponseBody::Pong)), "{resp1:?}");
        assert!(
            matches!(&resp2.result, Err(ProtocolError::Failed(message)) if message.contains("node 'n1' is absent from the active config")),
            "{resp2:?}"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
