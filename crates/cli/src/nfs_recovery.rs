//! Privileged, narrowly scoped recovery of approved NFS mounts after boot.
use crate::node_admin::{NamedShareMountStatus, named_share_mount_status};
use macluster_power_helper::ensure_same_subnet_direct_route;
use macluster_protocol::{framing::sha256_hex, identifiers::Id128, nfs_admin::NfsMountProfile};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const ROOT: &str = "/Library/PrivilegedHelperTools/org.macluster.nfs";
const DEPLOYED_HELPER: &str = crate::node_admin::UNIFIED_HELPER_PATH;
// Privileged service release version, independent of the Agent build. Bump
// whenever recovery behavior or its runtime dependencies change (including
// named_share_mount_status and run_child_bounded). Comments/tests need no bump.
const SERVICE_VERSION: &str = "nfs-recovery-32";
pub(crate) const NFS_MOUNT_LOCK_PATH: &str = "/var/run/org.macluster.nfs-mount.lock";
pub(crate) const NFS_MOUNT_TIMEOUT_SECS: &str = "10";
const NFS_PORT: u16 = 2049;
const DEFERRED_IO_UPGRADE_RETRY_SECS: u64 = 300;
// macOS and some NFS servers negotiate lower values than the requested mount
// options. Accept those lower values, but reject the oversized read windows
// that stalled on the Mini's 2.5GbE NFS path. Bounded retries keep failed I/O
// visible instead of leaving an uninterruptible task blocked indefinitely.
const MIN_EFFECTIVE_NFS_BLOCK_SIZE: u32 = 32 * 1024;
const MIN_EFFECTIVE_NFS_READAHEAD: u32 = 16;
const MAX_EFFECTIVE_NFS_BLOCK_SIZE: u32 = 1024 * 1024;
const MAX_EFFECTIVE_NFS_READAHEAD: u32 = 64;
const MIN_EFFECTIVE_NFS_TIMEOUT: u32 = 100;
const MIN_EFFECTIVE_NFS_RETRANSMISSIONS: u32 = 5;
// Login-hosted software paths retain the lower-latency 64 KiB profile that was
// faster for real GWAS imports and toolchain metadata. External storage nodes
// use a bulk profile with 1 MiB requests: their synchronous export latency
// otherwise turns each 64 KiB flush into a scan-wide stall. Keep both ranges
// bounded so a provider can negotiate lower values without repeated remounts.
// Login software shares keep bounded soft retries because their addresses can
// move with the login role. External storage mounts use hard,intr: a transient
// bridge/server pause must not surface as ETIMEDOUT in the middle of a read or
// write, while Ctrl-C and the node recovery service remain available.
// Cluster data paths are consumed by independent jobs. Keeping advisory locks
// client-local avoids making ordinary reads and writes depend on an unreliable
// NAS NLM/lockd service. Cross-client writes to one mutable file still require
// scheduler-level coordination.
pub(crate) const NFS_MOUNT_OPTIONS: &str =
    "tcp,soft,locallocks,resvport,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32";
pub(crate) const NFS_BULK_MOUNT_OPTIONS: &str =
    "tcp,hard,locallocks,resvport,intr,timeo=100,retrans=10,rsize=262144,wsize=262144,readahead=32";
// Keep Toolchain on the proven LowLatency mount options: extended attr-cache
// windows (`acregmin=60`) and `noatime` caused macOS dyld/vnode_pager SIGBUS
// (`KERN_MEMORY_ERROR`) when demand-paging large shared libraries like libLLVM.
pub(crate) const NFS_TOOLCHAIN_MOUNT_OPTIONS: &str = NFS_MOUNT_OPTIONS;
const MAX_DEFAULT_ATTR_CACHE_MIN_SECS: u32 = 5;

pub(crate) fn nfs_mount_options(profile: NfsMountProfile) -> &'static str {
    match profile {
        NfsMountProfile::LowLatency => NFS_MOUNT_OPTIONS,
        NfsMountProfile::Bulk => NFS_BULK_MOUNT_OPTIONS,
        NfsMountProfile::Toolchain => NFS_TOOLCHAIN_MOUNT_OPTIONS,
    }
}

fn profile_arg(profile: NfsMountProfile) -> &'static str {
    match profile {
        NfsMountProfile::LowLatency => "low-latency",
        NfsMountProfile::Bulk => "bulk",
        NfsMountProfile::Toolchain => "toolchain",
    }
}

fn parse_profile_arg(value: &str) -> Result<NfsMountProfile, String> {
    match value {
        "low-latency" => Ok(NfsMountProfile::LowLatency),
        "bulk" => Ok(NfsMountProfile::Bulk),
        "toolchain" => Ok(NfsMountProfile::Toolchain),
        _ => Err("invalid NFS mount profile".into()),
    }
}
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
// One recovery attempt can run five bounded child commands. Leave margin for
// process termination and lock handoff before install/remove gives up.
const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(90);
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Manifest {
    source: String,
    target: PathBuf,
    uuid: String,
    execution_uid: u32,
    #[serde(default)]
    allow_existing_contents: bool,
    #[serde(default)]
    profile: NfsMountProfile,
}
#[derive(Default, Serialize, Deserialize)]
struct Status {
    failures: u32,
    retry_after: u64,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MountRefresh {
    NoChange,
    Refreshed,
    IoUpgradeDeferred,
}

fn record_deferred_io_upgrade(status: &mut Status, now: u64) {
    status.failures = status.failures.max(1);
    status.retry_after = now.saturating_add(DEFERRED_IO_UPGRADE_RETRY_SECS);
    status.error =
        Some("NFS I/O option upgrade deferred to avoid recycling a healthy mount".into());
}
fn key(target: &Path) -> String {
    sha256_hex(target.as_os_str().as_encoded_bytes()).expect("SHA256")
}
fn directory(target: &Path) -> PathBuf {
    directory_at(Path::new(ROOT), target)
}
fn directory_at(root: &Path, target: &Path) -> PathBuf {
    root.join(key(target))
}
pub(crate) fn version_marker_path(target: &Path) -> PathBuf {
    directory(target).join("version")
}
pub(crate) fn helper_version() -> String {
    helper_version_for_policy(
        NFS_MOUNT_OPTIONS,
        NFS_BULK_MOUNT_OPTIONS,
        NFS_TOOLCHAIN_MOUNT_OPTIONS,
    )
}

fn helper_version_for_policy(low_latency: &str, bulk: &str, toolchain: &str) -> String {
    let policy = format!("{low_latency}\0{bulk}\0{toolchain}");
    let digest = sha256_hex(policy.as_bytes()).expect("SHA256");
    format!("{SERVICE_VERSION}-p{}", &digest[..12])
}

/// Check the recovery service version only for configured NFS mounts that are
/// currently active. `getfsstat(MNT_NOWAIT)` supplies the mount inventory so a
/// health probe does not access an unresponsive network filesystem.
///
/// `None` means the version marker could not be inspected; callers should not
/// treat an unreadable marker as proof that an update is required.
pub(crate) fn active_installations_current(
    configured: &[(String, PathBuf)],
    mounted: &[(String, String)],
) -> Option<bool> {
    active_installations_current_at(Path::new(ROOT), configured, mounted)
}

fn active_installations_current_at(
    root: &Path,
    configured: &[(String, PathBuf)],
    mounted: &[(String, String)],
) -> Option<bool> {
    for (source, target) in configured {
        if !mounted.iter().any(|(mounted_source, mounted_target)| {
            mounted_source == source && mounted_target == target.to_string_lossy().as_ref()
        }) {
            continue;
        }
        let marker = directory_at(root, target).join("version");
        let metadata = match fs::symlink_metadata(&marker) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(false),
            Err(_) => return None,
        };
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Some(false);
        }
        let version = match fs::read_to_string(marker) {
            Ok(version) => version,
            Err(_) => return None,
        };
        if version.trim_end() != helper_version() {
            return Some(false);
        }
    }
    Some(true)
}
pub(crate) fn installation_probe_script(target: &Path) -> String {
    installation_check_script(
        &directory(target),
        &plist_path(target),
        &format!("system/{}", label(target)),
        Path::new("/bin/launchctl"),
    )
}

fn installation_check_script(dir: &Path, plist: &Path, service: &str, launchctl: &Path) -> String {
    let expected_version = helper_version();
    let mut checks = Vec::new();
    for file in [
        dir.join("manifest.json"),
        dir.join("version"),
        plist.to_owned(),
    ] {
        let path = quote(&file.to_string_lossy());
        checks.push(format!("[ -f {path} ] && [ ! -L {path} ] && [ -s {path} ]"));
    }
    checks.push(format!("[ -x {} ]", quote(DEPLOYED_HELPER)));
    checks.push(format!(
        "[ \"$(/bin/cat {} 2>/dev/null)\" = {} ]",
        quote(&dir.join("version").to_string_lossy()),
        quote(&expected_version)
    ));
    checks.push(format!(
        "{} print {} >/dev/null 2>&1",
        quote(&launchctl.to_string_lossy()),
        quote(service)
    ));
    checks.join(" && ")
}
fn label(target: &Path) -> String {
    let key = key(target);
    format!("org.macluster.nfs.{}", &key[..32])
}

fn legacy_label(target: &Path) -> String {
    format!("org.macluster.nfs.{}", key(target))
}
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(crate) fn install_script(
    source: &str,
    target: &Path,
    uuid: &str,
    execution_uid: Option<u32>,
    allow_existing_contents: bool,
    profile: NfsMountProfile,
) -> String {
    let dir = quote(&directory(target).to_string_lossy());
    let helper = quote(DEPLOYED_HELPER);
    let uid = execution_uid
        .map(|uid| uid.to_string())
        .unwrap_or_else(|| "${SUDO_UID:?missing execution UID}".into());
    format!(
        "[ ! -L {root} ] && [ ! -L {dir} ] || {{ echo 'unsafe NFS recovery install path' >&2; exit 1; }}\n/bin/mkdir -p {dir}\n/usr/sbin/chown root:wheel {root}\n/bin/chmod 755 {root}\n/usr/sbin/chown root:wheel {dir}\n/bin/chmod 755 {dir}\nif [ ! -x {helper} ] || [ -L {helper} ]; then echo 'unified macluster helper is not executable' >&2; exit 1; fi\n{helper} internal nfs-recovery install {} {} {} {uid} {} {}\n/bin/rm -f {dir}/macluster {dir}/macluster.next\n",
        quote(source),
        quote(&target.to_string_lossy()),
        quote(uuid),
        if allow_existing_contents {
            "overlay"
        } else {
            "strict"
        },
        quote(profile_arg(profile)),
        root = quote(ROOT),
    )
}

pub(crate) fn refresh_script(
    source: &str,
    target: &Path,
    uuid: &str,
    execution_uid: Option<u32>,
    allow_existing_contents: bool,
    profile: NfsMountProfile,
) -> String {
    let helper = quote(DEPLOYED_HELPER);
    let uid = execution_uid
        .map(|uid| uid.to_string())
        .unwrap_or_else(|| "${SUDO_UID:?missing execution UID}".into());
    format!(
        "if [ ! -x {helper} ] || [ -L {helper} ]; then echo 'unified macluster helper is not executable' >&2; exit 1; fi\n{helper} internal nfs-recovery refresh {} {} {} {uid} {} {}\n",
        quote(source),
        quote(&target.to_string_lossy()),
        quote(uuid),
        if allow_existing_contents {
            "overlay"
        } else {
            "strict"
        },
        quote(profile_arg(profile)),
    )
}

pub(crate) fn cleanup_script(source: &str, target: &Path, uuid: &str) -> String {
    let helper = quote(DEPLOYED_HELPER);
    format!(
        "if [ -e {helper} ]; then {helper} internal nfs-recovery remove {} {} {}; fi\n",
        quote(source),
        quote(&target.to_string_lossy()),
        quote(uuid)
    )
}
fn valid_target(target: &Path) -> Result<(), String> {
    if !target.is_absolute()
        || target == Path::new("/")
        || target
            .components()
            .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
        || target.to_string_lossy().contains(['\n', '\r'])
    {
        return Err("invalid recovery mount path".into());
    }
    Ok(())
}
fn secure_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !m.is_dir() || m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!("unsafe recovery directory {}", path.display()));
    }
    Ok(())
}
fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let temp = path.with_extension("next");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    f.write_all(&serde_json::to_vec(value).map_err(|e| e.to_string())?)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())?;
    fs::rename(temp, path).map_err(|e| e.to_string())
}
fn bounded(program: &str, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args);
    bounded_command(command)
}
fn bounded_as_user(program: &str, args: &[&str], uid: u32) -> Result<String, String> {
    let output = bounded_as_user_output(program, args, uid)?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
fn bounded_as_user_output(
    program: &str,
    args: &[&str],
    uid: u32,
) -> Result<std::process::Output, String> {
    use std::os::unix::process::CommandExt;
    if uid == 0 {
        return Err("NFS recovery requires a non-root execution UID".into());
    }
    let account = unsafe { libc::getpwuid(uid) };
    if account.is_null() {
        return Err("NFS recovery execution account no longer exists".into());
    }
    let gid = unsafe { (*account).pw_gid };
    let mut command = Command::new(program);
    command.args(args).gid(gid).uid(uid);
    bounded_command_output(command).map_err(|error| {
        format!(
            "{} {}: {error}",
            program,
            args.iter()
                .map(|argument| quote(argument))
                .collect::<Vec<_>>()
                .join(" ")
        )
    })
}
fn bounded_command(command: Command) -> Result<String, String> {
    let out = bounded_command_output(command)?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
fn bounded_command_output(command: Command) -> Result<std::process::Output, String> {
    macluster_controller::transport::run_child_bounded(command, None, COMMAND_TIMEOUT)
        .map_err(|error| error.to_string())
}
fn mount_table() -> Result<String, String> {
    bounded("/sbin/mount", &[])
}
fn expected(source: &str, target: &Path, mounts: &str) -> Result<bool, String> {
    match named_share_mount_status(mounts, source, &target.to_string_lossy()) {
        NamedShareMountStatus::Expected => Ok(true),
        NamedShareMountStatus::NotMounted => Ok(false),
        NamedShareMountStatus::MountedElsewhere(other) => {
            Err(format!("mount conflict at {}: {other}", target.display()))
        }
    }
}

fn nfs_source_ipv4_host(source: &str) -> Option<&str> {
    let (host, path) = source.split_once(':')?;
    if path.is_empty() || host.parse::<std::net::Ipv4Addr>().is_err() {
        return None;
    }
    Some(host)
}

fn ensure_source_storage_route(source: &str) -> Result<(), String> {
    let Some(host) = nfs_source_ipv4_host(source) else {
        return Ok(());
    };
    ensure_same_subnet_direct_route(host, NFS_PORT, Duration::from_millis(750))
        .map_err(|error| format!("restore direct route to NFS server {host}: {error}"))
}

fn nfs_mount_is_not_responding(output: &str, target: &Path) -> bool {
    let prefix = format!("{} from ", target.display());
    let mut in_target = false;
    for line in output.lines() {
        if line.contains(" from ") {
            in_target = line.starts_with(&prefix);
        } else if in_target && line.contains("Status flags:") {
            return line.contains("not responding");
        }
    }
    false
}
fn nfs_mount_parameters(output: &str, target: &Path) -> Option<String> {
    let prefix = format!("{} from ", target.display());
    let mut in_target = false;
    let mut in_current_parameters = false;
    let mut parameters = String::new();
    for line in output.lines() {
        if line.contains(" from ") {
            in_target = line.starts_with(&prefix);
            in_current_parameters = false;
            continue;
        }
        if !in_target {
            continue;
        }
        if let Some((_, rest)) = line.split_once("Current mount parameters:") {
            in_current_parameters = true;
            parameters.push_str(rest);
            continue;
        }
        if in_current_parameters {
            let line = line.trim();
            if line.starts_with("Status flags:") || line.starts_with("--") {
                break;
            }
            if !line.is_empty() {
                parameters.push(' ');
                parameters.push_str(line);
            }
        }
    }
    (!parameters.trim().is_empty()).then_some(parameters)
}

fn nfs_mount_needs_io_upgrade(output: &str, target: &Path, profile: NfsMountProfile) -> bool {
    let Some(parameters) = nfs_mount_parameters(output, target) else {
        // Unknown `nfsstat` layouts are not a reason to disturb an otherwise
        // healthy mount. New mounts still receive the managed options below.
        return false;
    };
    let options = parameters
        .split(|character: char| character == ',' || character.is_whitespace())
        .collect::<Vec<_>>();
    let numeric_option = |name: &str| {
        options
            .iter()
            .copied()
            .find_map(|option| option.strip_prefix(name)?.strip_prefix('='))
            .and_then(|value| value.parse::<u32>().ok())
    };
    let nfsv3 = options
        .iter()
        .any(|option| matches!(*option, "vers=3" | "nfsvers=3"))
        || !options
            .iter()
            .any(|option| option.starts_with("vers=") || option.starts_with("nfsvers="));
    let (min_retrans, min_block_size, min_readahead, max_block_size, max_readahead) = match profile
    {
        NfsMountProfile::LowLatency | NfsMountProfile::Toolchain => (
            MIN_EFFECTIVE_NFS_RETRANSMISSIONS,
            MIN_EFFECTIVE_NFS_BLOCK_SIZE,
            MIN_EFFECTIVE_NFS_READAHEAD,
            MAX_EFFECTIVE_NFS_BLOCK_SIZE,
            MAX_EFFECTIVE_NFS_READAHEAD,
        ),
        NfsMountProfile::Bulk => (
            10,
            MIN_EFFECTIVE_NFS_BLOCK_SIZE,
            32,
            512 * 1024,
            MAX_EFFECTIVE_NFS_READAHEAD,
        ),
    };
    match profile {
        NfsMountProfile::LowLatency | NfsMountProfile::Toolchain
            if !options.contains(&"soft") || options.contains(&"hard") =>
        {
            return true;
        }
        NfsMountProfile::Bulk if !options.contains(&"hard") || options.contains(&"soft") => {
            return true;
        }
        _ => {}
    }
    let toolchain_attr_cache_oversized = profile == NfsMountProfile::Toolchain
        && (numeric_option("acregmin")
            .is_some_and(|actual| actual > MAX_DEFAULT_ATTR_CACHE_MIN_SECS)
            || numeric_option("acdirmin")
                .is_some_and(|actual| actual > MAX_DEFAULT_ATTR_CACHE_MIN_SECS));
    nfsv3 && !options.contains(&"locallocks")
        || toolchain_attr_cache_oversized
        || numeric_option("timeo").is_some_and(|actual| actual < MIN_EFFECTIVE_NFS_TIMEOUT)
        || numeric_option("retrans").is_some_and(|actual| actual < min_retrans)
        || [
            ("rsize", min_block_size),
            ("wsize", min_block_size),
            ("readahead", min_readahead),
        ]
        .into_iter()
        .any(|(name, minimum)| numeric_option(name).is_some_and(|actual| actual < minimum))
        || [
            ("rsize", max_block_size),
            ("wsize", max_block_size),
            ("readahead", max_readahead),
        ]
        .into_iter()
        .any(|(name, maximum)| numeric_option(name).is_some_and(|actual| actual > maximum))
}

fn remount_with_managed_io_options(
    source: &str,
    target: &Path,
    allow_existing_contents: bool,
    profile: NfsMountProfile,
    execute: &mut impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<bool, String> {
    let target_text = target.to_string_lossy();
    let unmount = execute(
        "/usr/bin/lockf",
        &[
            "-t",
            NFS_MOUNT_TIMEOUT_SECS,
            "-k",
            "-w",
            NFS_MOUNT_LOCK_PATH,
            "/sbin/umount",
            &target_text,
        ],
    );
    if let Err(error) = unmount {
        if is_mount_lock_busy_error(&error) {
            return match named_share_mount_status(
                &execute("/sbin/mount", &[])?,
                source,
                &target.to_string_lossy(),
            ) {
                NamedShareMountStatus::Expected => Ok(false),
                NamedShareMountStatus::NotMounted => Err(format!(
                    "cannot safely upgrade NFS mount {} while another recovery holds the mount lock: {error}",
                    target.display()
                )),
                NamedShareMountStatus::MountedElsewhere(other) => Err(format!(
                    "mount point {} changed to {other} while upgrading NFS options",
                    target.display()
                )),
            };
        }
        if !is_mount_busy_error(&error) {
            return Err(format!(
                "cannot safely upgrade NFS mount {}: {error}",
                target.display()
            ));
        }
        // An active job or open file still uses this mount. Leave it intact;
        // the LaunchDaemon will retry after it becomes idle. Never use -f for
        // a throughput-only remount.
        match named_share_mount_status(
            &execute("/sbin/mount", &[])?,
            source,
            &target.to_string_lossy(),
        ) {
            NamedShareMountStatus::Expected => return Ok(false),
            NamedShareMountStatus::NotMounted => {}
            NamedShareMountStatus::MountedElsewhere(other) => {
                return Err(format!(
                    "mount point {} changed to {other} while upgrading NFS options",
                    target.display()
                ));
            }
        }
    }

    match named_share_mount_status(
        &execute("/sbin/mount", &[])?,
        source,
        &target.to_string_lossy(),
    ) {
        NamedShareMountStatus::NotMounted => {}
        NamedShareMountStatus::Expected => {
            return Err(format!(
                "NFS mount {} remained active after a successful ordinary unmount",
                target.display()
            ));
        }
        NamedShareMountStatus::MountedElsewhere(other) => {
            return Err(format!(
                "mount point {} changed to {other} while upgrading NFS options",
                target.display()
            ));
        }
    }

    ensure_mount(source, target, allow_existing_contents, profile, execute)?;
    Ok(true)
}

fn ensure_mount(
    source: &str,
    target: &Path,
    allow_existing_contents: bool,
    profile: NfsMountProfile,
    execute: &mut impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<(), String> {
    let mounts = execute("/sbin/mount", &[])?;
    if expected(source, target, &mounts)? {
        return Ok(());
    }
    safe_mount_target(target, allow_existing_contents)?;
    let attempt = execute(
        "/usr/bin/lockf",
        &[
            "-t",
            NFS_MOUNT_TIMEOUT_SECS,
            "-k",
            "-w",
            NFS_MOUNT_LOCK_PATH,
            "/sbin/mount_nfs",
            "-o",
            nfs_mount_options(profile),
            source,
            &target.to_string_lossy(),
        ],
    );
    if let Err(error) = attempt {
        if !is_mount_busy_error(&error) {
            return Err(error);
        }

        // The kernel may retain a stale vnode for an empty, unmounted local
        // mountpoint after an earlier NFS failure. Only repair that narrow
        // case; never remove a mount, local data, or a directory in use.
        if expected(source, target, &execute("/sbin/mount", &[])?)? {
            return Ok(());
        }
        recreate_empty_mountpoint(source, target, execute)?;
        if expected(source, target, &execute("/sbin/mount", &[])?)? {
            return Ok(());
        }
        execute(
            "/usr/bin/lockf",
            &[
                "-t",
                NFS_MOUNT_TIMEOUT_SECS,
                "-k",
                "-w",
                NFS_MOUNT_LOCK_PATH,
                "/sbin/mount_nfs",
                "-o",
                nfs_mount_options(profile),
                source,
                &target.to_string_lossy(),
            ],
        )
        .map_err(|retry_error| {
            format!(
                "NFS mount remained busy after safely recreating the empty mountpoint: {retry_error}"
            )
        })?;
    }
    if !expected(source, target, &execute("/sbin/mount", &[])?)? {
        return Err("NFS mount did not appear after recovery".into());
    }
    Ok(())
}
fn is_mount_busy_error(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    ["resource busy", "device busy", "mount point is busy"]
        .iter()
        .any(|needle| error.contains(needle))
}
fn is_mount_lock_busy_error(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("already locked")
        || error.contains("timed out waiting for lock")
        || (error.contains("lockf") && error.contains("resource temporarily unavailable"))
}
fn recreate_empty_mountpoint(
    source: &str,
    target: &Path,
    execute: &mut impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<(), String> {
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};

    // Check again immediately before touching the directory. A mount that
    // appeared since the prior check must be left alone.
    if expected(source, target, &execute("/sbin/mount", &[])?)? {
        return Ok(());
    }
    safe_mount_target(target, true)?;
    let mut entries = fs::read_dir(target).map_err(|error| error.to_string())?;
    if entries
        .next()
        .transpose()
        .map_err(|error| error.to_string())?
        .is_some()
    {
        return Err(format!(
            "cannot repair busy mount point {} because it contains local files; preserving them",
            target.display()
        ));
    }
    // Close the directory descriptor before lsof; otherwise the recovery
    // process would report its own read_dir handle as a user of the path.
    drop(entries);

    let target_arg = target.to_string_lossy();
    match execute("/usr/sbin/lsof", &["-nP", "-t", &target_arg]) {
        Ok(output) if output.trim().is_empty() => {}
        Err(error) if error.trim().is_empty() => {}
        Ok(_) => {
            return Err(format!(
                "cannot repair busy mount point {} because it is in use by a process",
                target.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "cannot verify whether a process is using mount point {}: {error}",
                target.display()
            ));
        }
    }

    let metadata = fs::symlink_metadata(target).map_err(|error| error.to_string())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("unsafe mount path {}", target.display()));
    }
    let parent = target
        .parent()
        .ok_or_else(|| format!("mount point has no parent: {}", target.display()))?;
    let name = target
        .file_name()
        .ok_or_else(|| {
            format!(
                "mount point has no final path component: {}",
                target.display()
            )
        })?
        .to_string_lossy();
    let backup = parent.join(format!(".{name}.macluster-stale-{}", Id128::random()));

    fs::rename(target, &backup).map_err(|error| {
        format!(
            "cannot move stale empty mount point {} aside: {error}",
            target.display()
        )
    })?;
    if let Err(create_error) = fs::create_dir(target) {
        if let Err(restore_error) = fs::rename(&backup, target) {
            return Err(format!(
                "cannot recreate mount point {} ({create_error}); original empty directory remains at {} because restore failed: {restore_error}",
                target.display(),
                backup.display()
            ));
        }
        return Err(format!(
            "cannot recreate mount point {}: {create_error}",
            target.display()
        ));
    }

    let path = std::ffi::CString::new(target.as_os_str().as_bytes())
        .map_err(|error| format!("invalid mount path: {error}"))?;
    if unsafe { libc::chown(path.as_ptr(), metadata.uid(), metadata.gid()) } != 0 {
        let error = std::io::Error::last_os_error();
        let _ = fs::remove_dir(target);
        let _ = fs::rename(&backup, target);
        return Err(format!(
            "cannot preserve ownership for recreated mount point {}: {error}",
            target.display()
        ));
    }
    if let Err(error) =
        fs::set_permissions(target, fs::Permissions::from_mode(metadata.mode() & 0o7777))
    {
        let _ = fs::remove_dir(target);
        let _ = fs::rename(&backup, target);
        return Err(format!(
            "cannot preserve permissions for recreated mount point {}: {error}",
            target.display()
        ));
    }
    fs::remove_dir(&backup).map_err(|error| {
        format!(
            "recreated mount point {} but could not remove its empty stale directory {}: {error}",
            target.display(),
            backup.display()
        )
    })?;
    Ok(())
}
fn force_refresh_mount(
    source: &str,
    target: &Path,
    allow_existing_contents: bool,
    profile: NfsMountProfile,
    execute: &mut impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<(), String> {
    let mounts = execute("/sbin/mount", &[])?;
    match named_share_mount_status(&mounts, source, &target.to_string_lossy()) {
        NamedShareMountStatus::Expected => {
            execute("/sbin/umount", &["-f", &target.to_string_lossy()])?;
            let after_unmount = execute("/sbin/mount", &[])?;
            match named_share_mount_status(&after_unmount, source, &target.to_string_lossy()) {
                NamedShareMountStatus::NotMounted => {}
                NamedShareMountStatus::Expected => {
                    return Err(format!(
                        "unresponsive NFS mount {} remained active after forced unmount",
                        target.display()
                    ));
                }
                NamedShareMountStatus::MountedElsewhere(other) => {
                    return Err(format!(
                        "mount point {} changed to {other} during NFS recovery",
                        target.display()
                    ));
                }
            }
        }
        NamedShareMountStatus::NotMounted => {}
        NamedShareMountStatus::MountedElsewhere(other) => {
            return Err(format!("mount conflict at {}: {other}", target.display()));
        }
    }
    ensure_mount(source, target, allow_existing_contents, profile, execute)
}
fn refresh_if_not_responding(
    source: &str,
    target: &Path,
    allow_existing_contents: bool,
    force_io_refresh: bool,
    profile: NfsMountProfile,
    execute: &mut impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<MountRefresh, String> {
    let mounts = execute("/sbin/mount", &[])?;
    if !expected(source, target, &mounts)? {
        return Ok(MountRefresh::NoChange);
    }
    // macOS ships nfsstat in /usr/bin (unlike several BSD/Linux layouts).
    let status = execute("/usr/bin/nfsstat", &["-m"])?;
    if nfs_mount_is_not_responding(&status, target) {
        if profile == NfsMountProfile::LowLatency {
            force_refresh_mount(source, target, allow_existing_contents, profile, execute)?;
            return Ok(MountRefresh::Refreshed);
        }
        // A hard,intr storage mount intentionally rides through transient
        // disconnects. Unmounting it from a 15-second watchdog would turn that
        // recovery into an I/O failure for the active task.
        return Ok(MountRefresh::NoChange);
    }
    if nfs_mount_needs_io_upgrade(&status, target, profile) {
        if !force_io_refresh {
            return Ok(MountRefresh::IoUpgradeDeferred);
        }
        return match remount_with_managed_io_options(
            source,
            target,
            allow_existing_contents,
            profile,
            execute,
        )? {
            true => Ok(MountRefresh::Refreshed),
            false => Ok(MountRefresh::IoUpgradeDeferred),
        };
    }
    Ok(MountRefresh::NoChange)
}
/// Read a share marker as the owning account. These paths can be NFS mounts;
/// never read them directly in the privileged process because a stalled NFS
/// filesystem can block that process in the kernel indefinitely.
pub(crate) fn read_share_marker(target: &Path, uid: u32) -> Result<Option<String>, String> {
    read_share_marker_with(target, |program, args| {
        bounded_as_user_output(program, args, uid)
    })
}

fn read_share_marker_with(
    target: &Path,
    mut execute: impl FnMut(&str, &[&str]) -> Result<std::process::Output, String>,
) -> Result<Option<String>, String> {
    let marker = target.join(".macluster-share-id");
    let marker_text = marker.to_string_lossy();
    let stat = execute("/usr/bin/stat", &["-f", "%HT", &marker_text]).map_err(|error| {
        format!(
            "cannot inspect NFS share marker {}: {error}",
            marker.display()
        )
    })?;
    if !stat.status.success() {
        let stderr = String::from_utf8_lossy(&stat.stderr);
        if stderr.contains("No such file or directory") {
            return Ok(None);
        }
        return Err(format!(
            "cannot inspect NFS share marker {}: {}",
            marker.display(),
            stderr.trim()
        ));
    }
    if String::from_utf8_lossy(&stat.stdout).trim() != "Regular File" {
        return Err(format!(
            "NFS share marker {} is not a regular file",
            marker.display()
        ));
    }
    let output = execute("/bin/cat", &[&marker_text])
        .map_err(|error| format!("cannot read NFS share marker {}: {error}", marker.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let guidance = if stderr
            .to_ascii_lowercase()
            .contains("interrupted system call")
        {
            "; macOS NFS client appears wedged; run `mnode --repair-nfs NODE_ID` on the login node"
        } else {
            ""
        };
        return Err(format!(
            "cannot read NFS share marker {}: {}{guidance}",
            marker.display(),
            stderr.trim()
        ));
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let uuid = raw.trim();
    Id128::parse(uuid)
        .map_err(|error| format!("NFS share marker {} is invalid: {error}", marker.display()))?;
    Ok(Some(uuid.to_owned()))
}

pub(crate) fn remove_share_marker(
    target: &Path,
    expected_uuid: &str,
    uid: u32,
) -> Result<bool, String> {
    let Some(actual) = read_share_marker(target, uid)? else {
        return Ok(false);
    };
    if actual != expected_uuid {
        return Err(format!(
            "share marker {} no longer matches its recorded UUID; refusing removal",
            target.join(".macluster-share-id").display()
        ));
    }
    let marker = target.join(".macluster-share-id");
    let marker_text = marker.to_string_lossy();
    let output = bounded_as_user_output("/bin/rm", &["-f", &marker_text], uid)
        .map_err(|error| format!("cannot remove share marker {}: {error}", marker.display()))?;
    if !output.status.success() {
        return Err(format!(
            "cannot remove share marker {}: {}",
            marker.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(true)
}
fn lock(dir: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("lock"))
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + LOCK_WAIT_TIMEOUT;
    use std::os::fd::AsRawFd;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err("NFS recovery operation is still active; retry shortly".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn plist(target: &Path) -> String {
    let helper = Path::new(DEPLOYED_HELPER);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>{}</string><key>ProgramArguments</key><array><string>{}</string><string>internal</string><string>nfs-recovery</string><string>recover</string><string>{}</string></array><key>RunAtLoad</key><true/><key>StartInterval</key><integer>15</integer><key>ProcessType</key><string>Background</string></dict></plist>\n",
        label(target),
        xml(&helper.to_string_lossy()),
        xml(&target.to_string_lossy())
    )
}
fn plist_path(target: &Path) -> PathBuf {
    Path::new("/Library/LaunchDaemons").join(format!("{}.plist", label(target)))
}

fn legacy_plist_path(target: &Path) -> PathBuf {
    Path::new("/Library/LaunchDaemons").join(format!("{}.plist", legacy_label(target)))
}

fn refreshed_manifest(
    old: Option<Manifest>,
    source: &str,
    target: &Path,
    uuid: &str,
    execution_uid: u32,
    allow_existing_contents: bool,
    profile: NfsMountProfile,
) -> Result<Manifest, String> {
    let uuid = Id128::parse(uuid).map_err(|e| e.to_string())?.to_string();
    if let Some(old) = old {
        Id128::parse(&old.uuid).map_err(|e| e.to_string())?;
        if old.target != target {
            return Err(
                "another share owns this NFS recovery target; refusing helper refresh".into(),
            );
        }
    }
    Ok(Manifest {
        source: source.into(),
        target: target.to_owned(),
        uuid,
        execution_uid,
        allow_existing_contents,
        profile,
    })
}

#[cfg(test)]
fn install_manifest_matches_endpoint(
    old: &Manifest,
    source: &str,
    target: &Path,
) -> Result<(), String> {
    if old.source == source && old.target == target {
        // Enrollment verifies the UUID on the NFS source over SSH. A root
        // LaunchDaemon must not read file data through the NFS mount: macOS
        // TCC can deny background access and trigger repeated remounts.
        Ok(())
    } else {
        Err("another share owns this NFS recovery target; remove it first".into())
    }
}

fn install_manifest_allows_update(
    old: &Manifest,
    source: &str,
    target: &Path,
    mounts: &str,
) -> Result<(), String> {
    if old.target != target {
        return Err("another share owns this NFS recovery target; remove it first".into());
    }
    Id128::parse(&old.uuid).map_err(|error| format!("invalid existing NFS recovery UUID: {error}"))?;
    if old.source == source {
        // Enrollment verifies the UUID on the NFS source over SSH. A root
        // LaunchDaemon must not read file data through the NFS mount: macOS
        // TCC can deny background access and trigger repeated remounts.
        return Ok(());
    }
    if expected(&old.source, target, mounts)? {
        return Err("another share owns this NFS recovery target; remove it first".into());
    }
    if !expected(source, target, mounts)? {
        return Err("cannot authorize recovery before the NFS mount is verified".into());
    }
    // The previous cluster or subnet share is no longer mounted at `target`,
    // while the new `source` is verified as mounted there; replace the stale
    // recovery manifest so cross-cluster node transfer and subnet migration
    // do not require manual LaunchDaemon cleanup.
    Ok(())
}

fn write_launch_daemon(target: &Path) -> Result<(), String> {
    let path = plist_path(target);
    let legacy_path = legacy_plist_path(target);
    let temp = path.with_extension("next");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    f.write_all(plist(target).as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())?;
    fs::rename(temp, &path).map_err(|e| e.to_string())?;
    match fs::remove_file(legacy_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    bounded(
        "/bin/launchctl",
        &["bootstrap", "system", &path.to_string_lossy()],
    )?;
    Ok(())
}
fn write_version(target: &Path) -> Result<(), String> {
    let path = version_marker_path(target);
    let temp = path.with_extension("next");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .map_err(|error| error.to_string())?;
    file.write_all(helper_version().as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|error| error.to_string())?;
    fs::rename(temp, path).map_err(|error| error.to_string())
}
fn unload(target: &Path) -> Result<(), String> {
    for label in [label(target), legacy_label(target)] {
        let service = format!("system/{label}");
        match bounded("/bin/launchctl", &["print", &service]) {
            Ok(_) => {
                bounded("/bin/launchctl", &["bootout", &service])?;
            }
            Err(error) if error.contains("Could not find service") => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
fn safe_mount_target(target: &Path, allow_existing_contents: bool) -> Result<(), String> {
    let mut current = PathBuf::new();
    for component in target.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => return Err(format!("unsafe mount path {}", current.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    if !allow_existing_contents
        && fs::read_dir(target)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err(format!(
            "mount point {} is not empty; preserving local files",
            target.display()
        ));
    }
    Ok(())
}
fn recover_mount(
    manifest: &Manifest,
    execute: impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<MountRefresh, String> {
    // LaunchDaemon recovery is periodic and can overlap direct file access
    // that is invisible to the controller. It must never unmount a healthy
    // filesystem just to change throughput options.
    recover_mount_with_io_upgrade(manifest, false, execute)
}

fn recover_mount_with_io_upgrade(
    manifest: &Manifest,
    force_io_refresh: bool,
    mut execute: impl FnMut(&str, &[&str]) -> Result<String, String>,
) -> Result<MountRefresh, String> {
    let target = &manifest.target;
    ensure_mount(
        &manifest.source,
        target,
        manifest.allow_existing_contents,
        manifest.profile,
        &mut execute,
    )?;
    refresh_if_not_responding(
        &manifest.source,
        target,
        manifest.allow_existing_contents,
        force_io_refresh,
        manifest.profile,
        &mut execute,
    )
}

fn cleanup_sibling_recoveries(source: &str, target: &Path) -> Result<(), String> {
    for entry in fs::read_dir(ROOT).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_dir()
        {
            continue;
        }
        let manifest_path = entry.path().join("manifest.json");
        let manifest: Manifest = match fs::read(&manifest_path) {
            Ok(raw) => serde_json::from_slice(&raw).map_err(|error| error.to_string())?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.to_string()),
        };
        if manifest.source != source || manifest.target == target {
            continue;
        }
        let sibling_dir = entry.path();
        let sibling_guard = lock(&sibling_dir)?;
        unload(&manifest.target)?;
        let target_text = manifest.target.to_string_lossy();
        let _ = bounded("/sbin/umount", &["-f", target_text.as_ref()]);
        drop(sibling_guard);
        remove_recovery_files(&manifest.target)?;
    }
    Ok(())
}

fn remove_recovery_files(target: &Path) -> Result<(), String> {
    let dir = directory(target);
    for path in [
        plist_path(target),
        legacy_plist_path(target),
        dir.join("manifest.json"),
        dir.join("status.json"),
        dir.join("version"),
        dir.join("version.next"),
        dir.join("macluster"),
        dir.join("lock"),
    ] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    match fs::remove_dir(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

fn next_delay(failures: u32) -> u64 {
    15u64.saturating_mul(1u64 << failures.saturating_sub(1).min(2))
}

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("NFS recovery setup requires administrator authorization".into());
    }
    let action = args.first().map(String::as_str).unwrap_or("");
    if action == "ensure-route" {
        if args.len() != 2 {
            return Err("invalid internal NFS route reconciliation arguments".into());
        }
        return ensure_source_storage_route(&args[1]);
    }
    let target = match (action, args.len()) {
        ("recover", 2) => Path::new(&args[1]),
        ("install", 5 | 6 | 7) | ("refresh", 5 | 6 | 7) | ("remove", 4) => Path::new(&args[2]),
        _ => return Err("invalid internal NFS recovery arguments".into()),
    };
    valid_target(target)?;
    secure_dir(Path::new(ROOT))?;
    let dir = directory(target);
    secure_dir(&dir)?;
    let _guard = lock(&dir)?;
    let manifest_path = dir.join("manifest.json");
    match action {
        "install" => {
            let allow_existing_contents = match args.get(5).map(String::as_str) {
                None | Some("strict") => false,
                Some("overlay" | "--overlay-existing") => true,
                _ => return Err("invalid NFS recovery overlay option".into()),
            };
            let profile = args
                .get(6)
                .map(|value| parse_profile_arg(value))
                .transpose()?
                .unwrap_or_default();
            let source = &args[1];
            let uuid = Id128::parse(&args[3])
                .map_err(|error| format!("invalid NFS recovery share UUID: {error}"))?
                .to_string();
            cleanup_sibling_recoveries(source, target)?;
            ensure_source_storage_route(source)?;
            let mounts = mount_table()?;
            if !expected(source, target, &mounts)? {
                return Err("cannot authorize recovery before the NFS mount is verified".into());
            }
            let execution_uid = args[4]
                .parse::<u32>()
                .map_err(|_| "invalid NFS recovery execution UID".to_owned())?;
            refresh_if_not_responding(
                source,
                target,
                allow_existing_contents,
                false,
                profile,
                &mut |program, args| bounded(program, args),
            )?;
            if manifest_path.exists() {
                let old: Manifest =
                    serde_json::from_slice(&fs::read(&manifest_path).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                install_manifest_allows_update(&old, source, target, &mounts)?;
            }
            unload(target)?;
            write_json(
                &manifest_path,
                &Manifest {
                    source: source.clone(),
                    target: target.to_owned(),
                    uuid,
                    execution_uid,
                    allow_existing_contents,
                    profile,
                },
            )?;
            write_json(&dir.join("status.json"), &Status::default())?;
            write_launch_daemon(target)?;
            write_version(target)
        }
        "refresh" => {
            let allow_existing_contents = match args.get(5).map(String::as_str) {
                None | Some("strict") => false,
                Some("overlay" | "--overlay-existing") => true,
                _ => return Err("invalid NFS recovery overlay option".into()),
            };
            let profile = args
                .get(6)
                .map(|value| parse_profile_arg(value))
                .transpose()?
                .unwrap_or_default();
            let source = &args[1];
            let uuid = Id128::parse(&args[3])
                .map_err(|e| e.to_string())?
                .to_string();
            let execution_uid = args[4]
                .parse::<u32>()
                .map_err(|_| "invalid NFS recovery execution UID".to_owned())?;
            let old = match fs::read(&manifest_path) {
                Ok(raw) => Some(serde_json::from_slice(&raw).map_err(|e| e.to_string())?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.to_string()),
            };
            let manifest = refreshed_manifest(
                old,
                source,
                target,
                &uuid,
                execution_uid,
                allow_existing_contents,
                profile,
            )?;
            ensure_source_storage_route(&manifest.source)?;
            unload(target)?;
            write_json(&manifest_path, &manifest)?;
            if !dir.join("status.json").exists() {
                write_json(&dir.join("status.json"), &Status::default())?;
            }
            let refresh_result = recover_mount_with_io_upgrade(
                &manifest,
                true,
                &mut |program: &str, args: &[&str]| bounded(program, args),
            );
            let daemon_result = write_launch_daemon(target);
            refresh_result?;
            daemon_result?;
            write_version(target)
        }
        "remove" => {
            if manifest_path.exists() {
                let manifest: Manifest =
                    serde_json::from_slice(&fs::read(&manifest_path).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                if manifest.source != args[1]
                    || manifest.uuid != args[3]
                    || manifest.target != target
                {
                    return Err("NFS recovery identity changed; refusing cleanup".into());
                }
            }
            unload(target)?;
            remove_recovery_files(target)
        }
        "recover" => {
            // A removed manifest fences queued/late invocations after reset.
            let manifest: Manifest = match fs::read(&manifest_path) {
                Ok(raw) => serde_json::from_slice(&raw).map_err(|e| e.to_string())?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.to_string()),
            };
            if manifest.target != target {
                return Err("NFS recovery target mismatch".into());
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut status: Status = fs::read(dir.join("status.json"))
                .ok()
                .and_then(|s| serde_json::from_slice(&s).ok())
                .unwrap_or_default();
            if now < status.retry_after {
                return Ok(());
            }
            let result = ensure_source_storage_route(&manifest.source).and_then(|()| {
                recover_mount(&manifest, |program, args| {
                    if matches!(program, "/bin/cat" | "/usr/bin/stat") {
                        bounded_as_user(program, args, manifest.execution_uid)
                    } else {
                        bounded(program, args)
                    }
                })
            });
            match &result {
                Ok(MountRefresh::IoUpgradeDeferred) => {
                    record_deferred_io_upgrade(&mut status, now);
                    write_json(&dir.join("status.json"), &status)?;
                    return Ok(());
                }
                Ok(_) => {
                    if status.failures == 0 {
                        return Ok(());
                    }
                    status = Status::default()
                }
                Err(e) => {
                    status.failures = status.failures.saturating_add(1);
                    status.retry_after = now + next_delay(status.failures);
                    status.error = Some(e.clone())
                }
            }
            write_json(&dir.join("status.json"), &status)?;
            result.map(|_| ())
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_route_reconciliation_only_targets_ipv4_nfs_sources() {
        assert_eq!(
            nfs_source_ipv4_host("192.0.2.5:/srv/macluster-storage"),
            Some("192.0.2.5")
        );
        assert_eq!(
            nfs_source_ipv4_host("nas-192-0-2-5:/srv/macluster-storage"),
            None
        );
        assert_eq!(nfs_source_ipv4_host("[2001:db8::5]:/data"), None);
        assert_eq!(nfs_source_ipv4_host("192.0.2.5:"), None);
    }

    #[test]
    fn managed_nfs_mounts_use_stable_io_options_after_a_network_change() {
        let options = NFS_MOUNT_OPTIONS.split(',').collect::<Vec<_>>();

        assert!(options.contains(&"soft"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"locallocks"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"intr"), "{NFS_MOUNT_OPTIONS}");
        assert!(!options.contains(&"noatime"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"timeo=100"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"retrans=5"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"rsize=65536"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"wsize=65536"), "{NFS_MOUNT_OPTIONS}");
        assert!(options.contains(&"readahead=32"), "{NFS_MOUNT_OPTIONS}");

        assert_eq!(NFS_TOOLCHAIN_MOUNT_OPTIONS, NFS_MOUNT_OPTIONS);
    }

    #[test]
    fn toolchain_profile_reverts_extended_attr_cache_and_hard_mounts() {
        let target = Path::new("/opt/homebrew");
        let mount_output = |parameters: &str| {
            format!(
                "{} from 192.0.2.1:/opt/homebrew\n  -- Current mount parameters:\n     {parameters}\n  Status flags: 0x0\n",
                target.display()
            )
        };

        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32,acregmin=60,acregmax=300,acdirmin=60,acdirmax=300"
            ),
            target,
            NfsMountProfile::Toolchain,
        ));
        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,hard,locallocks,intr,timeo=100,retrans=10,rsize=65536,wsize=65536,readahead=32,acregmin=5,acregmax=60,acdirmin=5,acdirmax=60"
            ),
            target,
            NfsMountProfile::Toolchain,
        ));
        assert!(!nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32,acregmin=5,acregmax=60,acdirmin=5,acdirmax=60"
            ),
            target,
            NfsMountProfile::Toolchain,
        ));
    }

    #[test]
    fn undersized_readahead_is_refreshed_without_changing_the_read_block_size() {
        let target = Path::new("/Volumes/wdisk");
        let mount_output = |parameters: &str| {
            format!(
                "{} from 192.0.2.1:/data\n  -- Current mount parameters:\n     {parameters}\n  Status flags: 0x0\n",
                target.display()
            )
        };

        assert!(!nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32"
            ),
            target,
            NfsMountProfile::LowLatency,
        ));
        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=1048576,wsize=65536,readahead=8"
            ),
            target,
            NfsMountProfile::LowLatency,
        ));
        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=128"
            ),
            target,
            NfsMountProfile::LowLatency,
        ));
    }

    #[test]
    fn bulk_profile_requires_hard_retries_and_bounds_the_request_window() {
        let target = Path::new("/Volumes/wdisk");
        let mount_output = |parameters: &str| {
            format!(
                "{} from 192.0.2.5:/data\n  -- Current mount parameters:\n     {parameters}\n  Status flags: 0x0\n",
                target.display()
            )
        };

        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32"
            ),
            target,
            NfsMountProfile::Bulk,
        ));
        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=1048576,wsize=1048576,readahead=64"
            ),
            target,
            NfsMountProfile::Bulk,
        ));
        assert!(!nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,hard,locallocks,intr,timeo=100,retrans=10,rsize=262144,wsize=262144,readahead=32"
            ),
            target,
            NfsMountProfile::Bulk,
        ));
        assert!(!nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,hard,locallocks,intr,timeo=100,readahead=32,rsize=65536,wsize=65536"
            ),
            target,
            NfsMountProfile::Bulk,
        ));
        assert!(nfs_mount_needs_io_upgrade(
            &mount_output(
                "vers=3,tcp,hard,locallocks,intr,timeo=100,retrans=10,rsize=1048576,wsize=1048576,readahead=32"
            ),
            target,
            NfsMountProfile::Bulk,
        ));
    }

    #[test]
    fn stale_recovery_version_is_only_reported_for_an_active_configured_mount() {
        let root = std::env::temp_dir().join(format!("nfs-version-probe-{}", Id128::random()));
        let target = PathBuf::from("/Users/operator/tools");
        let source = "192.0.2.1:/tools".to_owned();
        let directory = directory_at(&root, &target);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("version"), "nfs-recovery-old\n").unwrap();

        assert_eq!(
            active_installations_current_at(&root, &[(source.clone(), target.clone())], &[]),
            Some(true),
            "a stale helper for an unmounted share must not trigger recurring updates"
        );
        assert_eq!(
            active_installations_current_at(
                &root,
                &[(source.clone(), target.clone())],
                &[(source.clone(), target.to_string_lossy().into_owned())],
            ),
            Some(false),
            "an active share with a stale helper must trigger the normal Agent update workflow"
        );

        fs::write(directory.join("version"), format!("{}\n", helper_version())).unwrap();
        assert_eq!(
            active_installations_current_at(
                &root,
                &[(source.clone(), target.clone())],
                &[(source.clone(), target.to_string_lossy().into_owned())],
            ),
            Some(true)
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_stalled_network_marker_read_returns_a_path_specific_timeout() {
        use std::os::unix::process::ExitStatusExt;

        let target = Path::new("/Users/operator/.cargo");
        let error = read_share_marker_with(target, |program, _args| {
            if program == "/usr/bin/stat" {
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: b"Regular File\n".to_vec(),
                    stderr: Vec::new(),
                })
            } else {
                Err("node transport timed out".into())
            }
        })
        .expect_err("a blocked NFS marker read must fail within its command timeout");

        assert!(error.contains("/Users/operator/.cargo/.macluster-share-id"));
        assert!(error.contains("node transport timed out"));
    }

    #[test]
    fn an_interrupted_marker_read_points_to_the_interactive_repair_command() {
        use std::os::unix::process::ExitStatusExt;

        let target = Path::new("/Users/operator/.cargo");
        let error = read_share_marker_with(target, |program, _args| {
            if program == "/usr/bin/stat" {
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: b"Regular File\n".to_vec(),
                    stderr: Vec::new(),
                })
            } else {
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(1),
                    stdout: Vec::new(),
                    stderr: b"cat: marker: Interrupted system call\n".to_vec(),
                })
            }
        })
        .expect_err("EINTR must be actionable");

        assert!(error.contains("Interrupted system call"), "{error}");
        assert!(error.contains("mnode --repair-nfs NODE_ID"), "{error}");
    }

    #[test]
    fn retry_can_refresh_recovery_uuid_only_for_the_same_nfs_endpoint() {
        let old = Manifest {
            source: "192.0.2.1:/Users/operator/.cargo".into(),
            target: PathBuf::from("/Users/operator/.cargo"),
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            execution_uid: 501,
            allow_existing_contents: true,
            profile: NfsMountProfile::LowLatency,
        };
        assert!(
            install_manifest_matches_endpoint(
                &old,
                "192.0.2.1:/Users/operator/.cargo",
                Path::new("/Users/operator/.cargo")
            )
            .is_ok()
        );
        assert!(
            install_manifest_matches_endpoint(
                &old,
                "192.0.2.2:/Users/operator/.cargo",
                Path::new("/Users/operator/.cargo")
            )
            .is_err()
        );
        assert!(
            install_manifest_matches_endpoint(
                &old,
                "192.0.2.1:/Users/operator/.cargo",
                Path::new("/Users/other/.cargo")
            )
            .is_err()
        );
    }

    #[test]
    fn install_replaces_stale_unmounted_previous_cluster_manifest_for_verified_mount() {
        let old = Manifest {
            source: "192.168.2.10:/opt/homebrew".into(),
            target: PathBuf::from("/opt/homebrew"),
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            execution_uid: 501,
            allow_existing_contents: true,
            profile: NfsMountProfile::LowLatency,
        };
        let new_mount_table = "192.168.6.10:/opt/homebrew on /opt/homebrew (nfs)\n";
        assert!(
            install_manifest_allows_update(
                &old,
                "192.168.6.10:/opt/homebrew",
                Path::new("/opt/homebrew"),
                new_mount_table,
            )
            .is_ok()
        );

        let old_still_mounted = "192.168.2.10:/opt/homebrew on /opt/homebrew (nfs)\n";
        assert!(
            install_manifest_allows_update(
                &old,
                "192.168.6.10:/opt/homebrew",
                Path::new("/opt/homebrew"),
                old_still_mounted,
            )
            .is_err()
        );

        assert!(
            install_manifest_allows_update(
                &old,
                "192.168.6.10:/opt/homebrew",
                Path::new("/Users/other/.cargo"),
                new_mount_table,
            )
            .is_err()
        );
    }

    #[test]
    fn share_marker_reader_checks_the_file_as_the_configured_user() {
        let uid = unsafe { libc::geteuid() as u32 };
        if uid == 0 {
            return;
        }
        let target = std::env::temp_dir().join(format!("nfs-marker-reader-{}", Id128::random()));
        fs::create_dir_all(&target).unwrap();
        let uuid = "00000000-0000-4000-8000-000000000001";
        fs::write(target.join(".macluster-share-id"), format!("{uuid}\n")).unwrap();

        assert_eq!(
            read_share_marker(&target, uid).unwrap().as_deref(),
            Some(uuid)
        );
        fs::remove_file(target.join(".macluster-share-id")).unwrap();
        assert_eq!(read_share_marker(&target, uid).unwrap(), None);
        fs::remove_dir_all(target).unwrap();
    }

    #[test]
    fn current_version_does_not_mask_missing_installation_files_or_service() {
        let dir = std::env::temp_dir().join(format!("nfs-install-check-{}", Id128::random()));
        fs::create_dir_all(&dir).unwrap();
        let plist = dir.join("service.plist");
        let launchctl = dir.join("launchctl");
        let helper = dir.join("helper");
        use std::os::unix::fs::PermissionsExt;
        fs::write(&launchctl, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&launchctl, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&helper, "installed").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        let files = [dir.join("manifest.json"), plist.clone()];
        for file in &files {
            fs::write(file, "installed").unwrap();
        }
        fs::write(dir.join("version"), helper_version()).unwrap();
        let script = installation_check_script(&dir, &plist, "test.service", &launchctl)
            .replace(DEPLOYED_HELPER, &helper.to_string_lossy());
        let check = || {
            Command::new("/bin/sh")
                .args(["-c", &script])
                .status()
                .unwrap()
                .success()
        };
        assert!(check());
        for file in &files {
            fs::remove_file(file).unwrap();
            assert!(!check(), "missing {} must require repair", file.display());
            fs::write(file, "installed").unwrap();
        }
        fs::write(&launchctl, "#!/bin/sh\nexit 1\n").unwrap();
        assert!(!check(), "an unloaded service must require repair");
        fs::write(&launchctl, "#!/bin/sh\nexit 0\n").unwrap();
        fs::write(dir.join("version"), "old-service-version").unwrap();
        assert!(!check());
        fs::remove_file(&helper).unwrap();
        assert!(!check(), "missing unified helper must require repair");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn helper_version_is_independent_of_agent_build_and_source_text() {
        let target = Path::new("/Users/Shared/tools");
        let marker = version_marker_path(target);
        assert_eq!(marker, directory(target).join("version"));
        let version = helper_version();
        let prefix = format!("{SERVICE_VERSION}-p");
        assert!(version.starts_with(&prefix));
        assert_eq!(version.len(), prefix.len() + 12);
        assert_eq!(
            helper_version_for_policy("soft", "hard,rsize=262144", "soft,acregmin=60"),
            helper_version_for_policy("soft", "hard,rsize=262144", "soft,acregmin=60")
        );
        assert_ne!(
            helper_version_for_policy("soft", "hard,rsize=262144", "soft,acregmin=60"),
            helper_version_for_policy("soft", "hard,rsize=1048576", "soft,acregmin=60")
        );
    }

    #[test]
    fn legacy_managed_mount_is_remounted_with_verified_io_parameters() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-options-upgrade-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = true;
        let mut parameters = "vers=3,tcp,rsize=8192,wsize=8192,readahead=16";
        let mut unmounts = 0;
        let mut mounts = 0;

        let outcome = recover_mount_with_io_upgrade(&manifest, true, |program, args| match program {
            "/sbin/mount" => Ok(if mounted {
                format!("{} on {} (nfs)\n", manifest.source, target.display())
            } else {
                String::new()
            }),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     {parameters}\n  Status flags: 0x0\n",
                target.display(),
                manifest.source
            )),
            "/usr/bin/lockf" => {
                if args.contains(&"/sbin/umount") {
                    assert!(!args.contains(&"-f"), "tuning must never force unmount");
                    unmounts += 1;
                    mounted = false;
                    Ok(String::new())
                } else {
                    let mount_nfs = args
                        .iter()
                        .position(|argument| *argument == "/sbin/mount_nfs")
                        .expect("upgrade must remount using mount_nfs");
                    assert_eq!(
                        &args[mount_nfs..mount_nfs + 3],
                        &[
                            "/sbin/mount_nfs",
                            "-o",
                            NFS_MOUNT_OPTIONS
                        ]
                    );
                    mounts += 1;
                    mounted = true;
                    parameters = "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32";
                    Ok(String::new())
                }
            }
            _ => panic!("unexpected command {program}"),
        })
        .unwrap();

        assert_eq!(outcome, MountRefresh::Refreshed);
        assert_eq!(
            unmounts, 1,
            "legacy options should trigger one safe unmount"
        );
        assert_eq!(
            mounts, 1,
            "legacy options should trigger one optimized remount"
        );
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn explicit_refresh_upgrades_a_hard_mount_to_bounded_retries() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-hard-mount-upgrade-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = true;
        let mut parameters = "vers=3,tcp,hard,intr,timeo=10,rsize=65536,wsize=65536,readahead=32";
        let mut unmounts = 0;

        let outcome =
            recover_mount_with_io_upgrade(&manifest, true, |program, args| match program {
                "/sbin/mount" => Ok(if mounted {
                    format!("{} on {} (nfs)\n", manifest.source, target.display())
                } else {
                    String::new()
                }),
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {}\n  -- Current mount parameters:\n     {parameters}\n  Status flags: 0x0\n",
                    target.display(),
                    manifest.source
                )),
                "/usr/bin/lockf" => {
                    if args.contains(&"/sbin/umount") {
                        unmounts += 1;
                        mounted = false;
                        Ok(String::new())
                    } else {
                        mounted = true;
                        parameters = "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32";
                        Ok(String::new())
                    }
                }
                _ => panic!("unexpected command {program}"),
            })
            .unwrap();

        assert_eq!(outcome, MountRefresh::Refreshed);
        assert_eq!(unmounts, 1);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn macos_negotiated_io_limits_do_not_trigger_repeated_remounts() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-options-negotiated-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let source = "192.0.2.1:/data";
        let manifest = Manifest {
            source: source.into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = true;
        let mut parameters = "vers=3,tcp,rsize=8192,wsize=8192,readahead=16";
        let mut unmounts = 0;
        let mut mounts = 0;
        let mut execute = |program: &str, args: &[&str]| {
            match program {
                "/sbin/mount" => Ok(if mounted {
                    format!("{} on {} (nfs)\n", manifest.source, target.display())
                } else {
                    String::new()
                }),
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {}\n  -- Current mount parameters:\n     {parameters}\n  Status flags: 0x0\n",
                    target.display(),
                    manifest.source
                )),
                "/usr/bin/lockf" if args.contains(&"/sbin/umount") => {
                    unmounts += 1;
                    mounted = false;
                    Ok(String::new())
                }
                "/usr/bin/lockf" if args.contains(&"/sbin/mount_nfs") => {
                    mounts += 1;
                    mounted = true;
                    // The macOS NFS client negotiates a lower effective block
                    // size than the 64 KiB value requested by macluster.
                    parameters = "vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=32768,wsize=32768,readahead=32";
                    Ok(String::new())
                }
                "/usr/bin/lockf" => panic!("unexpected lockf operation: {args:?}"),
                _ => panic!("unexpected command {program}"),
            }
        };

        let first = recover_mount_with_io_upgrade(&manifest, true, &mut execute).unwrap();
        let second = recover_mount_with_io_upgrade(&manifest, false, &mut execute).unwrap();
        drop(execute);

        assert_eq!(first, MountRefresh::Refreshed);
        assert_eq!(second, MountRefresh::NoChange);
        assert_eq!(unmounts, 1, "the legacy mount is upgraded only once");
        assert_eq!(mounts, 1, "the legacy mount is remounted only once");
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn busy_legacy_mount_is_left_intact_until_it_is_idle() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-options-busy-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut unmount_attempts = 0;
        let mut mount_attempts = 0;

        let outcome = recover_mount_with_io_upgrade(&manifest, true, |program, args| match program {
            "/sbin/mount" => Ok(format!(
                "{} on {} (nfs)\n",
                manifest.source,
                target.display()
            )),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     vers=3,tcp,rsize=8192,wsize=8192,readahead=16\n  Status flags: 0x0\n",
                target.display(),
                manifest.source
            )),
            "/usr/bin/lockf" => {
                if args.contains(&"/sbin/umount") {
                    assert!(!args.contains(&"-f"), "busy migration must not force unmount");
                    unmount_attempts += 1;
                    Err("umount: Resource busy".into())
                } else {
                    mount_attempts += 1;
                    Ok(String::new())
                }
            }
            _ => panic!("unexpected command {program}"),
        })
        .unwrap();

        assert_eq!(outcome, MountRefresh::IoUpgradeDeferred);
        assert_eq!(unmount_attempts, 1, "try one ordinary unmount");
        assert_eq!(mount_attempts, 0, "do not mount over an in-use filesystem");
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn helper_refresh_continues_when_another_recovery_holds_the_mount_lock() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-options-lock-held-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let source = "192.0.2.1:/data";
        let result = refresh_if_not_responding(
            source,
            &target,
            false,
            true,
            NfsMountProfile::LowLatency,
            &mut |program, _args| match program {
                "/sbin/mount" => Ok(format!("{source} on {} (nfs)\n", target.display())),
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {source}\n  -- Current mount parameters:\n     vers=3,tcp,rsize=8192,wsize=8192,readahead=16\n  Status flags: 0x0\n",
                    target.display()
                )),
                "/usr/bin/lockf" => Err(format!("lockf: {NFS_MOUNT_LOCK_PATH}: already locked")),
                _ => panic!("unexpected command {program}"),
            },
        );

        assert_eq!(
            result.unwrap(),
            MountRefresh::IoUpgradeDeferred,
            "a competing periodic recovery must defer only the I/O remount, not helper refresh"
        );
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn refresh_does_not_remount_a_mount_that_already_matches_its_policy() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-healthy-refresh-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let source = "192.0.2.5:/srv/data";

        let result = refresh_if_not_responding(
            source,
            &target,
            false,
            true,
            NfsMountProfile::Bulk,
            &mut |program, _args| match program {
                "/sbin/mount" => Ok(format!("{source} on {} (nfs)\n", target.display())),
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {source}\n  -- Current mount parameters:\n     vers=3,tcp,hard,locallocks,intr,timeo=100,retrans=10,rsize=262144,wsize=262144,readahead=32\n  Status flags: 0x0\n",
                    target.display()
                )),
                "/usr/bin/lockf" => {
                    panic!("a healthy matching mount must not be unmounted or remounted")
                }
                _ => panic!("unexpected command {program}"),
            },
        );

        assert_eq!(result.unwrap(), MountRefresh::NoChange);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn helper_install_does_not_block_on_a_busy_legacy_mount_upgrade() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-options-install-deferred-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let source = "192.0.2.1:/data";

        let result = refresh_if_not_responding(
            source,
            &target,
            false,
            false,
            NfsMountProfile::LowLatency,
            &mut |program, _args| match program {
                "/sbin/mount" => Ok(format!("{source} on {} (nfs)\n", target.display())),
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {source}\n  -- Current mount parameters:\n     vers=3,tcp,rsize=8192,wsize=8192,readahead=16\n  Status flags: 0x0\n",
                    target.display()
                )),
                "/usr/bin/lockf" => panic!("helper installation must not block on an I/O remount"),
                _ => panic!("unexpected command {program}"),
            },
        );

        assert_eq!(result.unwrap(), MountRefresh::IoUpgradeDeferred);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn periodic_recovery_does_not_unmount_a_healthy_legacy_mount_to_tune_io() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-periodic-no-tune-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let source = "192.0.2.1:/data";
        let manifest = Manifest {
            source: source.into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };

        let result = recover_mount(&manifest, |program, _args| match program {
            "/sbin/mount" => Ok(format!("{source} on {} (nfs)\n", target.display())),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {source}\n  -- Current mount parameters:\n     vers=3,tcp,rsize=8192,wsize=8192,readahead=16\n  Status flags: 0x0\n",
                target.display()
            )),
            "/usr/bin/lockf" => {
                panic!("periodic recovery must not unmount a healthy NFS mount to tune I/O")
            }
            _ => panic!("unexpected command {program}"),
        })
        .unwrap();

        assert_eq!(result, MountRefresh::IoUpgradeDeferred);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn deferred_nfs_io_upgrade_is_backed_off_for_five_minutes() {
        let mut status = Status::default();

        record_deferred_io_upgrade(&mut status, 1_000);

        assert_eq!(status.retry_after, 1_300);
        assert_eq!(status.failures, 1);
        assert!(status.error.as_deref().unwrap().contains("deferred"));
    }

    #[test]
    fn optimized_mount_is_not_recycled_by_periodic_recovery() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-options-current-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };

        recover_mount(&manifest, |program, _args| match program {
            "/sbin/mount" => Ok(format!(
                "{} on {} (nfs)\n",
                manifest.source,
                target.display()
            )),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     vers=3,tcp,soft,locallocks,intr,timeo=100,retrans=5,rsize=65536,wsize=65536,readahead=32\n  Status flags: 0x0\n",
                target.display(),
                manifest.source
            )),
            "/usr/bin/lockf" => panic!("a tuned mount must not be remounted"),
            _ => panic!("unexpected command {program}"),
        })
        .unwrap();

        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn new_nfs_mount_uses_managed_throughput_io_options() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-managed-options-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let source = "192.0.2.1:/data";
        let mut mounted = false;
        let mut execute = |program: &str, args: &[&str]| -> Result<String, String> {
            match program {
                "/sbin/mount" => Ok(if mounted {
                    format!("{source} on {} (nfs)\n", target.display())
                } else {
                    String::new()
                }),
                "/usr/bin/lockf" => {
                    let mount_nfs = args
                        .iter()
                        .position(|argument| *argument == "/sbin/mount_nfs")
                        .expect("lockf must invoke mount_nfs");
                    assert_eq!(
                        &args[mount_nfs..mount_nfs + 3],
                        &["/sbin/mount_nfs", "-o", NFS_MOUNT_OPTIONS]
                    );
                    mounted = true;
                    Ok(String::new())
                }
                _ => panic!("unexpected command {program}"),
            }
        };

        ensure_mount(
            source,
            &target,
            false,
            NfsMountProfile::LowLatency,
            &mut execute,
        )
        .unwrap();
        drop(execute);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn refresh_script_uses_the_unified_privileged_helper() {
        let script = refresh_script(
            "192.0.2.1:/tools",
            Path::new("/Users/Shared/tools"),
            "00000000-0000-4000-8000-000000000001",
            Some(501),
            true,
            NfsMountProfile::LowLatency,
        );
        assert!(script.contains(concat!(
            "/Library/PrivilegedHelperTools/org.macluster.macluster",
            "' internal nfs-recovery refresh"
        )));
        assert!(script.contains("internal nfs-recovery refresh"));
        assert!(script.contains(" overlay 'low-latency'"));
        assert!(script.contains("00000000-0000-4000-8000-000000000001"));
        assert!(!script.contains("macluster.next"));
        let syntax = std::process::Command::new("/bin/sh")
            .args(["-n", "-c", &script])
            .output()
            .unwrap();
        assert!(
            syntax.status.success(),
            "{}",
            String::from_utf8_lossy(&syntax.stderr)
        );
    }

    #[test]
    fn install_script_passes_the_source_validated_uuid_to_recovery() {
        let script = install_script(
            "192.0.2.1:/tools",
            Path::new("/Users/Shared/tools"),
            "00000000-0000-4000-8000-000000000001",
            Some(501),
            false,
            NfsMountProfile::LowLatency,
        );

        assert!(script.contains(
            "internal nfs-recovery install '192.0.2.1:/tools' '/Users/Shared/tools' '00000000-0000-4000-8000-000000000001' 501"
        ));
        assert!(script.contains("501 strict 'low-latency'"));
        assert!(script.contains("/bin/rm -f"));
        assert!(script.contains("/macluster.next"));
        assert!(!script.contains("/bin/cat"));
        let syntax = Command::new("/bin/sh")
            .args(["-n", "-c", &script])
            .output()
            .unwrap();
        assert!(
            syntax.status.success(),
            "{}",
            String::from_utf8_lossy(&syntax.stderr)
        );
    }

    #[test]
    fn refresh_replaces_a_previous_cluster_manifest_for_the_same_target() {
        let target = Path::new("/Users/Shared/tools");
        let old = Manifest {
            source: "192.0.2.1:/tools".into(),
            target: target.into(),
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let refreshed = refreshed_manifest(
            Some(old.clone()),
            "192.0.2.3:/tools",
            target,
            "00000000-0000-4000-8000-000000000001",
            501,
            false,
            NfsMountProfile::LowLatency,
        )
        .unwrap();
        assert_eq!(refreshed.source, "192.0.2.3:/tools");
        let replaced = refreshed_manifest(
            Some(old.clone()),
            "192.0.2.1:/tools",
            target,
            "00000000-0000-4000-8000-000000000002",
            501,
            false,
            NfsMountProfile::LowLatency,
        )
        .unwrap();
        assert_eq!(replaced.uuid, "00000000-0000-4000-8000-000000000002");
        let moved = refreshed_manifest(
            Some(old.clone()),
            "192.0.2.9:/tools",
            target,
            "00000000-0000-4000-8000-000000000002",
            501,
            false,
            NfsMountProfile::LowLatency,
        )
        .unwrap();
        assert_eq!(moved.source, "192.0.2.9:/tools");
        assert!(
            refreshed_manifest(
                Some(old),
                "192.0.2.9:/tools",
                Path::new("/Users/Shared/other"),
                "00000000-0000-4000-8000-000000000002",
                501,
                false,
                NfsMountProfile::LowLatency,
            )
            .is_err()
        );
    }

    #[test]
    fn removal_lock_wait_covers_one_full_recovery_attempt() {
        const MAX_RECOVERY_CHILD_COMMANDS: u32 = 5;
        assert!(
            LOCK_WAIT_TIMEOUT >= COMMAND_TIMEOUT * MAX_RECOVERY_CHILD_COMMANDS,
            "removal can time out while a bounded recovery attempt still holds the lock"
        );
    }

    #[test]
    fn rejects_foreign_mounts_and_accepts_repairable_duplicate_exports() {
        let target = Path::new("/Volumes/test");
        assert_eq!(
            expected(
                "192.0.2.1:/data",
                target,
                "192.0.2.1:/data on /Volumes/test (nfs, nodev)\n"
            )
            .unwrap(),
            true
        );
        assert!(!expected("192.0.2.1:/data", target, "").unwrap());
        assert!(
            expected(
                "192.0.2.1:/data",
                target,
                "192.0.2.2:/other on /Volumes/test (nfs)\n"
            )
            .is_err()
        );
        assert!(
            expected(
                "192.0.2.1:/data",
                target,
                "192.0.2.1:/data on /Volumes/test (nfs)\n192.0.2.1:/data on /Volumes/test (nfs)\n"
            )
            .unwrap()
        );
    }
    #[test]
    fn launchd_arguments_are_escaped_and_target_scoped() {
        let a = Path::new("/Volumes/a & b");
        let b = Path::new("/Volumes/b");
        assert_ne!(label(a), label(b));
        assert!(
            label(a).len() <= 63,
            "launchd rejects the generated label with Bootstrap I/O error: {}",
            label(a)
        );
        assert!(plist(a).contains("a &amp; b"));
        assert!(plist(a).contains("<key>RunAtLoad</key><true/>"));
        assert!(plist(a).contains("<key>StartInterval</key>"));
    }
    #[test]
    fn recovery_never_covers_local_data_or_symlinks() {
        let dir = std::env::temp_dir().join(format!("nfs-recovery-{}", Id128::random()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("keep"), b"data").unwrap();
        assert!(safe_mount_target(&dir, false).is_err());
        assert_eq!(fs::read(dir.join("keep")).unwrap(), b"data");
        let link = dir.with_extension("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(safe_mount_target(&link, true).is_err());
        fs::remove_file(link).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn explicitly_authorized_overlay_recovery_preserves_local_files() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-overlay-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        fs::write(target.join("local-brew"), b"keep").unwrap();
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "source": "192.0.2.1:/opt/homebrew",
            "target": target,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "execution_uid": 501,
            "allow_existing_contents": true
        }))
        .unwrap();
        let mut mounted = false;
        let result = recover_mount(&manifest, |program, _args| match program {
            "/sbin/mount" => Ok(if mounted {
                format!(
                    "{} on {} (nfs)\n",
                    manifest.source,
                    manifest.target.display()
                )
            } else {
                String::new()
            }),
            "/usr/bin/lockf" => {
                mounted = true;
                Ok(String::new())
            }
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x0\n",
                manifest.target.display(),
                manifest.source
            )),
            "/usr/bin/stat" => Ok("Regular File".into()),
            "/bin/cat" => Ok(manifest.uuid.clone()),
            _ => panic!("unexpected command {program}"),
        });

        assert!(result.is_ok(), "overlay recovery failed: {result:?}");
        assert_eq!(fs::read(target.join("local-brew")).unwrap(), b"keep");
        fs::remove_file(target.join("local-brew")).unwrap();
        fs::remove_dir(target).unwrap();
    }
    #[test]
    fn retry_after_network_failure_restores_once_and_checks_mount_health() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-retry-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = false;
        let mut network_ready = false;
        let mut attempts = 0;
        let mut command = |program: &str, _args: &[&str]| -> Result<String, String> {
            match program {
                "/sbin/mount" => Ok(if mounted {
                    format!("{} on {} (nfs)\n", manifest.source, target.display())
                } else {
                    String::new()
                }),
                "/usr/bin/lockf" => {
                    attempts += 1;
                    if !network_ready {
                        return Err("network unavailable".into());
                    }
                    mounted = true;
                    Ok(String::new())
                }
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x0\n",
                    target.display(),
                    manifest.source
                )),
                "/usr/bin/stat" => Ok("Regular File".into()),
                "/bin/cat" => Ok(manifest.uuid.clone()),
                _ => panic!("unexpected command"),
            }
        };
        assert!(recover_mount(&manifest, &mut command).is_err());
        drop(command);
        network_ready = true;
        let mut command = |program: &str, _args: &[&str]| -> Result<String, String> {
            match program {
                "/sbin/mount" => Ok(if mounted {
                    format!("{} on {} (nfs)\n", manifest.source, target.display())
                } else {
                    String::new()
                }),
                "/usr/bin/lockf" => {
                    attempts += 1;
                    assert!(network_ready);
                    mounted = true;
                    Ok(String::new())
                }
                "/usr/bin/nfsstat" => Ok(format!(
                    "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x0\n",
                    target.display(),
                    manifest.source
                )),
                "/usr/bin/stat" => Ok("Regular File".into()),
                "/bin/cat" => Ok(manifest.uuid.clone()),
                _ => panic!("unexpected command"),
            }
        };
        recover_mount(&manifest, &mut command).unwrap();
        recover_mount(&manifest, &mut command).unwrap();
        drop(command);
        assert_eq!(attempts, 2);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn busy_empty_mountpoint_is_recreated_and_mount_is_retried_once() {
        use std::os::unix::fs::MetadataExt;

        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-busy-mountpoint-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let original_metadata = fs::metadata(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: unsafe { libc::geteuid() as u32 },
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = false;
        let mut mount_attempts = 0;
        let result = recover_mount(&manifest, |program, _args| match program {
            "/sbin/mount" => Ok(if mounted {
                format!("{} on {} (nfs)\n", manifest.source, target.display())
            } else {
                String::new()
            }),
            "/usr/bin/lockf" => {
                mount_attempts += 1;
                if mount_attempts == 1 {
                    Err("mount_nfs: Resource busy".into())
                } else {
                    mounted = true;
                    Ok(String::new())
                }
            }
            "/usr/sbin/lsof" => Ok(String::new()),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x0\n",
                target.display(),
                manifest.source
            )),
            _ => panic!("unexpected command {program}"),
        });

        assert!(
            result.is_ok(),
            "busy mountpoint recovery failed: {result:?}"
        );
        assert_eq!(mount_attempts, 2, "recovery must retry exactly once");
        let recreated_metadata = fs::metadata(&target).unwrap();
        assert_ne!(
            recreated_metadata.ino(),
            original_metadata.ino(),
            "the stale empty mountpoint directory must be replaced"
        );
        assert_eq!(recreated_metadata.uid(), original_metadata.uid());
        assert_eq!(recreated_metadata.gid(), original_metadata.gid());
        assert_eq!(
            recreated_metadata.mode() & 0o7777,
            original_metadata.mode() & 0o7777
        );
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn busy_mountpoint_with_local_files_is_preserved_without_retry() {
        use std::os::unix::fs::MetadataExt;

        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-busy-data-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let local_file = target.join("keep.txt");
        fs::write(&local_file, b"user data").unwrap();
        let original_inode = fs::metadata(&target).unwrap().ino();
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: unsafe { libc::geteuid() as u32 },
            allow_existing_contents: true,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mount_attempts = 0;
        let error = ensure_mount(
            &manifest.source,
            &target,
            true,
            NfsMountProfile::LowLatency,
            &mut |program, _args| match program {
                "/sbin/mount" => Ok(String::new()),
                "/usr/bin/lockf" => {
                    mount_attempts += 1;
                    Err("mount_nfs: Resource busy".into())
                }
                "/usr/sbin/lsof" => Ok(String::new()),
                _ => panic!("unexpected command {program}"),
            },
        )
        .expect_err("recovery must not replace a mountpoint containing local files");

        assert!(error.contains("contains local files"), "{error}");
        assert_eq!(mount_attempts, 1);
        assert_eq!(fs::read(&local_file).unwrap(), b"user data");
        assert_eq!(fs::metadata(&target).unwrap().ino(), original_inode);
        fs::remove_dir_all(target).unwrap();
    }

    #[test]
    fn busy_mountpoint_used_by_a_process_is_not_recreated() {
        use std::os::unix::fs::MetadataExt;

        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-busy-process-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let original_inode = fs::metadata(&target).unwrap().ino();
        let source = "192.0.2.1:/data";
        let mut mount_attempts = 0;
        let error = ensure_mount(
            source,
            &target,
            false,
            NfsMountProfile::LowLatency,
            &mut |program, _args| match program {
                "/sbin/mount" => Ok(String::new()),
                "/usr/bin/lockf" => {
                    mount_attempts += 1;
                    Err("mount_nfs: Resource busy".into())
                }
                "/usr/sbin/lsof" => Ok("worker 123 user cwd DIR 1,1 64 2 /target\n".into()),
                _ => panic!("unexpected command {program}"),
            },
        )
        .expect_err("recovery must not replace a mountpoint held open by a process");

        assert!(error.contains("in use"), "{error}");
        assert_eq!(mount_attempts, 1);
        assert_eq!(fs::metadata(&target).unwrap().ino(), original_inode);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn busy_mountpoint_that_becomes_a_foreign_mount_is_preserved() {
        use std::os::unix::fs::MetadataExt;

        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-busy-foreign-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let original_inode = fs::metadata(&target).unwrap().ino();
        let source = "192.0.2.1:/expected";
        let mut mount_checks = 0;
        let mut mount_attempts = 0;
        let mut lsof_called = false;
        let error = ensure_mount(
            source,
            &target,
            false,
            NfsMountProfile::LowLatency,
            &mut |program, _args| match program {
                "/sbin/mount" => {
                    mount_checks += 1;
                    Ok(if mount_checks == 1 {
                        String::new()
                    } else {
                        format!("192.0.2.9:/foreign on {} (nfs)\n", target.display())
                    })
                }
                "/usr/bin/lockf" => {
                    mount_attempts += 1;
                    Err("mount_nfs: Resource busy".into())
                }
                "/usr/sbin/lsof" => {
                    lsof_called = true;
                    Ok(String::new())
                }
                _ => panic!("unexpected command {program}"),
            },
        )
        .expect_err("a foreign mount must be treated as a conflict");

        assert!(error.contains("mount conflict"), "{error}");
        assert_eq!(mount_attempts, 1);
        assert!(!lsof_called);
        assert_eq!(fs::metadata(&target).unwrap().ino(), original_inode);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn nfsstat_unresponsive_status_matches_the_requested_mount_only() {
        let output = concat!(
            "/Users/Shared/macluster from 192.0.2.1:/Users/Shared/macluster\n",
            "  -- Current mount parameters:\n",
            "     Status flags: 0x2,not responding\n\n",
            "/Users/operator/mamba from 192.0.2.1:/Users/operator/mamba\n",
            "  -- Current mount parameters:\n",
            "     Status flags: 0x0\n"
        );

        assert!(nfs_mount_is_not_responding(
            output,
            Path::new("/Users/Shared/macluster")
        ));
        assert!(!nfs_mount_is_not_responding(
            output,
            Path::new("/Users/operator/mamba")
        ));
        assert!(!nfs_mount_is_not_responding(
            output,
            Path::new("/Users/Shared")
        ));
    }

    #[test]
    fn recovery_forces_an_exact_unresponsive_mount_to_remount() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-unresponsive-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        fs::write(target.join("local-data"), b"preserve me").unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/opt/homebrew".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: true,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = true;
        let mut unmounts = 0;
        let mut mount_attempts = 0;
        let result = recover_mount(&manifest, |program, args| match program {
            "/sbin/mount" => Ok(if mounted {
                format!(
                    "{} on {} (nfs)\n",
                    manifest.source,
                    manifest.target.display()
                )
            } else {
                String::new()
            }),
            "/usr/bin/nfsstat" => Ok(if mounted && unmounts == 0 {
                format!(
                    "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x2,not responding\n",
                    manifest.target.display(),
                    manifest.source
                )
            } else {
                format!(
                    "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x0\n",
                    manifest.target.display(),
                    manifest.source
                )
            }),
            "/sbin/umount" => {
                assert_eq!(args.first(), Some(&"-f"));
                assert_eq!(
                    args.get(1),
                    Some(&manifest.target.to_string_lossy().as_ref())
                );
                unmounts += 1;
                mounted = false;
                Ok(String::new())
            }
            "/usr/bin/lockf" => {
                mount_attempts += 1;
                mounted = true;
                Ok(String::new())
            }
            "/usr/bin/stat" => Ok("Regular File".into()),
            "/bin/cat" => Ok(manifest.uuid.clone()),
            _ => panic!("unexpected command {program}"),
        });

        assert!(result.is_ok(), "recovery failed: {result:?}");
        assert_eq!(unmounts, 1);
        assert_eq!(mount_attempts, 1);
        assert_eq!(fs::read(target.join("local-data")).unwrap(), b"preserve me");
        fs::remove_file(target.join("local-data")).unwrap();
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn bulk_hard_mount_is_not_force_recycled_during_a_transient_disconnect() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-hard-unresponsive-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.5:/srv/storage".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::Bulk,
        };
        let result = recover_mount(&manifest, |program, _args| match program {
            "/sbin/mount" => Ok(format!(
                "{} on {} (nfs)\n",
                manifest.source,
                manifest.target.display()
            )),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     tcp,hard,intr,rsize=262144,wsize=262144,readahead=32\n  Status flags: 0x2,not responding\n",
                manifest.target.display(),
                manifest.source
            )),
            _ => panic!("transient hard-mount recovery must not run {program}"),
        });

        assert_eq!(result.unwrap(), MountRefresh::NoChange);
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn healthy_recovery_does_not_read_markers_or_recycle_the_mount() {
        let target = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nfs-marker-retry-{}", Id128::random()));
        fs::create_dir(&target).unwrap();
        let manifest = Manifest {
            source: "192.0.2.1:/opt/homebrew".into(),
            target: target.clone(),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: true,
            profile: NfsMountProfile::LowLatency,
        };
        let mut mounted = true;
        let mut unmounts = 0;
        let mut mount_attempts = 0;
        let mut marker_reads = 0;
        let result = recover_mount(&manifest, |program, _args| match program {
            "/sbin/mount" => Ok(if mounted {
                format!(
                    "{} on {} (nfs)\n",
                    manifest.source,
                    manifest.target.display()
                )
            } else {
                String::new()
            }),
            "/usr/bin/nfsstat" => Ok(format!(
                "{} from {}\n  -- Current mount parameters:\n     Status flags: 0x0\n",
                manifest.target.display(),
                manifest.source
            )),
            "/sbin/umount" => {
                unmounts += 1;
                mounted = false;
                Ok(String::new())
            }
            "/usr/bin/lockf" => {
                mount_attempts += 1;
                mounted = true;
                Ok(String::new())
            }
            "/usr/bin/stat" => Ok("Regular File".into()),
            "/bin/cat" => {
                marker_reads += 1;
                if marker_reads == 1 {
                    Err("Interrupted system call".into())
                } else {
                    Ok(manifest.uuid.clone())
                }
            }
            _ => panic!("unexpected command {program}"),
        });

        assert!(result.is_ok(), "recovery failed: {result:?}");
        assert_eq!(unmounts, 0, "a healthy mount must not be force-unmounted");
        assert_eq!(mount_attempts, 0, "a healthy mount must not be remounted");
        assert_eq!(marker_reads, 0, "LaunchDaemons must not read NFS files");
        fs::remove_dir(target).unwrap();
    }

    #[test]
    fn recovery_refuses_to_mount_over_an_unrelated_filesystem() {
        let manifest = Manifest {
            source: "192.0.2.1:/data".into(),
            target: PathBuf::from("/Volumes/example"),
            uuid: Id128::random().to_string(),
            execution_uid: 501,
            allow_existing_contents: false,
            profile: NfsMountProfile::LowLatency,
        };
        let mut calls = 0;
        let result = recover_mount(&manifest, |program, _| {
            calls += 1;
            assert_eq!(program, "/sbin/mount");
            Ok("/dev/disk9 on /Volumes/example (apfs, local)\n".into())
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn backoff_is_capped() {
        assert_eq!(
            [
                next_delay(1),
                next_delay(2),
                next_delay(3),
                next_delay(u32::MAX)
            ],
            [15, 30, 60, 60]
        );
    }
}
