//! Portable metric records and host-specific sampling.

use std::{
    collections::BTreeMap,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use macluster_protocol::types::{DiskCapacity, FanReading, MetricSnapshot};

pub fn sample_local() -> MetricSnapshot {
    macos::sample_local()
}

/// Collect readings that do not need a counter-delta window. mtop uses this
/// for its initial paint, then replaces it with a full-rate sample.
pub fn sample_local_fast() -> MetricSnapshot {
    macos::sample_local_fast()
}

/// Return capacity for the filesystem containing `path`. This includes network
/// mounts, which lets the controller inventory a NAS through mounted shares.
pub fn filesystem_capacity(path: &Path) -> Option<DiskCapacity> {
    #[cfg(target_vendor = "apple")]
    {
        macos::filesystem_capacity(path)
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = path;
        None
    }
}

pub fn sample_disk_capacities() -> (Option<DiskCapacity>, Vec<DiskCapacity>) {
    #[cfg(target_vendor = "apple")]
    {
        macos::disk_capacity_sample()
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        (None, Vec::new())
    }
}

/// Return the NFS source and mount point pairs from the kernel mount table.
/// On macOS this uses `getfsstat(MNT_NOWAIT)`, so inspecting a disconnected
/// server never performs I/O against the mounted filesystem.
pub fn mounted_nfs_filesystems() -> Vec<(String, String)> {
    #[cfg(target_vendor = "apple")]
    {
        macos::mounted_nfs_filesystems()
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        Vec::new()
    }
}

pub fn unavailable(sampled_unix_ms: u64, reason: &str) -> MetricSnapshot {
    let mut errors = BTreeMap::new();
    errors.insert("sampler".into(), reason.into());
    MetricSnapshot {
        sampled_unix_ms,
        cpu_percent: None,
        cpu_max_percent: None,
        logical_cpu_percent: None,
        chip_label: None,
        memory_total_bytes: None,
        memory_used_bytes: None,
        memory_compressed_bytes: None,
        swap_used_bytes: None,
        disk_read_bytes_per_sec: None,
        disk_write_bytes_per_sec: None,
        nfs_read_bytes_per_sec: None,
        nfs_write_bytes_per_sec: None,
        network_rx_bytes_per_sec: None,
        network_tx_bytes_per_sec: None,
        power_watts: None,
        power_scope: None,
        cpu_temp_celsius: None,
        fan_speed_rpm: None,
        fan_readings: None,
        power_age_ms: None,
        system_disk_capacity: None,
        external_disk_capacities: Vec::new(),
        gpu_percent: None,
        gpu_source: None,
        gpu_age_ms: None,
        gpu_window_ms: None,
        stale: false,
        errors,
    }
}

fn average_fan_speed_rpm(readings: &[u32]) -> Option<f64> {
    let (total, count) = readings
        .iter()
        .copied()
        .filter(|rpm| *rpm <= 100_000)
        .fold((0.0, 0_u32), |(total, count), rpm| {
            (total + f64::from(rpm), count + 1)
        });
    (count > 0).then_some(total / f64::from(count))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(target_vendor = "apple")]
mod macos {
    use super::{DiskCapacity, FanReading, MetricSnapshot, Path, average_fan_speed_rpm, now_ms};
    use std::{
        collections::{BTreeMap, BTreeSet},
        ffi::CStr,
        io::{Read, Write},
        mem::MaybeUninit,
        os::unix::net::UnixStream,
        process::Command,
        ptr, thread,
        time::{Duration, Instant},
    };

    const POWER_SOCKET: &str = "/var/run/org.macluster.power.sock";
    const POWER_REQUEST_RETRY_DELAY: Duration = Duration::from_millis(25);

    #[derive(Clone, serde::Deserialize)]
    struct PowerSample {
        watts: Option<f64>,
        scope: Option<String>,
        available: bool,
        reason: Option<String>,
        #[serde(default)]
        age_ms: Option<u64>,
        #[serde(default)]
        gpu_percent: Option<f64>,
        #[serde(default)]
        gpu_source: Option<String>,
        #[serde(default)]
        gpu_age_ms: Option<u64>,
        #[serde(default)]
        gpu_window_ms: Option<u32>,
        #[serde(default)]
        gpu_reason: Option<String>,
        #[serde(default)]
        cpu_temp_celsius: Option<f64>,
        #[serde(default)]
        fan_readings: Option<Vec<FanReading>>,
        #[serde(default)]
        hardware_age_ms: Option<u64>,
    }

    #[derive(Debug)]
    struct PowerRequestError {
        message: String,
        retryable: bool,
    }

    impl PowerRequestError {
        fn from_io(stage: &str, error: std::io::Error) -> Self {
            let retryable = matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::InvalidInput
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            );
            let message = match (stage, error.kind()) {
                ("connect", std::io::ErrorKind::NotFound) => {
                    "power helper socket is missing; rerun mnode to install the power sampler"
                        .to_owned()
                }
                ("connect", std::io::ErrorKind::ConnectionRefused) => {
                    "power helper is not running; rerun mnode to restart the power sampler"
                        .to_owned()
                }
                _ => format!("power helper {stage} failed: {error}"),
            };
            Self { message, retryable }
        }
    }

    #[derive(Default)]
    struct PowerMetrics {
        watts: Option<f64>,
        scope: Option<String>,
        age_ms: Option<u64>,
        gpu_percent: Option<f64>,
        gpu_source: Option<String>,
        gpu_age_ms: Option<u64>,
        gpu_window_ms: Option<u32>,
        cpu_temp_celsius: Option<f64>,
        fan_readings: Option<Vec<FanReading>>,
        hardware_age_ms: Option<u64>,
    }

    #[derive(Default)]
    struct HardwareMetrics {
        cpu_temp_celsius: Option<f64>,
        fan_speed_rpm: Option<f64>,
        fan_readings: Option<Vec<FanReading>>,
        cpu_temp_error: Option<String>,
        gpu_percent: Option<f64>,
        gpu_window_ms: Option<u32>,
        gpu_error: Option<String>,
    }

    type MachPort = u32;
    type KernReturn = i32;
    const PROCESSOR_CPU_LOAD_INFO: i32 = 2;
    const CPU_STATES: usize = 4;
    const CPU_STATE_IDLE: usize = 2;

    unsafe extern "C" {
        fn mach_host_self() -> MachPort;
        static mach_task_self_: MachPort;
        fn host_processor_info(
            host: MachPort,
            flavor: i32,
            cpu_count: *mut u32,
            info: *mut *mut i32,
            info_count: *mut u32,
        ) -> KernReturn;
        fn vm_deallocate(task: MachPort, address: u64, size: u64) -> KernReturn;
    }

    fn sysctl_string(name: &std::ffi::CStr) -> Option<String> {
        let mut len: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 || len > 256 {
            return None;
        }
        let mut buf = vec![0u8; len];
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        buf.truncate(len);
        while buf.last() == Some(&0) {
            buf.pop();
        }
        let text = String::from_utf8(buf).ok()?;
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    fn sysctl_u32(name: &std::ffi::CStr) -> Option<u32> {
        let mut value: u32 = 0;
        let mut len = std::mem::size_of::<u32>();
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut value as *mut u32).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && len == std::mem::size_of::<u32>()).then_some(value)
    }

    fn format_chip_label(
        brand: &str,
        perflevel_cores: &[u32],
        physical_cores: Option<u32>,
    ) -> String {
        let non_zero = perflevel_cores
            .iter()
            .copied()
            .filter(|count| *count > 0)
            .collect::<Vec<_>>();
        if non_zero.len() >= 2 {
            let layout = non_zero
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join("+");
            format!("{brand} ({layout})")
        } else if let Some(physical) = physical_cores.filter(|count| *count > 0) {
            format!("{brand} ({physical})")
        } else {
            brand.to_owned()
        }
    }

    fn cached_chip_label() -> Option<String> {
        static CHIP_LABEL: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        CHIP_LABEL
            .get_or_init(|| {
                let brand = sysctl_string(c"machdep.cpu.brand_string")?;
                let level_count = sysctl_u32(c"hw.nperflevels").unwrap_or(2).min(16);
                let mut perflevel_cores = Vec::with_capacity(level_count as usize);
                for level in 0..level_count {
                    let key =
                        std::ffi::CString::new(format!("hw.perflevel{level}.physicalcpu")).ok()?;
                    if let Some(count) = sysctl_u32(&key).filter(|count| *count > 0) {
                        perflevel_cores.push(count);
                    }
                }
                let physical_cores = sysctl_u32(c"hw.physicalcpu");
                Some(format_chip_label(&brand, &perflevel_cores, physical_cores))
            })
            .clone()
    }

    #[derive(Clone)]
    struct CpuCounters {
        busy: u64,
        total: u64,
        cpus: u32,
        per_logical_cpu: Vec<(u64, u64)>,
    }

    pub fn sample_local() -> MetricSnapshot {
        let sampled_unix_ms = now_ms();
        let mut errors = BTreeMap::new();
        let cpu_before = cpu_counters();
        let network_before = network_totals();
        let disk_before = disk_totals();
        let nfs_before = nfs_totals();
        thread::sleep(Duration::from_millis(500));
        let cpu_after = cpu_counters();
        let network_after = network_totals();
        let disk_after = disk_totals();
        let nfs_after = nfs_totals();

        let logical_cpu_percent = match (&cpu_before, &cpu_after) {
            (Ok(before), Ok(after)) => logical_cpu_utilization(before, after),
            _ => None,
        };
        let (cpu_percent, cpu_max_percent) = match (cpu_before, cpu_after) {
            (Ok(before), Ok(after)) if before.cpus == after.cpus => {
                match cpu_utilization(&before, &after) {
                    Some(value) => (Some(value), Some(after.cpus as f64 * 100.0)),
                    None => {
                        errors.insert("cpu".into(), "CPU counters reset or did not advance".into());
                        (None, Some(after.cpus as f64 * 100.0))
                    }
                }
            }
            (Err(error), _) | (_, Err(error)) => {
                errors.insert("cpu".into(), error);
                (None, None)
            }
            _ => {
                errors.insert("cpu".into(), "CPU count changed while sampling".into());
                (None, None)
            }
        };

        let memory = memory_sample(&mut errors);
        let elapsed = 0.5;
        let (network_rx_bytes_per_sec, network_tx_bytes_per_sec) =
            match (network_before, network_after) {
                (Ok(before), Ok(after)) => (
                    Some(after.0.saturating_sub(before.0) as f64 / elapsed),
                    Some(after.1.saturating_sub(before.1) as f64 / elapsed),
                ),
                (Err(error), _) | (_, Err(error)) => {
                    errors.insert("network".into(), error);
                    (None, None)
                }
            };
        let (disk_read_bytes_per_sec, disk_write_bytes_per_sec) = match (disk_before, disk_after) {
            (Ok(before), Ok(after)) if after.0 >= before.0 && after.1 >= before.1 => (
                Some((after.0 - before.0) as f64 / elapsed),
                Some((after.1 - before.1) as f64 / elapsed),
            ),
            (Err(error), _) | (_, Err(error)) => {
                errors.insert("disk_io".into(), error);
                (None, None)
            }
            _ => {
                errors.insert(
                    "disk_io".into(),
                    "disk counters reset during sampling".into(),
                );
                (None, None)
            }
        };
        let (nfs_read_bytes_per_sec, nfs_write_bytes_per_sec) = match (nfs_before, nfs_after) {
            (Ok(before), Ok(after)) if after.0 >= before.0 && after.1 >= before.1 => (
                Some((after.0 - before.0) as f64 / elapsed),
                Some((after.1 - before.1) as f64 / elapsed),
            ),
            (Err(error), _) | (_, Err(error)) => {
                errors.insert("nfs_io".into(), error);
                (None, None)
            }
            _ => {
                errors.insert(
                    "nfs_io".into(),
                    "NFS connection counters reset during sampling".into(),
                );
                (None, None)
            }
        };
        let mut power = power_sample(&mut errors);
        let (system_disk_capacity, external_disk_capacities) = disk_capacity_sample();
        let cached_hardware = power.hardware_age_ms.is_some_and(|age| age <= 18_000);
        let hardware = if cached_hardware {
            helper_hardware_metrics(&power)
        } else {
            sample_hardware_metrics()
        };
        if let Some(error) = hardware.cpu_temp_error.as_ref() {
            errors.insert("cpu_temp".into(), error.clone());
        }
        if !cached_hardware {
            apply_gpu_fallback(&mut power, &hardware, &mut errors);
        }
        MetricSnapshot {
            sampled_unix_ms,
            cpu_percent,
            cpu_max_percent,
            logical_cpu_percent,
            chip_label: cached_chip_label(),
            memory_total_bytes: memory.total_bytes,
            memory_used_bytes: memory.used_bytes,
            memory_compressed_bytes: memory.compressed_bytes,
            swap_used_bytes: memory.swap_used_bytes,
            disk_read_bytes_per_sec,
            disk_write_bytes_per_sec,
            nfs_read_bytes_per_sec,
            nfs_write_bytes_per_sec,
            network_rx_bytes_per_sec,
            network_tx_bytes_per_sec,
            power_watts: power.watts,
            power_scope: power.scope,
            cpu_temp_celsius: hardware.cpu_temp_celsius,
            fan_speed_rpm: hardware.fan_speed_rpm,
            fan_readings: hardware.fan_readings,
            power_age_ms: power.age_ms,
            system_disk_capacity,
            external_disk_capacities,
            gpu_percent: power.gpu_percent,
            gpu_source: power.gpu_source,
            gpu_age_ms: power.gpu_age_ms,
            gpu_window_ms: power.gpu_window_ms,
            stale: false,
            errors,
        }
    }

    pub fn sample_local_fast() -> MetricSnapshot {
        let sampled_unix_ms = now_ms();
        let mut errors = BTreeMap::new();
        let cpu_max_percent = match cpu_counters() {
            Ok(counters) => Some(counters.cpus as f64 * 100.0),
            Err(error) => {
                errors.insert("cpu".into(), error);
                None
            }
        };
        let memory = memory_sample(&mut errors);
        let mut power = power_sample(&mut errors);
        let (system_disk_capacity, external_disk_capacities) = disk_capacity_sample();
        let cached_hardware = power.hardware_age_ms.is_some_and(|age| age <= 18_000);
        let hardware = if cached_hardware {
            helper_hardware_metrics(&power)
        } else {
            sample_hardware_metrics()
        };
        if let Some(error) = hardware.cpu_temp_error.as_ref() {
            errors.insert("cpu_temp".into(), error.clone());
        }
        if !cached_hardware {
            apply_gpu_fallback(&mut power, &hardware, &mut errors);
        }
        MetricSnapshot {
            sampled_unix_ms,
            cpu_percent: None,
            cpu_max_percent,
            logical_cpu_percent: None,
            chip_label: cached_chip_label(),
            memory_total_bytes: memory.total_bytes,
            memory_used_bytes: memory.used_bytes,
            memory_compressed_bytes: memory.compressed_bytes,
            swap_used_bytes: memory.swap_used_bytes,
            disk_read_bytes_per_sec: None,
            disk_write_bytes_per_sec: None,
            nfs_read_bytes_per_sec: None,
            nfs_write_bytes_per_sec: None,
            network_rx_bytes_per_sec: None,
            network_tx_bytes_per_sec: None,
            power_watts: power.watts,
            power_scope: power.scope,
            cpu_temp_celsius: hardware.cpu_temp_celsius,
            fan_speed_rpm: hardware.fan_speed_rpm,
            fan_readings: hardware.fan_readings,
            power_age_ms: power.age_ms,
            system_disk_capacity,
            external_disk_capacities,
            gpu_percent: power.gpu_percent,
            gpu_source: power.gpu_source,
            gpu_age_ms: power.gpu_age_ms,
            gpu_window_ms: power.gpu_window_ms,
            stale: false,
            errors,
        }
    }

    const MAX_FILESYSTEMS_TO_INSPECT: usize = 256;
    const MAX_EXTERNAL_DISKS: usize = 8;

    /// `MNT_NOWAIT` reads the kernel's mounted-filesystem table without asking
    /// an unresponsive NFS server to refresh its statistics.
    fn mounted_filesystems() -> Vec<libc::statfs> {
        let filesystem_count = unsafe { libc::getfsstat(ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if filesystem_count <= 0 {
            return Vec::new();
        }

        let capacity = (filesystem_count as usize).min(MAX_FILESYSTEMS_TO_INSPECT);
        let Some(buffer_bytes) = capacity
            .checked_mul(std::mem::size_of::<libc::statfs>())
            .filter(|size| *size <= libc::c_int::MAX as usize)
        else {
            return Vec::new();
        };
        let mut filesystems = Vec::<MaybeUninit<libc::statfs>>::with_capacity(capacity);
        // SAFETY: `MaybeUninit<statfs>` can be left uninitialized until the
        // kernel fills each returned entry.
        unsafe { filesystems.set_len(capacity) };
        let mounted = unsafe {
            libc::getfsstat(
                filesystems.as_mut_ptr().cast::<libc::statfs>(),
                buffer_bytes as libc::c_int,
                libc::MNT_NOWAIT,
            )
        };
        if mounted < 0 {
            return Vec::new();
        }
        filesystems
            .into_iter()
            .take((mounted as usize).min(capacity))
            .map(|filesystem| {
                // SAFETY: `getfsstat` initialized each entry counted in
                // `mounted`, and the iterator is bounded by that count.
                unsafe { filesystem.assume_init() }
            })
            .collect()
    }

    pub(super) fn disk_capacity_sample() -> (Option<DiskCapacity>, Vec<DiskCapacity>) {
        let mut system_disk = None;
        let mut external_disks = Vec::new();
        for filesystem in mounted_filesystems() {
            if filesystem.f_flags & libc::MNT_LOCAL as u32 == 0 {
                continue;
            }
            let mount_point = statfs_mount_point(&filesystem);
            let Some(capacity) = disk_capacity_from_statfs(&filesystem, mount_point.clone()) else {
                continue;
            };
            if mount_point == "/" {
                system_disk = Some(capacity);
            } else if is_external_volume_mount(&mount_point) {
                external_disks.push(capacity);
            }
        }
        external_disks.sort_by(|left, right| left.mount_point.cmp(&right.mount_point));
        external_disks.truncate(MAX_EXTERNAL_DISKS);
        (system_disk, external_disks)
    }

    pub(super) fn filesystem_capacity(path: &Path) -> Option<DiskCapacity> {
        let mounted = mounted_filesystems()
            .into_iter()
            .filter_map(|filesystem| {
                let mount_point = statfs_mount_point(&filesystem);
                let capacity = disk_capacity_from_statfs(&filesystem, mount_point.clone());
                (!mount_point.is_empty()).then_some((mount_point, capacity))
            })
            .collect::<Vec<_>>();
        capacity_for_path_from_mounts(path, &mounted)
    }

    pub(super) fn capacity_for_path_from_mounts(
        path: &Path,
        mounted: &[(String, Option<DiskCapacity>)],
    ) -> Option<DiskCapacity> {
        let mut resolved = lexical_path(path)?;
        for _ in 0..32 {
            if let Some(index) = best_mount_for_path(&resolved, mounted) {
                let mount_path = lexical_path(Path::new(&mounted[index].0))?;
                if mount_path != Path::new("/") {
                    // The mount inventory is authoritative. Avoid touching the
                    // mount itself because an unresponsive NFS/SMB server can
                    // leave canonicalize(), stat(), and realpath() blocked.
                    return mounted[index].1.clone();
                }
            }

            let mut prefix = std::path::PathBuf::from("/");
            let components = resolved.components().skip(1).collect::<Vec<_>>();
            let mut followed = false;
            for (index, component) in components.iter().enumerate() {
                prefix.push(component.as_os_str());
                let metadata = std::fs::symlink_metadata(&prefix).ok()?;
                if !metadata.file_type().is_symlink() {
                    continue;
                }
                let target = std::fs::read_link(&prefix).ok()?;
                let mut next = if target.is_absolute() {
                    target
                } else {
                    prefix
                        .parent()
                        .unwrap_or_else(|| Path::new("/"))
                        .join(target)
                };
                for remaining in components.iter().skip(index + 1) {
                    next.push(remaining.as_os_str());
                }
                resolved = lexical_path(&next)?;
                followed = true;
                break;
            }
            if followed {
                continue;
            }
            let index = best_mount_for_path(&resolved, mounted)?;
            return mounted[index].1.clone();
        }
        None
    }

    fn best_mount_for_path(
        path: &Path,
        mounted: &[(String, Option<DiskCapacity>)],
    ) -> Option<usize> {
        mounted
            .iter()
            .enumerate()
            .filter_map(|(index, (mount_point, _))| {
                let mount_path = lexical_path(Path::new(mount_point))?;
                path.starts_with(&mount_path)
                    .then_some((mount_path.components().count(), index))
            })
            .max_by_key(|(length, _)| *length)
            .map(|(_, index)| index)
    }

    fn lexical_path(path: &Path) -> Option<std::path::PathBuf> {
        if !path.is_absolute() {
            return None;
        }
        let mut normalized = std::path::PathBuf::from("/");
        for component in path.components() {
            match component {
                std::path::Component::RootDir | std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                std::path::Component::Normal(value) => normalized.push(value),
                std::path::Component::Prefix(_) => return None,
            }
        }
        Some(normalized)
    }

    fn disk_capacity_from_statfs(
        filesystem: &libc::statfs,
        mount_point: String,
    ) -> Option<DiskCapacity> {
        let block_size = u64::from(filesystem.f_bsize);
        let total_bytes = filesystem.f_blocks.checked_mul(block_size)?;
        if total_bytes == 0 {
            return None;
        }
        let used_blocks = filesystem.f_blocks.saturating_sub(filesystem.f_bfree);
        Some(DiskCapacity {
            mount_point,
            used_bytes: used_blocks.saturating_mul(block_size).min(total_bytes),
            total_bytes,
        })
    }

    fn statfs_mount_point(filesystem: &libc::statfs) -> String {
        // Bound parsing to the fixed statfs array even if a kernel entry lacks
        // a trailing NUL, so a malformed value cannot cause an unbounded read.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                filesystem.f_mntonname.as_ptr().cast::<u8>(),
                filesystem.f_mntonname.len(),
            )
        };
        CStr::from_bytes_until_nul(bytes)
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn statfs_mount_source(filesystem: &libc::statfs) -> String {
        let bytes = unsafe {
            std::slice::from_raw_parts(
                filesystem.f_mntfromname.as_ptr().cast::<u8>(),
                filesystem.f_mntfromname.len(),
            )
        };
        CStr::from_bytes_until_nul(bytes)
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn statfs_filesystem_type(filesystem: &libc::statfs) -> String {
        let bytes = unsafe {
            std::slice::from_raw_parts(
                filesystem.f_fstypename.as_ptr().cast::<u8>(),
                filesystem.f_fstypename.len(),
            )
        };
        CStr::from_bytes_until_nul(bytes)
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub(super) fn mounted_nfs_filesystems() -> Vec<(String, String)> {
        mounted_filesystems()
            .into_iter()
            .filter(|filesystem| statfs_filesystem_type(filesystem) == "nfs")
            .map(|filesystem| {
                (
                    statfs_mount_source(&filesystem),
                    statfs_mount_point(&filesystem),
                )
            })
            .collect()
    }

    pub(super) fn is_external_volume_mount(mount_point: &str) -> bool {
        mount_point
            .strip_prefix("/Volumes/")
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn sample_hardware_metrics() -> HardwareMetrics {
        let mut sampler = match macmon::Sampler::new() {
            Ok(sampler) => sampler,
            Err(error) => {
                let error = format!("could not initialize macmon: {error}");
                return HardwareMetrics {
                    cpu_temp_error: Some(error.clone()),
                    gpu_error: Some(error),
                    ..HardwareMetrics::default()
                };
            }
        };
        let soc = sampler.get_soc_info();
        let gpu_supported = soc.gpu_cores > 0 && soc.gpu_freqs.len() > 1;
        let sample = match sampler.get_metrics(100) {
            Ok(sample) => sample,
            Err(error) => {
                let error = format!("macmon sampling failed: {error}");
                return HardwareMetrics {
                    cpu_temp_error: Some(error.clone()),
                    gpu_error: Some(error),
                    ..HardwareMetrics::default()
                };
            }
        };

        let (cpu_temp_celsius, cpu_temp_error) = match sample.temp.cpu_temp_avg {
            Some(value) if valid_cpu_temperature(value) => (Some(value as f64), None),
            Some(_) => (
                None,
                Some("temperature sensor returned an invalid Celsius value".into()),
            ),
            None => (
                None,
                Some("no valid CPU temperature sensor reading is available".into()),
            ),
        };
        let (gpu_percent, gpu_error) =
            match validated_gpu_percent(gpu_supported, sample.gpu_active_ratio) {
                Ok(percent) => (Some(percent), None),
                Err(error) => (None, Some(error.into())),
            };
        HardwareMetrics {
            cpu_temp_celsius,
            fan_speed_rpm: average_fan_speed_rpm(
                &sample.fans.iter().map(|fan| fan.rpm).collect::<Vec<_>>(),
            ),
            fan_readings: (!sample.fans.is_empty()).then(|| {
                sample
                    .fans
                    .iter()
                    .take(16)
                    .map(|fan| FanReading {
                        name: fan.name.clone(),
                        rpm: fan.rpm,
                        max_rpm: fan.max_rpm,
                    })
                    .collect()
            }),
            cpu_temp_error,
            gpu_percent,
            gpu_window_ms: gpu_percent.map(|_| 100),
            gpu_error,
        }
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    fn sample_hardware_metrics() -> HardwareMetrics {
        HardwareMetrics {
            cpu_temp_error: Some("CPU temperature sampling requires Apple Silicon".into()),
            gpu_error: Some("GPU utilization sampling requires Apple Silicon".into()),
            ..HardwareMetrics::default()
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn valid_cpu_temperature(value: f32) -> bool {
        value.is_finite() && value > 0.0 && value < 150.0
    }

    fn validated_gpu_percent(supported: bool, active_ratio: f32) -> Result<f64, &'static str> {
        if !supported {
            return Err("GPU utilization is not supported by this hardware");
        }
        if !active_ratio.is_finite() || !(0.0..=1.0).contains(&active_ratio) {
            return Err("macmon returned an invalid GPU active residency ratio");
        }
        Ok(f64::from(active_ratio) * 100.0)
    }

    fn apply_gpu_fallback(
        power: &mut PowerMetrics,
        hardware: &HardwareMetrics,
        errors: &mut BTreeMap<String, String>,
    ) {
        if power.gpu_percent.is_some() {
            return;
        }
        match (hardware.gpu_percent, hardware.gpu_window_ms) {
            (Some(percent), Some(window_ms))
                if percent.is_finite() && (0.0..=100.0).contains(&percent) && window_ms > 0 =>
            {
                power.gpu_percent = Some(percent);
                power.gpu_source = Some("macmon".into());
                power.gpu_age_ms = Some(0);
                power.gpu_window_ms = Some(window_ms);
                errors.remove("gpu");
            }
            _ => {
                if let Some(error) = hardware.gpu_error.as_ref() {
                    errors.insert("gpu".into(), error.clone());
                } else {
                    errors.entry("gpu".into()).or_insert_with(|| {
                        "GPU sample unavailable from both the helper and macmon".into()
                    });
                }
            }
        }
    }

    fn helper_hardware_metrics(power: &PowerMetrics) -> HardwareMetrics {
        let fan_readings = power
            .fan_readings
            .as_ref()
            .map(|fans| fans.iter().take(16).cloned().collect::<Vec<_>>())
            .filter(|fans| !fans.is_empty());
        let fan_speed_rpm = fan_readings.as_ref().and_then(|fans| {
            average_fan_speed_rpm(&fans.iter().map(|fan| fan.rpm).collect::<Vec<_>>())
        });
        let cpu_temp_celsius = power
            .cpu_temp_celsius
            .filter(|value| value.is_finite() && *value > 0.0 && *value < 150.0);
        HardwareMetrics {
            cpu_temp_celsius,
            fan_speed_rpm,
            fan_readings,
            cpu_temp_error: None,
            ..HardwareMetrics::default()
        }
    }

    fn power_sample(errors: &mut BTreeMap<String, String>) -> PowerMetrics {
        let request_started = Instant::now();
        let result = retry_transient_power_request(request_power_sample);
        match result {
            Ok(sample) => {
                let request_age = request_started.elapsed();
                let power = power_response(sample.clone(), request_age, errors);
                let cpu_temp_celsius = sample.cpu_temp_celsius;
                let fan_readings = sample.fan_readings.clone();
                let hardware_age_ms = sample.hardware_age_ms;
                let gpu = gpu_response(sample, request_age, errors);
                PowerMetrics {
                    watts: power.0,
                    scope: power.1,
                    age_ms: power.2,
                    gpu_percent: gpu.0,
                    gpu_source: gpu.1,
                    gpu_age_ms: gpu.2,
                    gpu_window_ms: gpu.3,
                    cpu_temp_celsius,
                    fan_readings,
                    hardware_age_ms,
                }
            }
            Err(error) => {
                errors.insert("power".into(), error.message.clone());
                errors.insert(
                    "gpu".into(),
                    format!("GPU helper unavailable: {}", error.message),
                );
                PowerMetrics::default()
            }
        }
    }

    fn request_power_sample() -> Result<PowerSample, PowerRequestError> {
        let mut stream = UnixStream::connect(POWER_SOCKET)
            .map_err(|error| PowerRequestError::from_io("connect", error))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|error| PowerRequestError::from_io("read timeout setup", error))?;
        stream
            .write_all(b"sample\n")
            .map_err(|error| PowerRequestError::from_io("request", error))?;
        let mut response = Vec::new();
        stream
            .take(16 * 1024)
            .read_to_end(&mut response)
            .map_err(|error| PowerRequestError::from_io("response", error))?;
        serde_json::from_slice(&response).map_err(|error| PowerRequestError {
            message: format!("power helper returned invalid JSON: {error}"),
            retryable: false,
        })
    }

    fn retry_transient_power_request<T>(
        mut request: impl FnMut() -> Result<T, PowerRequestError>,
    ) -> Result<T, PowerRequestError> {
        match request() {
            Err(error) if error.retryable => {
                thread::sleep(POWER_REQUEST_RETRY_DELAY);
                request()
            }
            result => result,
        }
    }

    fn gpu_response(
        sample: PowerSample,
        request_age: Duration,
        errors: &mut BTreeMap<String, String>,
    ) -> (Option<f64>, Option<String>, Option<u64>, Option<u32>) {
        let request_age_ms = request_age.as_millis().min(u64::MAX as u128) as u64;
        let result = match (
            sample.gpu_percent,
            sample.gpu_source,
            sample.gpu_age_ms,
            sample.gpu_window_ms,
        ) {
            (Some(percent), Some(source), Some(age_ms), Some(window_ms))
                if percent.is_finite() && (0.0..=100.0).contains(&percent) && window_ms > 0 =>
            {
                (
                    Some(percent),
                    Some(source),
                    Some(age_ms.saturating_add(request_age_ms)),
                    Some(window_ms),
                )
            }
            _ => {
                errors.insert(
                    "gpu".into(),
                    sample.gpu_reason.clone().unwrap_or_else(|| {
                        "GPU sample unavailable; rerun mnode -a to update the helper".into()
                    }),
                );
                (None, None, None, None)
            }
        };
        if let Some(reason) = sample.gpu_reason {
            errors.insert("gpu".into(), reason);
        }
        result
    }

    fn power_response(
        sample: PowerSample,
        request_age: Duration,
        errors: &mut BTreeMap<String, String>,
    ) -> (Option<f64>, Option<String>, Option<u64>) {
        if !sample.available {
            errors.insert(
                "power".into(),
                sample
                    .reason
                    .unwrap_or_else(|| "power sampler unavailable".into()),
            );
            return (None, None, None);
        }
        match (sample.watts, sample.scope) {
            (Some(watts), Some(scope)) if watts.is_finite() && watts >= 0.0 => {
                let request_age_ms = request_age.as_millis().min(u64::MAX as u128) as u64;
                let age_ms = sample.age_ms.map(|age| age.saturating_add(request_age_ms));
                if let Some(reason) = sample.reason {
                    errors.insert("power".into(), reason);
                }
                (Some(watts), Some(scope), age_ms)
            }
            _ => {
                errors.insert(
                    "power".into(),
                    "helper returned an incomplete power sample".into(),
                );
                (None, None, None)
            }
        }
    }

    #[allow(clippy::items_after_test_module)]
    #[cfg(test)]
    mod power_tests {
        use super::{
            FanReading, HardwareMetrics, PowerMetrics, PowerRequestError, PowerSample,
            apply_gpu_fallback, gpu_response, helper_hardware_metrics, power_response,
            retry_transient_power_request, validated_gpu_percent,
        };
        use std::{collections::BTreeMap, time::Duration};

        #[test]
        fn power_helper_retries_one_transient_invalid_argument_error() {
            let mut attempts = 0;
            let sample = PowerSample {
                watts: Some(12.0),
                scope: Some("System".into()),
                available: true,
                reason: None,
                age_ms: Some(100),
                gpu_percent: None,
                gpu_source: None,
                gpu_age_ms: None,
                gpu_window_ms: None,
                gpu_reason: None,
                cpu_temp_celsius: None,
                fan_readings: None,
                hardware_age_ms: None,
            };

            let result = retry_transient_power_request(|| {
                attempts += 1;
                if attempts == 1 {
                    Err(PowerRequestError {
                        message: "Invalid argument (os error 22)".into(),
                        retryable: true,
                    })
                } else {
                    Ok(sample.clone())
                }
            });

            assert_eq!(attempts, 2);
            assert_eq!(result.unwrap().watts, Some(12.0));
        }

        #[test]
        fn cached_power_is_kept_while_helper_refresh_warning_is_exposed() {
            let sample = PowerSample {
                watts: Some(4.2),
                scope: Some("SoC".into()),
                available: true,
                reason: Some("last refresh failed: busy; serving cached value".into()),
                age_ms: Some(5_000),
                gpu_percent: None,
                gpu_source: None,
                gpu_age_ms: None,
                gpu_window_ms: None,
                gpu_reason: None,
                cpu_temp_celsius: None,
                fan_readings: None,
                hardware_age_ms: None,
            };
            let mut errors = BTreeMap::new();
            let reading = power_response(sample, Duration::from_millis(200), &mut errors);

            assert_eq!(reading, (Some(4.2), Some("SoC".into()), Some(5_200)));
            assert!(errors["power"].contains("serving cached value"));
        }

        #[test]
        fn gpu_sample_is_retained_when_power_is_unavailable_and_has_its_own_age() {
            let sample = PowerSample {
                watts: None,
                scope: None,
                available: false,
                reason: Some("powermetrics unavailable".into()),
                age_ms: None,
                gpu_percent: Some(42.5),
                gpu_source: Some("macmon".into()),
                gpu_age_ms: Some(3_000),
                gpu_window_ms: Some(100),
                gpu_reason: Some("temperature read failed; serving recent GPU sample".into()),
                cpu_temp_celsius: None,
                fan_readings: None,
                hardware_age_ms: None,
            };
            let mut errors = BTreeMap::new();
            let reading = gpu_response(sample, Duration::from_millis(200), &mut errors);

            assert_eq!(
                reading,
                (Some(42.5), Some("macmon".into()), Some(3_200), Some(100))
            );
            assert!(errors["gpu"].contains("serving recent GPU sample"));
        }

        #[test]
        fn invalid_gpu_samples_are_unavailable_without_affecting_power() {
            let sample = PowerSample {
                watts: Some(4.2),
                scope: Some("SoC".into()),
                available: true,
                reason: None,
                age_ms: Some(0),
                gpu_percent: Some(101.0),
                gpu_source: Some("macmon".into()),
                gpu_age_ms: Some(0),
                gpu_window_ms: Some(100),
                gpu_reason: None,
                cpu_temp_celsius: None,
                fan_readings: None,
                hardware_age_ms: None,
            };
            let mut errors = BTreeMap::new();
            let power = power_response(sample.clone(), Duration::ZERO, &mut errors);
            let gpu = gpu_response(sample, Duration::ZERO, &mut errors);

            assert_eq!(power, (Some(4.2), Some("SoC".into()), Some(0)));
            assert_eq!(gpu, (None, None, None, None));
            assert!(errors["gpu"].contains("GPU sample unavailable"));
        }

        #[test]
        fn agent_sampler_fills_gpu_when_an_existing_helper_has_no_gpu_fields() {
            let mut power = PowerMetrics::default();
            let hardware = HardwareMetrics {
                cpu_temp_celsius: Some(48.0),
                cpu_temp_error: None,
                fan_speed_rpm: None,
                fan_readings: None,
                gpu_percent: Some(0.0),
                gpu_window_ms: Some(100),
                gpu_error: None,
            };
            let mut errors = BTreeMap::from([("gpu".into(), "old helper".into())]);

            apply_gpu_fallback(&mut power, &hardware, &mut errors);

            assert_eq!(power.gpu_percent, Some(0.0));
            assert_eq!(power.gpu_source.as_deref(), Some("macmon"));
            assert_eq!(power.gpu_age_ms, Some(0));
            assert_eq!(power.gpu_window_ms, Some(100));
            assert!(!errors.contains_key("gpu"));
        }

        #[test]
        fn cached_helper_gpu_is_preferred_and_keeps_its_sample_age() {
            let mut power = PowerMetrics {
                gpu_percent: Some(73.5),
                gpu_source: Some("macmon-helper".into()),
                gpu_age_ms: Some(1_250),
                gpu_window_ms: Some(100),
                ..PowerMetrics::default()
            };
            let hardware = HardwareMetrics {
                gpu_percent: Some(0.0),
                gpu_window_ms: Some(100),
                ..HardwareMetrics::default()
            };
            let mut errors = BTreeMap::new();

            apply_gpu_fallback(&mut power, &hardware, &mut errors);

            assert_eq!(power.gpu_percent, Some(73.5));
            assert_eq!(power.gpu_age_ms, Some(1_250));
        }

        #[test]
        fn helper_hardware_snapshot_supplies_temperature_and_average_fan_speed() {
            let power = PowerMetrics {
                cpu_temp_celsius: Some(51.5),
                fan_readings: Some(vec![
                    FanReading {
                        name: "Fan 1".into(),
                        rpm: 1_000,
                        max_rpm: None,
                    },
                    FanReading {
                        name: "Fan 2".into(),
                        rpm: 2_000,
                        max_rpm: Some(5_000),
                    },
                ]),
                hardware_age_ms: Some(4_000),
                ..PowerMetrics::default()
            };

            let hardware = helper_hardware_metrics(&power);

            assert_eq!(hardware.cpu_temp_celsius, Some(51.5));
            assert_eq!(hardware.fan_speed_rpm, Some(1_500.0));
            assert_eq!(hardware.fan_readings.unwrap().len(), 2);
        }

        #[test]
        fn gpu_residency_validation_accepts_idle_and_rejects_unsupported_or_invalid_values() {
            assert_eq!(validated_gpu_percent(true, 0.0), Ok(0.0));
            assert_eq!(validated_gpu_percent(true, 1.0), Ok(100.0));
            assert!(validated_gpu_percent(false, 0.0).is_err());
            assert!(validated_gpu_percent(true, f32::NAN).is_err());
            assert!(validated_gpu_percent(true, 1.01).is_err());
        }
    }

    fn cpu_counters() -> Result<CpuCounters, String> {
        let mut cpu_count = 0_u32;
        let mut info = std::ptr::null_mut();
        let mut info_count = 0_u32;
        let result = unsafe {
            host_processor_info(
                mach_host_self(),
                PROCESSOR_CPU_LOAD_INFO,
                &mut cpu_count,
                &mut info,
                &mut info_count,
            )
        };
        if result != 0 {
            return Err(format!("host_processor_info returned {result}"));
        }
        let expected = cpu_count as usize * CPU_STATES;
        if info.is_null() || (info_count as usize) < expected {
            if !info.is_null() {
                unsafe {
                    vm_deallocate(mach_task_self_, info as usize as u64, info_count as u64 * 4);
                }
            }
            return Err("host_processor_info returned a truncated CPU array".into());
        }
        let states = unsafe { std::slice::from_raw_parts(info, expected) };
        let mut busy = 0_u64;
        let mut total = 0_u64;
        let mut per_logical_cpu = Vec::with_capacity(cpu_count as usize);
        for cpu in states.as_chunks::<CPU_STATES>().0 {
            let mut core_total = 0_u64;
            for state in cpu {
                core_total += *state as u32 as u64;
            }
            let idle = cpu[CPU_STATE_IDLE] as u32 as u64;
            let core_busy = core_total.saturating_sub(idle);
            total += core_total;
            busy += core_busy;
            per_logical_cpu.push((core_busy, core_total));
        }
        unsafe {
            vm_deallocate(mach_task_self_, info as usize as u64, info_count as u64 * 4);
        }
        Ok(CpuCounters {
            busy,
            total,
            cpus: cpu_count,
            per_logical_cpu,
        })
    }

    fn cpu_utilization(before: &CpuCounters, after: &CpuCounters) -> Option<f64> {
        if before.cpus != after.cpus || after.busy < before.busy || after.total <= before.total {
            return None;
        }
        let busy = after.busy - before.busy;
        let total = after.total - before.total;
        Some((busy as f64 / total as f64) * after.cpus as f64 * 100.0)
    }

    fn logical_cpu_utilization(before: &CpuCounters, after: &CpuCounters) -> Option<Vec<f64>> {
        if before.cpus != after.cpus
            || before.per_logical_cpu.len() != after.per_logical_cpu.len()
            || after.per_logical_cpu.len() != after.cpus as usize
        {
            return None;
        }

        before
            .per_logical_cpu
            .iter()
            .zip(&after.per_logical_cpu)
            .map(
                |(&(before_busy, before_total), &(after_busy, after_total))| {
                    if after_busy < before_busy || after_total <= before_total {
                        return None;
                    }
                    let total_delta = after_total - before_total;
                    let busy_delta = after_busy - before_busy;
                    if busy_delta > total_delta {
                        return None;
                    }
                    let percent = busy_delta as f64 / total_delta as f64 * 100.0;
                    (percent.is_finite() && (0.0..=100.0).contains(&percent)).then_some(percent)
                },
            )
            .collect()
    }

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct MemorySample {
        total_bytes: Option<u64>,
        used_bytes: Option<u64>,
        compressed_bytes: Option<u64>,
        swap_used_bytes: Option<u64>,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct VmStatMemory {
        used_bytes: Option<u64>,
        fallback_available_bytes: Option<u64>,
        compressed_bytes: Option<u64>,
        page_bytes: u64,
    }

    fn memory_sample(errors: &mut BTreeMap<String, String>) -> MemorySample {
        let total = Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .filter(|result| result.status.success())
            .and_then(|result| String::from_utf8(result.stdout).ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        let vm = Command::new("/usr/bin/vm_stat").output();
        let (used_bytes, compressed_bytes) = match vm {
            Ok(output) if output.status.success() => {
                match String::from_utf8(output.stdout)
                    .ok()
                    .and_then(|text| parse_vm_stat(&text))
                {
                    Some(stats) => (
                        resolve_vm_stat_used_bytes(stats, total),
                        stats.compressed_bytes,
                    ),
                    None => {
                        errors.insert("memory".into(), "could not parse vm_stat counters".into());
                        (None, None)
                    }
                }
            }
            _ => {
                errors.insert("memory".into(), "vm_stat failed".into());
                (None, None)
            }
        };
        let total_bytes = total.or_else(|| {
            errors.insert("memory".into(), "hw.memsize query failed".into());
            None
        });
        let swap_used_bytes = swap_used_bytes();
        MemorySample {
            total_bytes,
            used_bytes,
            compressed_bytes,
            swap_used_bytes,
        }
    }

    fn resolve_vm_stat_used_bytes(stats: VmStatMemory, total: Option<u64>) -> Option<u64> {
        if let Some(used) = stats.used_bytes {
            return Some(match total {
                Some(total) => used.min(total),
                None => used,
            });
        }
        let available = stats.fallback_available_bytes?;
        total.map(|total| total.saturating_sub(available.min(total)))
    }

    fn parse_vm_stat(input: &str) -> Option<VmStatMemory> {
        let page_bytes = input
            .lines()
            .next()?
            .split("page size of ")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?;
        let mut free = None;
        let mut inactive = None;
        let mut wired = None;
        let mut purgeable = None;
        let mut anonymous = None;
        let mut compressor = None;
        for line in input.lines() {
            if let Some(value) = line.strip_prefix("Pages free:") {
                free = parse_pages(value);
            } else if let Some(value) = line.strip_prefix("Pages inactive:") {
                inactive = parse_pages(value);
            } else if let Some(value) = line.strip_prefix("Pages wired down:") {
                wired = parse_pages(value);
            } else if let Some(value) = line.strip_prefix("Pages purgeable:") {
                purgeable = parse_pages(value);
            } else if let Some(value) = line.strip_prefix("Anonymous pages:") {
                anonymous = parse_pages(value);
            } else if let Some(value) = line.strip_prefix("Pages occupied by compressor:") {
                compressor = parse_pages(value);
            }
        }
        let compressed_bytes = compressor.map(|pages| pages.saturating_mul(page_bytes));
        // Match macOS Activity Monitor's Memory Used formula:
        // App Memory (Anonymous - Purgeable) + Wired + Occupied by Compressor.
        // Subtracting Pages inactive under-reports live anonymous memory on
        // modern macOS because untouched app pages sit on the inactive queue.
        let used_bytes = match (anonymous, wired, compressor) {
            (Some(anonymous), Some(wired), Some(compressor)) => {
                let app_pages = anonymous.saturating_sub(purgeable.unwrap_or(0));
                Some(
                    app_pages
                        .saturating_add(wired)
                        .saturating_add(compressor)
                        .saturating_mul(page_bytes),
                )
            }
            _ => None,
        };
        let fallback_available_bytes = free
            .zip(inactive)
            .map(|(free, inactive)| free.saturating_add(inactive).saturating_mul(page_bytes));
        if used_bytes.is_none() && fallback_available_bytes.is_none() {
            return None;
        }
        Some(VmStatMemory {
            used_bytes,
            fallback_available_bytes,
            compressed_bytes,
            page_bytes,
        })
    }

    fn swap_used_bytes() -> Option<u64> {
        let output = Command::new("/usr/sbin/sysctl")
            .args(["-n", "vm.swapusage"])
            .output()
            .ok()
            .filter(|result| result.status.success())?;
        let text = String::from_utf8(output.stdout).ok()?;
        parse_swapusage(&text)
    }

    fn parse_swapusage(input: &str) -> Option<u64> {
        let after_used = input.split_once("used =")?.1.trim_start();
        let token = after_used.split_whitespace().next()?;
        if token.is_empty() {
            return None;
        }
        let split_at = token
            .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .unwrap_or(token.len());
        let (number, unit) = token.split_at(split_at);
        let value = number.parse::<f64>().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let multiplier = match unit.to_ascii_uppercase().as_str() {
            "" | "B" => 1.0,
            "K" | "KB" | "KIB" => 1024.0,
            "M" | "MB" | "MIB" => 1024.0 * 1024.0,
            "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
            "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
            _ => return None,
        };
        Some((value * multiplier).round() as u64)
    }

    fn parse_pages(value: &str) -> Option<u64> {
        value
            .trim()
            .trim_end_matches('.')
            .replace(',', "")
            .parse()
            .ok()
    }

    fn network_totals() -> Result<(u64, u64), String> {
        let bridge_config = Command::new("/sbin/ifconfig")
            .arg("-a")
            .output()
            .map_err(|error| error.to_string())?;
        if !bridge_config.status.success() {
            return Err("ifconfig -a failed".into());
        }
        let bridge_members = parse_bridge_members(
            &String::from_utf8(bridge_config.stdout).map_err(|error| error.to_string())?,
        );
        let output = Command::new("/usr/sbin/netstat")
            .args(["-ibn"])
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err("netstat -ibn failed".into());
        }
        let text = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
        parse_netstat_with_bridges(&text, &bridge_members)
            .ok_or_else(|| "could not parse interface byte counters".into())
    }

    fn nfs_totals() -> Result<(u64, u64), String> {
        let output = Command::new("/usr/sbin/netstat")
            .args(["-anv", "-p", "tcp"])
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err("netstat -anv -p tcp failed".into());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_nfs_socket_totals(&text)
            .ok_or_else(|| "could not parse NFS socket byte counters".into())
    }

    fn disk_totals() -> Result<(u64, u64), String> {
        let output = Command::new("/usr/sbin/ioreg")
            .args(["-r", "-c", "IOBlockStorageDriver", "-d", "1", "-l"])
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err("ioreg storage counter query failed".into());
        }
        let text = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
        parse_ioreg_storage(&text).ok_or_else(|| "could not parse storage byte counters".into())
    }

    fn parse_ioreg_storage(input: &str) -> Option<(u64, u64)> {
        let mut read = 0_u64;
        let mut write = 0_u64;
        let mut devices = 0_u64;
        for line in input
            .lines()
            .filter(|line| line.contains("\"Statistics\" = {"))
        {
            let read_bytes = parse_ioreg_value(line, "Bytes (Read)")?;
            let write_bytes = parse_ioreg_value(line, "Bytes (Write)")?;
            read = read.saturating_add(read_bytes);
            write = write.saturating_add(write_bytes);
            devices += 1;
        }
        (devices > 0).then_some((read, write))
    }

    fn parse_ioreg_value(line: &str, key: &str) -> Option<u64> {
        let marker = format!("\"{key}\"=");
        let value = line.split_once(&marker)?.1;
        value
            .split(|character: char| !character.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    }

    fn parse_bridge_members(input: &str) -> BTreeSet<String> {
        input
            .lines()
            .filter_map(|line| {
                line.trim()
                    .strip_prefix("member: ")?
                    .split_whitespace()
                    .next()
                    .map(str::to_owned)
            })
            .collect()
    }

    fn parse_netstat_with_bridges(
        input: &str,
        bridge_members: &BTreeSet<String>,
    ) -> Option<(u64, u64)> {
        let mut headers = None;
        let mut totals = BTreeMap::<String, (u64, u64)>::new();
        for line in input.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.contains(&"Ibytes") && fields.contains(&"Obytes") {
                headers = Some(fields);
                continue;
            }
            let Some(columns) = headers.as_ref() else {
                continue;
            };
            let Some(name) = fields.first() else {
                continue;
            };
            // Aggregate every non-loopback interface so bridge, Ethernet,
            // Wi-Fi, cellular, and tunnel traffic are all visible. A bridge
            // reports the same packets as each member, so omit only those
            // member interfaces to avoid double counting.
            let relevant = *name != "lo0" && !bridge_members.contains(*name);
            if !relevant {
                continue;
            }
            let Some(i) = columns.iter().position(|field| *field == "Ibytes") else {
                continue;
            };
            let Some(o) = columns.iter().position(|field| *field == "Obytes") else {
                continue;
            };
            let Some(rx) = fields.get(i).and_then(|value| value.parse::<u64>().ok()) else {
                continue;
            };
            let Some(tx) = fields.get(o).and_then(|value| value.parse::<u64>().ok()) else {
                continue;
            };
            totals.entry((*name).to_owned()).or_insert((rx, tx));
        }
        if totals.is_empty() {
            return None;
        }
        Some(totals.into_values().fold((0_u64, 0_u64), |total, value| {
            (
                total.0.saturating_add(value.0),
                total.1.saturating_add(value.1),
            )
        }))
    }

    #[cfg(test)]
    fn parse_netstat(input: &str) -> Option<(u64, u64)> {
        parse_netstat_with_bridges(input, &BTreeSet::new())
    }

    fn parse_nfs_socket_totals(input: &str) -> Option<(u64, u64)> {
        let mut totals = (0_u64, 0_u64);
        let mut recognized = false;
        for line in input.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.contains(&"rxbytes") && fields.contains(&"txbytes") {
                recognized = true;
                continue;
            }
            if fields.len() <= 7 {
                continue;
            }
            if fields.get(5).copied() != Some("ESTABLISHED") {
                continue;
            }
            let Some(foreign) = fields.get(4) else {
                continue;
            };
            if foreign.rsplit_once('.').map(|(_, port)| port) != Some("2049") {
                continue;
            }
            let Some(rx) = fields.get(6).and_then(|value| value.parse::<u64>().ok()) else {
                continue;
            };
            let Some(tx) = fields.get(7).and_then(|value| value.parse::<u64>().ok()) else {
                continue;
            };
            totals.0 = totals.0.saturating_add(rx);
            totals.1 = totals.1.saturating_add(tx);
        }
        let _ = recognized;
        Some(totals)
    }

    #[cfg(test)]
    pub(super) fn parse_vm_stat_fixture(
        input: &str,
        total: Option<u64>,
    ) -> Option<(Option<u64>, Option<u64>, u64)> {
        let stats = parse_vm_stat(input)?;
        Some((
            resolve_vm_stat_used_bytes(stats, total),
            stats.compressed_bytes,
            stats.page_bytes,
        ))
    }
    #[cfg(test)]
    pub(super) fn parse_swapusage_fixture(input: &str) -> Option<u64> {
        parse_swapusage(input)
    }
    #[cfg(test)]
    pub(super) fn parse_netstat_fixture(input: &str) -> Option<(u64, u64)> {
        parse_netstat(input)
    }
    #[cfg(test)]
    pub(super) fn parse_bridge_members_fixture(input: &str) -> BTreeSet<String> {
        parse_bridge_members(input)
    }
    #[cfg(test)]
    pub(super) fn parse_netstat_with_bridges_fixture(
        input: &str,
        bridge_members: &BTreeSet<String>,
    ) -> Option<(u64, u64)> {
        parse_netstat_with_bridges(input, bridge_members)
    }
    #[cfg(test)]
    pub(super) fn parse_nfs_socket_totals_fixture(input: &str) -> Option<(u64, u64)> {
        parse_nfs_socket_totals(input)
    }
    #[cfg(test)]
    pub(super) fn parse_ioreg_fixture(input: &str) -> Option<(u64, u64)> {
        parse_ioreg_storage(input)
    }
    #[cfg(test)]
    pub(super) fn cpu_utilization_fixture(
        before: (u64, u64, u32),
        after: (u64, u64, u32),
    ) -> Option<f64> {
        let before = CpuCounters {
            busy: before.0,
            total: before.1,
            cpus: before.2,
            per_logical_cpu: Vec::new(),
        };
        let after = CpuCounters {
            busy: after.0,
            total: after.1,
            cpus: after.2,
            per_logical_cpu: Vec::new(),
        };
        cpu_utilization(&before, &after)
    }
}

#[cfg(not(target_vendor = "apple"))]
mod macos {
    use super::{MetricSnapshot, now_ms, unavailable};
    pub fn sample_local() -> MetricSnapshot {
        unavailable(
            now_ms(),
            "macOS metric sampling is not available on this platform",
        )
    }

    pub fn sample_local_fast() -> MetricSnapshot {
        sample_local()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_vendor = "apple")]
    use std::collections::BTreeSet;

    #[test]
    fn fan_speed_is_the_average_of_readings_and_missing_fans_are_unavailable() {
        assert_eq!(super::average_fan_speed_rpm(&[]), None);
        assert_eq!(super::average_fan_speed_rpm(&[1500]), Some(1500.0));
        assert_eq!(super::average_fan_speed_rpm(&[1000, 2000]), Some(1500.0));
        assert_eq!(super::average_fan_speed_rpm(&[0, 2000]), Some(1000.0));
        assert_eq!(super::average_fan_speed_rpm(&[1000, 100_001]), Some(1000.0));
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn vm_stat_uses_activity_monitor_formula_and_reports_compressed_memory() {
        let text = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n\
Pages free: 142159.\n\
Pages inactive: 233377.\n\
Pages wired down: 164504.\n\
Pages purgeable: 23.\n\
Anonymous pages: 278645.\n\
Pages stored in compressor: 404778.\n\
Pages occupied by compressor: 207855.\n";
        let total = 24 * 1024 * 1024 * 1024_u64;
        let expected_used = ((278_645 - 23) + 164_504 + 207_855) * 16_384_u64;
        let expected_compressed = 207_855 * 16_384_u64;
        assert_eq!(
            super::macos::parse_vm_stat_fixture(text, Some(total)),
            Some((Some(expected_used), Some(expected_compressed), 16_384))
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn vm_stat_falls_back_to_free_and_inactive_when_activity_counters_are_absent() {
        let text = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 10.\nPages inactive: 20.\nPages occupied by compressor: 999.\n";
        let total = 100 * 16_384_u64;
        assert_eq!(
            super::macos::parse_vm_stat_fixture(text, Some(total)),
            Some((Some(70 * 16_384), Some(999 * 16_384), 16_384))
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn swapusage_parses_used_bytes_across_units() {
        assert_eq!(
            super::macos::parse_swapusage_fixture(
                "total = 3072.00M  used = 1378.50M  free = 1693.50M  (encrypted)\n"
            ),
            Some((1378.50_f64 * 1024.0 * 1024.0).round() as u64)
        );
        assert_eq!(
            super::macos::parse_swapusage_fixture(
                "total = 0.00M  used = 0.00M  free = 0.00M  (encrypted)"
            ),
            Some(0)
        );
        assert_eq!(
            super::macos::parse_swapusage_fixture("total = 4.00G  used = 1.50G  free = 2.50G"),
            Some((1.50_f64 * 1024.0 * 1024.0 * 1024.0).round() as u64)
        );
        assert_eq!(super::macos::parse_swapusage_fixture("invalid"), None);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn network_totals_include_non_loopback_interfaces() {
        let input = "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes\nen0 1500 link#4 aa 10 0 1000 11 0 2000\nlo0 16384 link#1 127 80 0 80000 80 0 90000\nutun0 1500 link#8 aa 20 0 9000 20 0 9000\nen1 1500 link#5 aa 1 0 500 1 0 600\n";
        assert_eq!(
            super::macos::parse_netstat_fixture(input),
            Some((10500, 11600))
        );
        assert_eq!(
            super::macos::parse_netstat_fixture(
                "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes\n"
            ),
            None
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn network_totals_include_all_interfaces_without_counting_loopback_or_bridge_members() {
        let ifconfig = "bridge0: flags=8863<UP>\n\tmember: en1 flags=3\n\tmember: en2 flags=3\n";
        let members = super::macos::parse_bridge_members_fixture(ifconfig);
        assert_eq!(
            members,
            BTreeSet::from(["en1".to_owned(), "en2".to_owned()])
        );
        let netstat = "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes\nlo0 16384 link#1 aa 1 0 100 1 0 200\nen0 1500 link#4 aa 10 0 1000 11 0 2000\nen1 1500 link#5 aa 20 0 2000 21 0 4000\nbridge0 1500 link#6 aa 30 0 3000 31 0 6000\nbridge0 1500 inet aa 30 0 3000 31 0 6000\nutun4 9000 link#7 aa 40 0 5000 41 0 7000\n";
        assert_eq!(
            super::macos::parse_netstat_with_bridges_fixture(netstat, &members),
            Some((9000, 15000))
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn nfs_socket_totals_include_only_established_nfs_connections() {
        let input = "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat\n\
tcp4 0 0 192.0.2.2.50000 192.0.2.5.2049 ESTABLISHED 1000 2000 1 1\n\
tcp4 0 0 192.0.2.2.50001 192.0.2.5.2049 ESTABLISHED 300 400 1 1\n\
tcp4 0 0 *.2049 *.* LISTEN 9 10 1 1\n\
tcp4 0 0 192.0.2.2.50002 192.0.2.8.445 ESTABLISHED 5000 6000 1 1\n";
        assert_eq!(
            super::macos::parse_nfs_socket_totals_fixture(input),
            Some((1300, 2400))
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn cpu_utilization_uses_logical_cpu_scale_and_rejects_resets() {
        assert_eq!(
            super::macos::cpu_utilization_fixture((100, 100, 8), (200, 900, 8)),
            Some(100.0)
        );
        assert_eq!(
            super::macos::cpu_utilization_fixture((100, 100, 8), (900, 900, 8)),
            Some(800.0)
        );
        assert_eq!(
            super::macos::cpu_utilization_fixture((500, 700, 8), (1, 2, 8)),
            None
        );
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn disk_counters_sum_only_storage_driver_statistics() {
        let input = "    \"Statistics\" = {\"Bytes (Read)\"=1100,\"Bytes (Write)\"=2200}\n    \"Statistics\" = {\"Bytes (Read)\"=300,\"Bytes (Write)\"=400}\n";
        assert_eq!(super::macos::parse_ioreg_fixture(input), Some((1400, 2600)));
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn disk_capacity_uses_root_and_only_top_level_local_volume_mounts() {
        let (system_disk, external_disks) = super::macos::disk_capacity_sample();

        let system_disk = system_disk.expect("root filesystem capacity should be available");
        assert_eq!(system_disk.mount_point, "/");
        assert!(system_disk.total_bytes > 0);
        assert!(system_disk.used_bytes <= system_disk.total_bytes);
        assert!(external_disks.len() <= 8);
        assert!(external_disks.iter().all(|disk| {
            super::macos::is_external_volume_mount(&disk.mount_point)
                && disk.total_bytes > 0
                && disk.used_bytes <= disk.total_bytes
        }));
        assert!(super::macos::is_external_volume_mount("/Volumes/archive"));
        assert!(!super::macos::is_external_volume_mount("/Volumes"));
        assert!(!super::macos::is_external_volume_mount(
            "/Volumes/data/nested"
        ));
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn filesystem_capacity_resolves_the_mount_containing_a_path() {
        let disk = super::filesystem_capacity(std::path::Path::new("/"))
            .expect("the root filesystem should expose capacity");

        assert_eq!(disk.mount_point, "/");
        assert!(disk.total_bytes > 0);
        assert!(disk.used_bytes <= disk.total_bytes);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn filesystem_capacity_follows_symlinked_mount_aliases() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("macluster-capacity-alias-{}", std::process::id()));
        let real = root.join("real");
        let alias = root.join("alias");
        std::fs::create_dir_all(&real).unwrap();
        let _ = std::fs::remove_file(&alias);
        symlink(&real, &alias).unwrap();
        let root_capacity = super::DiskCapacity {
            mount_point: "/".into(),
            used_bytes: 10,
            total_bytes: 100,
        };
        let target_capacity = super::DiskCapacity {
            mount_point: real.to_string_lossy().into_owned(),
            used_bytes: 20,
            total_bytes: 200,
        };
        let mounted = vec![
            ("/".to_owned(), Some(root_capacity)),
            (
                real.to_string_lossy().into_owned(),
                Some(target_capacity.clone()),
            ),
        ];

        assert_eq!(
            super::macos::capacity_for_path_from_mounts(&alias, &mounted),
            Some(target_capacity)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn filesystem_capacity_does_not_fall_back_to_root_for_missing_paths() {
        let missing = std::env::temp_dir().join(format!(
            "macluster-missing-capacity-{}-{}",
            std::process::id(),
            super::now_ms()
        ));

        assert_eq!(super::filesystem_capacity(&missing), None);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn filesystem_capacity_uses_mount_inventory_without_touching_an_unresponsive_mount() {
        let mount_point = std::env::temp_dir()
            .join(format!(
                "macluster-unresponsive-capacity-{}",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let capacity = super::DiskCapacity {
            mount_point: mount_point.clone(),
            used_bytes: 20,
            total_bytes: 200,
        };
        let mounted = vec![
            (
                "/".to_owned(),
                Some(super::DiskCapacity {
                    mount_point: "/".into(),
                    used_bytes: 10,
                    total_bytes: 100,
                }),
            ),
            (mount_point.clone(), Some(capacity.clone())),
        ];

        assert_eq!(
            super::macos::capacity_for_path_from_mounts(
                &std::path::Path::new(&mount_point).join("nested/project"),
                &mounted,
            ),
            Some(capacity),
            "mount containment must come from getfsstat inventory instead of canonicalize()"
        );
    }

    #[test]
    fn unavailable_metrics_are_not_reported_as_zero() {
        let snapshot = super::unavailable(1, "unsupported");
        assert_eq!(snapshot.cpu_percent, None);
        assert_eq!(snapshot.memory_used_bytes, None);
        assert_eq!(snapshot.cpu_temp_celsius, None);
        assert!(!snapshot.errors.is_empty());
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn native_sampler_subprocess() {
        const CHILD: &str = "MACLUSTER_METRICS_SAMPLER_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let snapshot = super::sample_local();
            match snapshot.cpu_temp_celsius {
                Some(value) => {
                    assert!(value.is_finite() && value > 0.0 && value < 150.0);
                    assert!(!snapshot.errors.contains_key("cpu_temp"));
                }
                None => assert!(snapshot.errors.contains_key("cpu_temp")),
            }
            match snapshot.gpu_percent {
                Some(value) => {
                    assert!(value.is_finite() && (0.0..=100.0).contains(&value));
                    assert!(snapshot.gpu_source.is_some());
                    assert!(snapshot.gpu_age_ms.is_some());
                    assert!(snapshot.gpu_window_ms.is_some_and(|window| window > 0));
                }
                None => assert!(snapshot.errors.contains_key("gpu")),
            }
            println!(
                "METRIC_SAMPLER_OK timestamp={} gpu={:?} gpu_source={:?} gpu_age_ms={:?} gpu_window_ms={:?} gpu_error={:?}",
                snapshot.sampled_unix_ms,
                snapshot.gpu_percent,
                snapshot.gpu_source,
                snapshot.gpu_age_ms,
                snapshot.gpu_window_ms,
                snapshot.errors.get("gpu"),
            );
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::native_sampler_subprocess", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "sampler child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("METRIC_SAMPLER_OK"));
        println!("{}", String::from_utf8_lossy(&output.stdout).trim());
    }
}
