//! Graceful-restart restart marker schema, validation, and reader/writer
//! serialization shared by the daemon and the bench/fuzz library target.

use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::PinnedRuntimeStateDirectory;

pub(crate) const GR_RESTART_MARKER_V1: u8 = 1;
pub(crate) const GR_RESTART_MARKER_V2: u8 = 2;
pub(crate) const GR_RESTART_MARKER_V3: u8 = 3;
pub(crate) const GR_RESTART_MARKER_FILE: &str = "gr-restart.toml";
pub(crate) const MAX_GR_RESTART_MARKER_BYTES: u64 = 4096;
pub(crate) const MAX_CHECKPOINT_GENERATION_BYTES: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrRestartMarker {
    pub(crate) version: u8,
    pub(crate) expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checkpoint_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) time_namespace_dev: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) time_namespace_ino: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) boottime_offset_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) boottime_offset_nanos: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at_boottime_ms: Option<i64>,
    /// Only in the forwarding-loss files: the whole time from write to expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrRestartClockDomain {
    pub(crate) boot_id: String,
    pub(crate) time_namespace_dev: u64,
    pub(crate) time_namespace_ino: u64,
    pub(crate) boottime_offset_secs: i64,
    pub(crate) boottime_offset_nanos: u32,
    pub(crate) expires_at_boottime_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidGrRestartMarker {
    pub(crate) version: u8,
    pub(crate) expires_at: SystemTime,
    /// Present for generation-bound marker v2 or v3. Checkpoint publication
    /// records this binding, but startup has no cache load or route-serving
    /// behavior.
    pub(crate) checkpoint_generation: Option<String>,
    pub(crate) clock_domain: Option<GrRestartClockDomain>,
    pub(crate) duration: Option<Duration>,
    /// SHA-256 of the exact bounded bytes read from the pinned marker entry.
    /// `None` only for values validated directly in unit tests before storage.
    pub(crate) storage_sha256: Option<[u8; 32]>,
}

pub(crate) fn canonical_boot_id(value: &str) -> Result<String, String> {
    let parsed =
        uuid::Uuid::parse_str(value).map_err(|error| format!("invalid boot ID: {error}"))?;
    let canonical = parsed.hyphenated().to_string();
    if value != canonical {
        return Err("boot ID is not canonical lowercase hyphenated UUID text".to_string());
    }
    Ok(canonical)
}

pub(crate) fn valid_checkpoint_generation(generation: &str) -> bool {
    !generation.is_empty()
        && generation.len() <= MAX_CHECKPOINT_GENERATION_BYTES
        && !generation.chars().any(char::is_control)
}

pub(crate) fn validate_gr_restart_marker(
    marker: GrRestartMarker,
) -> Result<ValidGrRestartMarker, String> {
    let clock_fields = [
        marker.boot_id.is_some(),
        marker.time_namespace_dev.is_some(),
        marker.time_namespace_ino.is_some(),
        marker.boottime_offset_secs.is_some(),
        marker.boottime_offset_nanos.is_some(),
        marker.expires_at_boottime_ms.is_some(),
    ];
    let has_any_clock_field = clock_fields.iter().any(|present| *present);
    let has_all_clock_fields = clock_fields.iter().all(|present| *present);
    match marker.version {
        GR_RESTART_MARKER_V1 if marker.checkpoint_generation.is_none() && !has_any_clock_field => {}
        GR_RESTART_MARKER_V1 => {
            return Err(
                "restart marker v1 must not carry a checkpoint generation or v3 clock fields"
                    .to_string(),
            );
        }
        GR_RESTART_MARKER_V2 if !has_any_clock_field => {
            let generation = marker
                .checkpoint_generation
                .as_deref()
                .ok_or_else(|| "restart marker v2 is missing checkpoint_generation".to_string())?;
            if !valid_checkpoint_generation(generation) {
                return Err("restart marker v2 has an invalid checkpoint_generation".to_string());
            }
        }
        GR_RESTART_MARKER_V2 => {
            return Err("restart marker v2 must not carry v3 clock fields".to_string());
        }
        GR_RESTART_MARKER_V3 if !has_all_clock_fields => {
            return Err("restart marker v3 requires all clock-domain fields".to_string());
        }
        GR_RESTART_MARKER_V3 => {
            if marker
                .checkpoint_generation
                .as_deref()
                .is_some_and(|generation| !valid_checkpoint_generation(generation))
            {
                return Err("restart marker v3 has an invalid checkpoint_generation".to_string());
            }
        }
        version => {
            return Err(format!(
                "unsupported marker version {version} (expected {GR_RESTART_MARKER_V1}, {GR_RESTART_MARKER_V2}, or {GR_RESTART_MARKER_V3})"
            ));
        }
    }
    let expires_at = UNIX_EPOCH
        .checked_add(Duration::from_secs(marker.expires_at_unix))
        .ok_or_else(|| "marker expiry overflows system clock".to_string())?;
    let clock_domain = if marker.version == GR_RESTART_MARKER_V3 {
        let boot_id = marker.boot_id.expect("v3 field presence checked");
        canonical_boot_id(&boot_id)?;
        let time_namespace_dev = u64::try_from(
            marker
                .time_namespace_dev
                .expect("v3 field presence checked"),
        )
        .map_err(|_| "restart marker v3 time namespace device must be nonnegative")?;
        let time_namespace_ino = u64::try_from(
            marker
                .time_namespace_ino
                .expect("v3 field presence checked"),
        )
        .map_err(|_| "restart marker v3 time namespace inode must be nonnegative")?;
        let boottime_offset_nanos = marker
            .boottime_offset_nanos
            .expect("v3 field presence checked");
        let expires_at_boottime_ms = u64::try_from(
            marker
                .expires_at_boottime_ms
                .expect("v3 field presence checked"),
        )
        .map_err(|_| "restart marker v3 boottime expiry must be nonnegative")?;
        if boottime_offset_nanos >= 1_000_000_000 {
            return Err("restart marker v3 has invalid boottime offset nanoseconds".to_string());
        }
        Some(GrRestartClockDomain {
            boot_id,
            time_namespace_dev,
            time_namespace_ino,
            boottime_offset_secs: marker
                .boottime_offset_secs
                .expect("v3 field presence checked"),
            boottime_offset_nanos,
            expires_at_boottime_ms,
        })
    } else {
        None
    };
    Ok(ValidGrRestartMarker {
        version: marker.version,
        expires_at,
        checkpoint_generation: marker.checkpoint_generation,
        clock_domain,
        duration: marker.duration_ms.map(Duration::from_millis),
        storage_sha256: None,
    })
}

pub(crate) fn parse_gr_restart_marker(content: &str) -> Result<ValidGrRestartMarker, String> {
    let marker: GrRestartMarker = toml::from_str(content).map_err(|error| error.to_string())?;
    let mut validated = validate_gr_restart_marker(marker)?;
    validated.storage_sha256 = Some(Sha256::digest(content.as_bytes()).into());
    Ok(validated)
}

pub(crate) fn encode_gr_restart_marker(marker: &GrRestartMarker) -> Result<String, String> {
    toml::to_string(marker).map_err(|error| error.to_string())
}

pub(crate) fn read_gr_restart_marker_file(
    directory: &PinnedRuntimeStateDirectory,
) -> Result<Option<ValidGrRestartMarker>, String> {
    let marker = read_named_marker(directory, GR_RESTART_MARKER_FILE)?;
    if marker
        .as_ref()
        .is_some_and(|marker| marker.duration.is_some())
    {
        return Err("restart marker must not carry duration_ms".to_string());
    }
    Ok(marker)
}

pub(crate) fn read_named_marker(
    directory: &PinnedRuntimeStateDirectory,
    name: &str,
) -> Result<Option<ValidGrRestartMarker>, String> {
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;
    use nix::unistd::geteuid;

    let fd = match openat(
        &directory.file,
        name,
        OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let file = std::fs::File::from(fd);
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err("restart marker has unsafe type, owner, or mode".to_string());
    }
    if metadata.len() > MAX_GR_RESTART_MARKER_BYTES {
        return Err(format!(
            "restart marker exceeds the {MAX_GR_RESTART_MARKER_BYTES}-byte cap"
        ));
    }
    let mut content = String::new();
    file.take(MAX_GR_RESTART_MARKER_BYTES.saturating_add(1))
        .read_to_string(&mut content)
        .map_err(|error| error.to_string())?;
    if u64::try_from(content.len()).unwrap_or(u64::MAX) > MAX_GR_RESTART_MARKER_BYTES {
        return Err(format!(
            "restart marker exceeds the {MAX_GR_RESTART_MARKER_BYTES}-byte cap"
        ));
    }
    parse_gr_restart_marker(&content).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrRestartClockSample {
    pub(crate) boot_id: String,
    pub(crate) time_namespace_dev: u64,
    pub(crate) time_namespace_ino: u64,
    pub(crate) boottime_offset_secs: i64,
    pub(crate) boottime_offset_nanos: u32,
    pub(crate) boottime_ms: u64,
}

pub(crate) fn parse_boottime_offset(content: &str) -> Result<(i64, u32), String> {
    let mut boottime = None;
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let Some(clock) = fields.next() else {
            continue;
        };
        if clock != "boottime" {
            continue;
        }
        if boottime.is_some() {
            return Err("time namespace offsets contain duplicate boottime lines".to_string());
        }
        let seconds = fields
            .next()
            .ok_or_else(|| "time namespace boottime offset is missing seconds".to_string())?
            .parse::<i64>()
            .map_err(|error| format!("invalid boottime offset seconds: {error}"))?;
        let nanoseconds = fields
            .next()
            .ok_or_else(|| "time namespace boottime offset is missing nanoseconds".to_string())?
            .parse::<u32>()
            .map_err(|error| format!("invalid boottime offset nanoseconds: {error}"))?;
        if fields.next().is_some() {
            return Err("time namespace boottime offset has extra fields".to_string());
        }
        if nanoseconds >= 1_000_000_000 {
            return Err(
                "time namespace boottime nanoseconds are outside 0..1,000,000,000".to_string(),
            );
        }
        boottime = Some((seconds, nanoseconds));
    }
    boottime.ok_or_else(|| "time namespace offsets do not contain boottime".to_string())
}

#[cfg(target_os = "linux")]
pub(crate) fn sample_gr_restart_clock() -> Result<GrRestartClockSample, String> {
    let boot_id = read_boot_id()?;
    let metadata = std::fs::metadata("/proc/self/ns/time")
        .map_err(|error| format!("failed to inspect time namespace: {error}"))?;
    let offsets = std::fs::read_to_string("/proc/self/timens_offsets")
        .map_err(|error| format!("failed to read time namespace offsets: {error}"))?;
    let (boottime_offset_secs, boottime_offset_nanos) = parse_boottime_offset(&offsets)?;
    let boottime_ms = read_boottime_ms()?;

    Ok(GrRestartClockSample {
        boot_id,
        time_namespace_dev: metadata.dev(),
        time_namespace_ino: metadata.ino(),
        boottime_offset_secs,
        boottime_offset_nanos,
        boottime_ms,
    })
}

/// Boot time of the host in milliseconds, even inside a container with its
/// own clock offset. Unlike the restart marker, this has to work on kernels
/// without time namespaces: there the offset is always zero.
#[cfg(target_os = "linux")]
pub(crate) fn host_boottime_ms() -> Result<u64, String> {
    // The caller compares times of one boot only.
    read_boot_id()?;
    let (seconds, nanoseconds) = boottime_offset_at(std::path::Path::new("/proc/self"))?;
    u64::try_from(
        i128::from(read_boottime_ms()?)
            - i128::from(seconds) * 1000
            - i128::from(nanoseconds / 1_000_000),
    )
    .map_err(|_| "the host boot time is negative".to_string())
}

fn boottime_offset_at(process: &std::path::Path) -> Result<(i64, u32), String> {
    let namespaces = process.join("ns");
    std::fs::metadata(&namespaces)
        .map_err(|error| format!("failed to inspect namespaces: {error}"))?;
    match std::fs::metadata(namespaces.join("time")) {
        Ok(_) => {}
        // The kernel lists every namespace type that it has.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(format!("failed to inspect time namespace: {error}")),
    }
    let offsets = std::fs::read_to_string(process.join("timens_offsets"))
        .map_err(|error| format!("failed to read time namespace offsets: {error}"))?;
    parse_boottime_offset(&offsets)
}

#[cfg(target_os = "linux")]
fn read_boot_id() -> Result<String, String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|error| format!("failed to read boot ID: {error}"))?;
    canonical_boot_id(raw.trim())
}

#[cfg(target_os = "linux")]
fn read_boottime_ms() -> Result<u64, String> {
    use nix::time::{ClockId, clock_gettime};

    let boottime = clock_gettime(ClockId::CLOCK_BOOTTIME)
        .map_err(|error| format!("failed to sample CLOCK_BOOTTIME: {error}"))?;
    let seconds = u64::try_from(boottime.tv_sec())
        .map_err(|_| "CLOCK_BOOTTIME returned negative seconds".to_string())?;
    let nanoseconds = u32::try_from(boottime.tv_nsec())
        .map_err(|_| "CLOCK_BOOTTIME returned invalid nanoseconds".to_string())?;
    if nanoseconds >= 1_000_000_000 {
        return Err("CLOCK_BOOTTIME nanoseconds are outside 0..1,000,000,000".to_string());
    }
    seconds
        .checked_mul(1_000)
        .and_then(|milliseconds| milliseconds.checked_add(u64::from(nanoseconds / 1_000_000)))
        .ok_or_else(|| "CLOCK_BOOTTIME overflows milliseconds".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kernel_without_time_namespaces_has_no_boot_time_offset() {
        let process = tempfile::tempdir().unwrap();
        let root = process.path();
        // No list of namespace types: nothing proves that the type is absent.
        assert!(boottime_offset_at(root).is_err());
        std::fs::create_dir(root.join("ns")).unwrap();
        assert_eq!(boottime_offset_at(root), Ok((0, 0)));
        // With the type, its offsets have to be readable and valid.
        std::fs::write(root.join("ns/time"), "").unwrap();
        assert!(boottime_offset_at(root).is_err());
        std::fs::write(root.join("timens_offsets"), "monotonic 0 0\n").unwrap();
        assert!(boottime_offset_at(root).is_err());
        std::fs::write(
            root.join("timens_offsets"),
            "monotonic 0 0\nboottime 7 9000000\n",
        )
        .unwrap();
        assert_eq!(boottime_offset_at(root), Ok((7, 9_000_000)));
    }
}
