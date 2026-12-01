// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live read-only OS host and process identifier evidence collection for
//! `host-identifier:v0` and `process-identifier:v0`.
//!
//! Security and authority boundaries:
//! - Raw machine IDs, DMI UUIDs, and IOPlatformUUID values are validated,
//!   hashed into `sha256:` tokens via `sysprims-evidence`, and discarded
//!   immediately; raw source values are never stored in structs or emitted in
//!   payloads, reports, or error messages.
//! - Linux file reads use `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat`
//!   regular-file verification (`S_IFREG`), and bounded reads.
//! - macOS `IOPlatformUUID` reads spawn `/usr/sbin/ioreg` by absolute path
//!   with a strictly cleared environment (`LC_ALL=C` only — no inherited
//!   `PATH`, `DYLD_*`, or `LD_PRELOAD`), bounded stdout, and a wall-clock
//!   timeout.
//! - Windows is not qualified in `v0.5.2` and emits `unsupported` with
//!   `windows-collector-not-qualified`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sysprims_evidence::{
    build_observation_only_report_envelope, canonical_sha256_value, derive_host_composite,
    derive_observed_host_source, parse_strict_utc_unix, to_canonical_json_bytes,
    validate_host_identifier_payload, validate_host_source_value,
    validate_identifier_report_admission, validate_namespace, HostSource, IdentifierRefusal,
    ObservedHostIdentifier, ReportProducer, SourceFileKind, HOST_IDENTIFIER_PROFILE_ID,
    HOST_IDENTIFIER_PROFILE_REVISION,
};
use thiserror::Error;
use time::OffsetDateTime;

/// Collector version string shared across Rust and pure-Go host collectors.
pub const HOST_COLLECTOR_NAME: &str = "sysprims";
/// Collector version string embedded in `collector.version` and `producer.revision`.
pub const HOST_COLLECTOR_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum stdout bytes accepted from `/usr/sbin/ioreg`.
pub const MAX_IOREG_STDOUT_BYTES: usize = 65_536;
/// Wall-clock timeout for `/usr/sbin/ioreg` execution.
#[cfg(target_os = "macos")]
const IOREG_TIMEOUT: Duration = Duration::from_secs(5);

const ALL_ZERO_SHA256: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

const VALID_HOST_SUBJECT_KINDS: &[&str] = &[
    "physical-device",
    "os-installation",
    "virtual-machine",
    "container",
];

/// Deterministic, non-zero release-label `producer.revision` digest shared across
/// Rust and pure-Go `sysprims` host collectors
/// (`sha256("sysprims/host-identifier-collector/" + version)`).
///
/// This identifies the collector release version rather than an exact source
/// commit; callers requiring commit-level provenance should set an explicit
/// `producer_revision` on [`HostCollectionOptions`].
pub fn default_host_producer_revision() -> String {
    let mut h = Sha256::new();
    h.update(b"sysprims/host-identifier-collector/");
    h.update(HOST_COLLECTOR_VERSION.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Errors returned by [`collect_host_identifier`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostCollectionError {
    #[error("invalid namespace: {0}")]
    InvalidNamespace(String),
    #[error("invalid host_subject_kind: {0}")]
    InvalidHostSubjectKind(String),
    #[error("invalid observed_at timestamp (expected YYYY-MM-DDTHH:MM:SSZ)")]
    InvalidObservedAt,
    #[error("invalid producer_revision (must be non-zero sha256:<64 lowercase hex>)")]
    InvalidProducerRevision,
    #[error("contract validation failed: {0}")]
    ContractViolation(String),
    #[error("canonicalization failed: {0}")]
    CanonicalizationFailed(String),
}

/// Options governing live host identifier collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCollectionOptions {
    /// Target namespace (non-empty UTF-8, `<= 512` Unicode scalars, no NUL).
    pub namespace: String,
    /// Closed `host_subject_kind` (`os-installation`, `physical-device`,
    /// `virtual-machine`, or `container`).
    pub host_subject_kind: String,
    /// Opt-in elevated Linux DMI probe (`/sys/class/dmi/id/product_uuid`).
    /// Defaults to `false` so default collection is unprivileged and
    /// privilege-invariant.
    pub probe_dmi_product_uuid: bool,
    /// Optional explicit UTC observation instant (`YYYY-MM-DDTHH:MM:SSZ`).
    /// Defaults to current UTC whole seconds.
    pub observed_at: Option<String>,
    /// Optional report ID (`^[a-z][a-z0-9-]{0,63}$`). Defaults to `"host-identifier"`.
    pub report_id: String,
    /// Build-pinned non-zero `producer.revision` (`sha256:<64 lowercase hex>`).
    pub producer_revision: String,
    /// Optional filesystem root override for Linux fixture testing.
    pub root_dir: Option<PathBuf>,
}

impl Default for HostCollectionOptions {
    fn default() -> Self {
        Self {
            namespace: "local/host".to_string(),
            host_subject_kind: "os-installation".to_string(),
            probe_dmi_product_uuid: false,
            observed_at: None,
            report_id: "host-identifier".to_string(),
            producer_revision: default_host_producer_revision(),
            root_dir: None,
        }
    }
}

/// Collected observation-only `host-identifier:v0` evidence and report envelope.
///
/// Raw host source values are never retained on this struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedHostEvidence {
    /// Observation-only `identity-evidence/v0` report envelope (`assessments: []`).
    pub report: Value,
    /// `host-identifier:v0` evidence payload referenced by `report.evidence[0].digest`.
    pub payload: Value,
    /// Derived composite host identifier when the required base-tier source was observed.
    pub composite: Option<ObservedHostIdentifier>,
    /// Derived per-source host identifiers for each observed source.
    pub sources: BTreeMap<HostSource, ObservedHostIdentifier>,
}

impl CollectedHostEvidence {
    /// Emit RFC 8785 canonical JSON bytes for the observation-only report envelope.
    pub fn to_canonical_report_bytes(&self) -> Result<Vec<u8>, HostCollectionError> {
        to_canonical_json_bytes(&self.report)
            .map_err(|e| HostCollectionError::CanonicalizationFailed(e.code))
    }

    /// Emit RFC 8785 canonical JSON bytes for the `host-identifier:v0` payload.
    pub fn to_canonical_payload_bytes(&self) -> Result<Vec<u8>, HostCollectionError> {
        to_canonical_json_bytes(&self.payload)
            .map_err(|e| HostCollectionError::CanonicalizationFailed(e.code))
    }

    /// Return the RFC 9562 UUIDv8 display projection of the composite identifier,
    /// if a composite was derived.
    pub fn composite_uuid_v8(&self) -> Result<Option<String>, IdentifierRefusal> {
        match &self.composite {
            Some(c) => c.to_uuid_v8().map(Some),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone)]
enum ProbeOutcome {
    Observed {
        raw_canonical: String,
    },
    Unavailable {
        status: &'static str,
        reason: String,
    },
}

#[derive(Debug, Clone)]
enum BootIdOutcome {
    Observed(String),
    Unavailable {
        status: &'static str,
        reason: String,
    },
}

/// Collect live `host-identifier:v0` evidence for the current host platform.
pub fn collect_host_identifier(
    opts: &HostCollectionOptions,
) -> Result<CollectedHostEvidence, HostCollectionError> {
    validate_options(opts)?;
    let observed_at = resolve_observed_at(opts.observed_at.as_deref())?;

    if let Some(ref root) = opts.root_dir {
        return collect_linux_host_from_root(root, opts, &observed_at);
    }

    #[cfg(target_os = "linux")]
    {
        collect_linux_host_from_root(Path::new("/"), opts, &observed_at)
    }
    #[cfg(target_os = "macos")]
    {
        collect_macos_host_live(opts, &observed_at)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        collect_windows_unsupported(opts, &observed_at)
    }
}

/// Collect Linux `host-identifier:v0` evidence from an explicit root directory
/// (used both for live `/` on Linux and cross-platform fake-root negative-control tests).
pub fn collect_linux_host_from_root(
    root: &Path,
    opts: &HostCollectionOptions,
    observed_at: &str,
) -> Result<CollectedHostEvidence, HostCollectionError> {
    validate_options(opts)?;
    if parse_strict_utc_unix(observed_at).is_none() {
        return Err(HostCollectionError::InvalidObservedAt);
    }

    let machine_id_probe = probe_linux_machine_id(root);
    let dmi_probe = if opts.probe_dmi_product_uuid {
        probe_linux_dmi_product_uuid(root)
    } else {
        ProbeOutcome::Unavailable {
            status: "not-probed",
            reason: "elevated-source-not-requested".to_string(),
        }
    };
    let boot_id = probe_linux_boot_id(root);

    assemble_host_evidence(
        opts,
        observed_at,
        "linux",
        "linux-host-observer",
        vec![
            (HostSource::MachineId, machine_id_probe),
            (HostSource::DmiProductUuid, dmi_probe),
        ],
        boot_id,
    )
}

#[cfg(target_os = "macos")]
fn collect_macos_host_live(
    opts: &HostCollectionOptions,
    observed_at: &str,
) -> Result<CollectedHostEvidence, HostCollectionError> {
    let io_probe = probe_macos_io_platform_uuid();
    let boot_id = probe_macos_boot_id();
    assemble_host_evidence(
        opts,
        observed_at,
        "macos",
        "macos-host-observer",
        vec![(HostSource::IoPlatformUuid, io_probe)],
        boot_id,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn collect_windows_unsupported(
    opts: &HostCollectionOptions,
    observed_at: &str,
) -> Result<CollectedHostEvidence, HostCollectionError> {
    let reason = "windows-collector-not-qualified".to_string();
    assemble_host_evidence(
        opts,
        observed_at,
        "windows",
        "windows-host-observer",
        vec![
            (
                HostSource::SmbiosUuid,
                ProbeOutcome::Unavailable {
                    status: "unsupported",
                    reason: reason.clone(),
                },
            ),
            (
                HostSource::MachineGuid,
                ProbeOutcome::Unavailable {
                    status: "unsupported",
                    reason: reason.clone(),
                },
            ),
        ],
        BootIdOutcome::Unavailable {
            status: "unsupported",
            reason,
        },
    )
}

/// Strictly parse `"IOPlatformUUID" = "<UUID>"` from `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`
/// stdout. Rejects missing keys, duplicate/ambiguous matches, or malformed lines.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_ioreg_io_platform_uuid(stdout: &str) -> Result<String, &'static str> {
    let mut found: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.contains("\"IOPlatformUUID\"") {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            return Err("malformed");
        };
        if lhs.trim() != "\"IOPlatformUUID\"" {
            continue;
        }
        let val = rhs.trim();
        let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            return Err("malformed");
        };
        if found.is_some() {
            return Err("ambiguous-io-platform-uuid");
        }
        found = Some(inner.to_string());
    }
    found.ok_or("io-platform-uuid-not-found")
}

#[cfg(target_os = "macos")]
fn probe_macos_io_platform_uuid() -> ProbeOutcome {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    let mut cmd = Command::new("/usr/sbin/ioreg");
    cmd.args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Place ioreg in its own process group so timeout/oversize cleanup kills
    // any descendant holding the stdout pipe writer.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return match e.kind() {
                std::io::ErrorKind::NotFound => ProbeOutcome::Unavailable {
                    status: "not-present",
                    reason: "ioreg-not-found".to_string(),
                },
                std::io::ErrorKind::PermissionDenied => ProbeOutcome::Unavailable {
                    status: "inaccessible",
                    reason: "ioreg-permission-denied".to_string(),
                },
                _ => ProbeOutcome::Unavailable {
                    status: "error",
                    reason: "ioreg-spawn-failed".to_string(),
                },
            };
        }
    };

    let kill_and_reap = |child: &mut std::process::Child| {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };

    let Some(stdout) = child.stdout.take() else {
        kill_and_reap(&mut child);
        return ProbeOutcome::Unavailable {
            status: "error",
            reason: "ioreg-stdout-unavailable".to_string(),
        };
    };

    let fd = stdout.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let deadline = Instant::now() + IOREG_TIMEOUT;
    let mut raw_bytes = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut read_outcome: Result<(), &'static str> = Ok(());

    loop {
        let now = Instant::now();
        if now >= deadline {
            read_outcome = Err("ioreg-timeout");
            break;
        }
        let remaining_ms = (deadline - now).as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            read_outcome = Err("ioreg-read-failed");
            break;
        }
        if prc == 0 {
            read_outcome = Err("ioreg-timeout");
            break;
        }
        let n = unsafe { libc::read(fd, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len()) };
        if n > 0 {
            raw_bytes.extend_from_slice(&tmp[..n as usize]);
            if raw_bytes.len() > MAX_IOREG_STDOUT_BYTES {
                read_outcome = Err("oversize");
                break;
            }
        } else if n == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                continue;
            }
            read_outcome = Err("ioreg-read-failed");
            break;
        }
    }

    // Close our read endpoint before reaping so no writer can stall.
    drop(stdout);

    if let Err(reason) = read_outcome {
        kill_and_reap(&mut child);
        return ProbeOutcome::Unavailable {
            status: "error",
            reason: reason.to_string(),
        };
    }

    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_and_reap(&mut child);
                    break Err("ioreg-timeout");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                kill_and_reap(&mut child);
                break Err("ioreg-wait-failed");
            }
        }
    };

    let exit_status = match exit_status {
        Ok(st) => st,
        Err(reason) => {
            return ProbeOutcome::Unavailable {
                status: "error",
                reason: reason.to_string(),
            };
        }
    };

    if !exit_status.success() {
        return ProbeOutcome::Unavailable {
            status: "error",
            reason: "ioreg-exit-nonzero".to_string(),
        };
    }

    let Ok(text) = std::str::from_utf8(&raw_bytes) else {
        return ProbeOutcome::Unavailable {
            status: "error",
            reason: "malformed".to_string(),
        };
    };

    let raw_uuid = match parse_ioreg_io_platform_uuid(text) {
        Ok(u) => u,
        Err(reason) => {
            return ProbeOutcome::Unavailable {
                status: "error",
                reason: reason.to_string(),
            };
        }
    };

    match validate_host_source_value(
        HostSource::IoPlatformUuid,
        &raw_uuid,
        SourceFileKind::Regular,
    ) {
        Ok(canonical) => ProbeOutcome::Observed {
            raw_canonical: canonical,
        },
        Err(refusal) => ProbeOutcome::Unavailable {
            status: "error",
            reason: refusal.as_str().to_string(),
        },
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_boot_id() -> BootIdOutcome {
    match super::macos::read_boot_session_uuid_lenient() {
        Ok(uuid) => BootIdOutcome::Observed(uuid),
        Err(reason) => BootIdOutcome::Unavailable {
            status: "error",
            reason,
        },
    }
}

fn probe_linux_machine_id(root: &Path) -> ProbeOutcome {
    match read_bounded_regular_file_strict_ancestors(
        root,
        &["etc"],
        "machine-id",
        HostSource::MachineId.max_bytes(),
    ) {
        FileReadOutcome::NotPresent => {
            let res = read_bounded_regular_file_strict_ancestors(
                root,
                &["var", "lib", "dbus"],
                "machine-id",
                HostSource::MachineId.max_bytes(),
            );
            outcome_to_source_probe(res, HostSource::MachineId)
        }
        other => outcome_to_source_probe(other, HostSource::MachineId),
    }
}

fn probe_linux_dmi_product_uuid(root: &Path) -> ProbeOutcome {
    let res = read_bounded_regular_file_confined_dir(
        root,
        Path::new("sys/class/dmi/id"),
        "product_uuid",
        HostSource::DmiProductUuid.max_bytes(),
    );
    outcome_to_source_probe(res, HostSource::DmiProductUuid)
}

fn outcome_to_source_probe(res: FileReadOutcome, source: HostSource) -> ProbeOutcome {
    match res {
        FileReadOutcome::Ok(bytes) => {
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return ProbeOutcome::Unavailable {
                    status: "error",
                    reason: "malformed".to_string(),
                };
            };
            match validate_host_source_value(source, text, SourceFileKind::Regular) {
                Ok(canonical) => ProbeOutcome::Observed {
                    raw_canonical: canonical,
                },
                Err(refusal) => ProbeOutcome::Unavailable {
                    status: "error",
                    reason: refusal.as_str().to_string(),
                },
            }
        }
        FileReadOutcome::NotPresent => ProbeOutcome::Unavailable {
            status: "not-present",
            reason: "source-file-not-present".to_string(),
        },
        FileReadOutcome::Inaccessible => ProbeOutcome::Unavailable {
            status: "inaccessible",
            reason: "source-file-inaccessible".to_string(),
        },
        FileReadOutcome::SymlinkOrNonRegular => ProbeOutcome::Unavailable {
            status: "error",
            reason: "symlink-or-non-regular".to_string(),
        },
        FileReadOutcome::Oversize => ProbeOutcome::Unavailable {
            status: "error",
            reason: "oversize".to_string(),
        },
        FileReadOutcome::Error(r) => ProbeOutcome::Unavailable {
            status: "error",
            reason: r.to_string(),
        },
    }
}

fn probe_linux_boot_id(root: &Path) -> BootIdOutcome {
    match read_bounded_regular_file_strict_ancestors(
        root,
        &["proc", "sys", "kernel", "random"],
        "boot_id",
        128,
    ) {
        FileReadOutcome::Ok(bytes) => {
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return BootIdOutcome::Unavailable {
                    status: "error",
                    reason: "invalid-boot-id".to_string(),
                };
            };
            let trimmed = text.strip_suffix('\n').unwrap_or(text);
            if is_canonical_lower_uuid(trimmed) {
                BootIdOutcome::Observed(trimmed.to_string())
            } else {
                BootIdOutcome::Unavailable {
                    status: "error",
                    reason: "invalid-boot-id".to_string(),
                }
            }
        }
        FileReadOutcome::NotPresent => BootIdOutcome::Unavailable {
            status: "not-present",
            reason: "boot-id-not-present".to_string(),
        },
        FileReadOutcome::Inaccessible => BootIdOutcome::Unavailable {
            status: "inaccessible",
            reason: "boot-id-inaccessible".to_string(),
        },
        FileReadOutcome::SymlinkOrNonRegular => BootIdOutcome::Unavailable {
            status: "error",
            reason: "symlink-or-non-regular".to_string(),
        },
        FileReadOutcome::Oversize => BootIdOutcome::Unavailable {
            status: "error",
            reason: "oversize".to_string(),
        },
        FileReadOutcome::Error(r) => BootIdOutcome::Unavailable {
            status: "error",
            reason: r.to_string(),
        },
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
enum FileReadOutcome {
    Ok(Vec<u8>),
    NotPresent,
    Inaccessible,
    SymlinkOrNonRegular,
    Oversize,
    Error(&'static str),
}

#[cfg(unix)]
fn map_open_errno(err: std::io::Error) -> FileReadOutcome {
    match err.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::ENOTDIR) => FileReadOutcome::NotPresent,
        Some(libc::EACCES) | Some(libc::EPERM) => FileReadOutcome::Inaccessible,
        Some(libc::ELOOP) | Some(libc::EISDIR) | Some(libc::ENXIO) => {
            FileReadOutcome::SymlinkOrNonRegular
        }
        _ => FileReadOutcome::Error("open-failed"),
    }
}

#[cfg(unix)]
fn read_open_regular_fd(fd: libc::c_int, max_bytes: usize) -> FileReadOutcome {
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return FileReadOutcome::Error("fstat-failed");
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return FileReadOutcome::SymlinkOrNonRegular;
    }

    let mut buf = Vec::with_capacity((max_bytes + 1).min(4096));
    let mut limited = (&mut file).take((max_bytes + 1) as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return FileReadOutcome::Error("read-failed");
    }
    if buf.len() > max_bytes {
        return FileReadOutcome::Oversize;
    }
    FileReadOutcome::Ok(buf)
}

#[cfg(unix)]
fn read_bounded_regular_file_strict_ancestors(
    root: &Path,
    dirs: &[&str],
    filename: &str,
    max_bytes: usize,
) -> FileReadOutcome {
    use std::ffi::CString;
    use std::fs::File;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let Ok(c_root) = CString::new(root.as_os_str().as_bytes()) else {
        return FileReadOutcome::Error("invalid-path");
    };
    let root_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return map_open_errno(std::io::Error::last_os_error());
    }
    let mut cur_dir = unsafe { File::from_raw_fd(root_fd) };

    for &comp in dirs {
        let Ok(c_comp) = CString::new(comp) else {
            return FileReadOutcome::Error("invalid-path");
        };
        let next_fd = unsafe {
            libc::openat(
                cur_dir.as_raw_fd(),
                c_comp.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return map_open_errno(std::io::Error::last_os_error());
        }
        let next_file = unsafe { File::from_raw_fd(next_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next_fd, &mut st) } != 0 {
            return FileReadOutcome::Error("fstat-failed");
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return FileReadOutcome::SymlinkOrNonRegular;
        }
        cur_dir = next_file;
    }

    let Ok(c_file) = CString::new(filename) else {
        return FileReadOutcome::Error("invalid-path");
    };
    let fd = unsafe {
        libc::openat(
            cur_dir.as_raw_fd(),
            c_file.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return map_open_errno(std::io::Error::last_os_error());
    }
    read_open_regular_fd(fd, max_bytes)
}

#[cfg(unix)]
fn read_bounded_regular_file_confined_dir(
    root: &Path,
    rel_dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> FileReadOutcome {
    use std::collections::VecDeque;
    use std::ffi::CString;
    use std::fs::File;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    const MAX_SYMLINK_HOPS: usize = 8;

    let Ok(c_root) = CString::new(root.as_os_str().as_bytes()) else {
        return FileReadOutcome::Error("invalid-path");
    };
    let root_fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return map_open_errno(std::io::Error::last_os_error());
    }
    let mut stack: Vec<File> = vec![unsafe { File::from_raw_fd(root_fd) }];
    let mut queue: VecDeque<String> = rel_dir
        .to_string_lossy()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if stack.len() <= 1 {
                return FileReadOutcome::SymlinkOrNonRegular;
            }
            stack.pop();
            continue;
        }
        let Ok(c_comp) = CString::new(comp.as_bytes()) else {
            return FileReadOutcome::Error("invalid-path");
        };
        let cur_fd = stack.last().expect("root fd always present").as_raw_fd();
        let next_fd = unsafe {
            libc::openat(
                cur_fd,
                c_comp.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return FileReadOutcome::SymlinkOrNonRegular;
                }
                let mut link_buf = [0u8; 4096];
                let n = unsafe {
                    libc::readlinkat(
                        cur_fd,
                        c_comp.as_ptr(),
                        link_buf.as_mut_ptr() as *mut libc::c_char,
                        link_buf.len(),
                    )
                };
                if n <= 0 || (n as usize) >= link_buf.len() {
                    return FileReadOutcome::SymlinkOrNonRegular;
                }
                let Ok(target) = std::str::from_utf8(&link_buf[..n as usize]) else {
                    return FileReadOutcome::SymlinkOrNonRegular;
                };
                if target.starts_with('/') {
                    stack.truncate(1);
                }
                let target_comps: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                for tc in target_comps.into_iter().rev() {
                    queue.push_front(tc);
                }
                continue;
            }
            return map_open_errno(err);
        }
        let next_file = unsafe { File::from_raw_fd(next_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next_fd, &mut st) } != 0 {
            return FileReadOutcome::Error("fstat-failed");
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return FileReadOutcome::SymlinkOrNonRegular;
        }
        stack.push(next_file);
    }

    let Ok(c_file) = CString::new(filename) else {
        return FileReadOutcome::Error("invalid-path");
    };
    let dir_fd = stack.last().expect("root fd always present").as_raw_fd();
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_file.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return map_open_errno(std::io::Error::last_os_error());
    }
    read_open_regular_fd(fd, max_bytes)
}

#[cfg(not(unix))]
fn read_bounded_regular_file_strict_ancestors(
    _root: &Path,
    _dirs: &[&str],
    _filename: &str,
    _max_bytes: usize,
) -> FileReadOutcome {
    FileReadOutcome::Error("unsupported-platform")
}

#[cfg(not(unix))]
fn read_bounded_regular_file_confined_dir(
    _root: &Path,
    _rel_dir: &Path,
    _filename: &str,
    _max_bytes: usize,
) -> FileReadOutcome {
    FileReadOutcome::Error("unsupported-platform")
}

fn assemble_host_evidence(
    opts: &HostCollectionOptions,
    observed_at: &str,
    platform_family: &str,
    evidence_source_label: &str,
    probes: Vec<(HostSource, ProbeOutcome)>,
    boot_id: BootIdOutcome,
) -> Result<CollectedHostEvidence, HostCollectionError> {
    let host_subj_id = "host-local";
    let mut report_identifiers: Vec<Value> = Vec::new();
    let mut payload_sources: Vec<Value> = Vec::new();
    let mut derived_sources: BTreeMap<HostSource, ObservedHostIdentifier> = BTreeMap::new();
    let mut observed_raw: BTreeMap<HostSource, String> = BTreeMap::new();
    let mut probe_status_map: BTreeMap<HostSource, (&'static str, String)> = BTreeMap::new();

    for (src, outcome) in probes {
        match outcome {
            ProbeOutcome::Observed { raw_canonical } => {
                let ident = derive_observed_host_source(&opts.namespace, src, &raw_canonical)
                    .map_err(|e| HostCollectionError::ContractViolation(e.as_str().to_string()))?;
                let ident_id = format!("id-src-{}", src.as_str());
                report_identifiers.push(json!({
                    "id": ident_id,
                    "subject_ref": host_subj_id,
                    "namespace": ident.namespace,
                    "value": ident.value,
                    "derivation": {
                        "id": ident.derivation.id,
                        "revision": ident.derivation.revision,
                    },
                    "stability": ident.stability,
                    "clone_behavior": ident.clone_behavior,
                }));
                payload_sources.push(json!({
                    "source": src.as_str(),
                    "tier": src.tier(),
                    "status": "observed",
                    "identifier_ref": ident_id,
                }));
                derived_sources.insert(src, ident);
                observed_raw.insert(src, raw_canonical);
                probe_status_map.insert(src, ("observed", String::new()));
            }
            ProbeOutcome::Unavailable { status, reason } => {
                payload_sources.push(json!({
                    "source": src.as_str(),
                    "tier": src.tier(),
                    "status": status,
                    "reason": reason,
                }));
                probe_status_map.insert(src, (status, reason));
            }
        }
    }

    let (composite_ident, composite_json, ev_identifier_ref) = match platform_family {
        "linux" | "macos" => {
            let base_src = if platform_family == "linux" {
                HostSource::MachineId
            } else {
                HostSource::IoPlatformUuid
            };
            match derive_host_composite(&opts.namespace, platform_family, &observed_raw) {
                Ok(comp) => {
                    let comp_id = "id-host-composite".to_string();
                    report_identifiers.push(json!({
                        "id": comp_id,
                        "subject_ref": host_subj_id,
                        "namespace": comp.namespace,
                        "value": comp.value,
                        "derivation": {
                            "id": comp.derivation.id,
                            "revision": comp.derivation.revision,
                        },
                        "stability": comp.stability,
                        "clone_behavior": comp.clone_behavior,
                    }));
                    let comp_sources: Vec<&str> = comp.sources.iter().map(|s| s.as_str()).collect();
                    let comp_val = json!({
                        "status": "observed",
                        "identifier_ref": comp_id,
                        "sources": comp_sources,
                    });
                    (Some(comp), comp_val, Some(comp_id))
                }
                Err(_) => {
                    let (blocking_status, blocking_reason) = probe_status_map
                        .get(&base_src)
                        .cloned()
                        .unwrap_or(("error", "base-tier-source-unavailable".to_string()));
                    let comp_val = json!({
                        "status": blocking_status,
                        "sources": [base_src.as_str()],
                        "reason": if blocking_reason.is_empty() {
                            "base-tier-source-unavailable".to_string()
                        } else {
                            blocking_reason
                        },
                    });
                    (None, comp_val, None)
                }
            }
        }
        _ => (
            None,
            json!({
                "status": "unsupported",
                "sources": [],
                "reason": "windows-collector-not-qualified",
            }),
            None,
        ),
    };

    let boot_id_json = match boot_id {
        BootIdOutcome::Observed(uuid) => json!({
            "status": "observed",
            "value": uuid,
        }),
        BootIdOutcome::Unavailable { status, reason } => json!({
            "status": status,
            "reason": reason,
        }),
    };

    let payload = json!({
        "profile": {
            "id": HOST_IDENTIFIER_PROFILE_ID,
            "revision": HOST_IDENTIFIER_PROFILE_REVISION,
        },
        "observed_at": observed_at,
        "namespace": opts.namespace,
        "platform_family": platform_family,
        "host_subject_kind": opts.host_subject_kind,
        "sources": payload_sources,
        "composite": composite_json,
        "continuity": {
            "boot_id": boot_id_json,
        },
        "collector": {
            "name": HOST_COLLECTOR_NAME,
            "version": HOST_COLLECTOR_VERSION,
        },
    });

    validate_host_identifier_payload(&payload)
        .map_err(|e| HostCollectionError::ContractViolation(e.as_str().to_string()))?;

    let payload_digest = canonical_sha256_value(&payload)
        .map_err(|e| HostCollectionError::CanonicalizationFailed(e.code))?;

    let mut ev_rec = serde_json::Map::new();
    ev_rec.insert("id".to_string(), json!("ev-host-identifier"));
    ev_rec.insert("subject_ref".to_string(), json!(host_subj_id));
    if let Some(iref) = ev_identifier_ref {
        ev_rec.insert("identifier_ref".to_string(), json!(iref));
    }
    ev_rec.insert("method".to_string(), json!("os-observation"));
    ev_rec.insert("source".to_string(), json!(evidence_source_label));
    ev_rec.insert("collector".to_string(), json!(HOST_COLLECTOR_NAME));
    ev_rec.insert("collected_at".to_string(), json!(observed_at));
    ev_rec.insert(
        "format_profile".to_string(),
        json!({
            "id": HOST_IDENTIFIER_PROFILE_ID,
            "revision": HOST_IDENTIFIER_PROFILE_REVISION,
        }),
    );
    ev_rec.insert("digest".to_string(), json!(payload_digest));

    let report = build_observation_only_report_envelope(
        &opts.report_id,
        observed_at,
        &ReportProducer {
            name: HOST_COLLECTOR_NAME.to_string(),
            revision: opts.producer_revision.clone(),
        },
        vec![json!({
            "id": host_subj_id,
            "kind": opts.host_subject_kind,
        })],
        report_identifiers,
        vec![Value::Object(ev_rec)],
    );

    validate_identifier_report_admission(&report, &payload, HOST_IDENTIFIER_PROFILE_ID)
        .map_err(|e| HostCollectionError::ContractViolation(e.as_str().to_string()))?;

    Ok(CollectedHostEvidence {
        report,
        payload,
        composite: composite_ident,
        sources: derived_sources,
    })
}

fn validate_options(opts: &HostCollectionOptions) -> Result<(), HostCollectionError> {
    validate_namespace(&opts.namespace)
        .map_err(|e| HostCollectionError::InvalidNamespace(e.as_str().to_string()))?;
    if !VALID_HOST_SUBJECT_KINDS.contains(&opts.host_subject_kind.as_str()) {
        return Err(HostCollectionError::InvalidHostSubjectKind(
            opts.host_subject_kind.clone(),
        ));
    }
    if opts.producer_revision == ALL_ZERO_SHA256 || !is_sha256_digest_str(&opts.producer_revision) {
        return Err(HostCollectionError::InvalidProducerRevision);
    }
    Ok(())
}

fn resolve_observed_at(explicit: Option<&str>) -> Result<String, HostCollectionError> {
    if let Some(ts) = explicit {
        if parse_strict_utc_unix(ts).is_none() {
            return Err(HostCollectionError::InvalidObservedAt);
        }
        return Ok(ts.to_string());
    }
    let now = OffsetDateTime::now_utc();
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    ))
}

fn is_sha256_digest_str(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_canonical_lower_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !(ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch)) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[cfg(unix)]
    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sysprims-host-test-{tag}-{}-{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn default_producer_revision_is_nonzero_sha256() {
        let rev = default_host_producer_revision();
        assert!(is_sha256_digest_str(&rev));
        assert_ne!(rev, ALL_ZERO_SHA256);
    }

    #[test]
    fn parse_ioreg_uuid_valid_and_negative_controls() {
        let sample = r#"
+-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
  +-o Mac16,1  <class IOPlatformExpertDevice, id 0x100000110, registered, matched, active, busy 0 (0 ms), retain 40>
    {
      "IOPlatformSerialNumber" = "C02TEST1234"
      "IOPlatformUUID" = "550E8400-E29B-41D4-A716-446655440000"
      "board-id" = <"Mac-TEST">
    }
"#;
        assert_eq!(
            parse_ioreg_io_platform_uuid(sample).unwrap(),
            "550E8400-E29B-41D4-A716-446655440000"
        );
        assert_eq!(
            parse_ioreg_io_platform_uuid("no uuid here").unwrap_err(),
            "io-platform-uuid-not-found"
        );
        let dup = "\"IOPlatformUUID\" = \"550E8400-E29B-41D4-A716-446655440000\"\n\"IOPlatformUUID\" = \"660E8400-E29B-41D4-A716-446655440000\"\n";
        assert_eq!(
            parse_ioreg_io_platform_uuid(dup).unwrap_err(),
            "ambiguous-io-platform-uuid"
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_fake_root_collection_and_negative_controls() {
        let root = temp_root("linux-ok");
        let sentinel = "0123456789abcdef0123456789abcdef";
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::write(root.join("etc/machine-id"), format!("{sentinel}\n")).unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "550e8400-e29b-41d4-a716-446655440000\n",
        )
        .unwrap();

        let opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(root.clone()),
            ..Default::default()
        };
        let collected = collect_host_identifier(&opts).unwrap();
        assert!(collected.composite.is_some());
        let report_bytes = collected.to_canonical_report_bytes().unwrap();
        let payload_bytes = collected.to_canonical_payload_bytes().unwrap();
        assert!(!std::str::from_utf8(&report_bytes)
            .unwrap()
            .contains(sentinel));
        assert!(!std::str::from_utf8(&payload_bytes)
            .unwrap()
            .contains(sentinel));
        let _ = fs::remove_dir_all(&root);

        // Fallback to /var/lib/dbus/machine-id when /etc/machine-id is absent
        let fb_root = temp_root("linux-dbus-fallback");
        fs::create_dir_all(fb_root.join("var/lib/dbus")).unwrap();
        fs::write(
            fb_root.join("var/lib/dbus/machine-id"),
            format!("{sentinel}\n"),
        )
        .unwrap();
        let fb_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(fb_root.clone()),
            ..Default::default()
        };
        let fb_collected = collect_host_identifier(&fb_opts).unwrap();
        assert_eq!(fb_collected.composite, collected.composite);
        // Lenient boot_id when /proc/sys is absent in container
        assert_eq!(
            fb_collected.payload["continuity"]["boot_id"]["status"],
            "not-present"
        );
        let _ = fs::remove_dir_all(&fb_root);

        // Symlink machine-id -> error (symlink-or-non-regular), zero identifiers emitted
        let sym_root = temp_root("linux-symlink");
        fs::create_dir_all(sym_root.join("etc")).unwrap();
        fs::write(sym_root.join("etc/real-id"), format!("{sentinel}\n")).unwrap();
        symlink(
            sym_root.join("etc/real-id"),
            sym_root.join("etc/machine-id"),
        )
        .unwrap();
        let sym_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(sym_root.clone()),
            ..Default::default()
        };
        let sym_collected = collect_host_identifier(&sym_opts).unwrap();
        assert!(sym_collected.composite.is_none());
        assert_eq!(
            sym_collected.report["identifiers"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            sym_collected.payload["sources"][0]["reason"],
            "symlink-or-non-regular"
        );
        let _ = fs::remove_dir_all(&sym_root);

        // Unreadable 0000 DMI file -> inaccessible (when opted in)
        let dmi_root = temp_root("linux-dmi-0000");
        fs::create_dir_all(dmi_root.join("etc")).unwrap();
        fs::create_dir_all(dmi_root.join("sys/class/dmi/id")).unwrap();
        fs::write(dmi_root.join("etc/machine-id"), format!("{sentinel}\n")).unwrap();
        let dmi_path = dmi_root.join("sys/class/dmi/id/product_uuid");
        fs::write(&dmi_path, "550e8400-e29b-41d4-a716-446655440000\n").unwrap();
        fs::set_permissions(&dmi_path, fs::Permissions::from_mode(0o000)).unwrap();
        let dmi_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            probe_dmi_product_uuid: true,
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(dmi_root.clone()),
            ..Default::default()
        };
        let dmi_collected = collect_host_identifier(&dmi_opts).unwrap();
        assert!(dmi_collected.composite.is_some());
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                dmi_collected.payload["sources"][1]["status"],
                "inaccessible"
            );
        }
        let _ = fs::set_permissions(&dmi_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&dmi_root);

        // Placeholder / all-zero machine-id -> error, zero identifiers emitted
        let zero_root = temp_root("linux-all-zero");
        fs::create_dir_all(zero_root.join("etc")).unwrap();
        fs::write(
            zero_root.join("etc/machine-id"),
            "00000000000000000000000000000000\n",
        )
        .unwrap();
        let zero_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(zero_root.clone()),
            ..Default::default()
        };
        let zero_collected = collect_host_identifier(&zero_opts).unwrap();
        assert!(zero_collected.composite.is_none());
        assert_eq!(zero_collected.payload["sources"][0]["reason"], "all-zero");
        assert_eq!(zero_collected.payload["composite"]["status"], "error");
        let _ = fs::remove_dir_all(&zero_root);

        // Symlinked ancestor (etc -> outside dir) refused (GR-02)
        let outside = temp_root("linux-outside");
        fs::write(outside.join("machine-id"), format!("{sentinel}\n")).unwrap();
        let esc_root = temp_root("linux-symlink-ancestor");
        symlink(&outside, esc_root.join("etc")).unwrap();
        let esc_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(esc_root.clone()),
            ..Default::default()
        };
        let esc_collected = collect_host_identifier(&esc_opts).unwrap();
        assert!(esc_collected.composite.is_none());
        assert_eq!(
            esc_collected.payload["sources"][0]["reason"],
            "symlink-or-non-regular"
        );
        let _ = fs::remove_dir_all(&esc_root);
        let _ = fs::remove_dir_all(&outside);

        // Double trailing LF in boot_id rejected as invalid-boot-id (GR-04 parity with Go)
        let dbl_root = temp_root("linux-bootid-double-lf");
        fs::create_dir_all(dbl_root.join("etc")).unwrap();
        fs::create_dir_all(dbl_root.join("proc/sys/kernel/random")).unwrap();
        fs::write(dbl_root.join("etc/machine-id"), format!("{sentinel}\n")).unwrap();
        fs::write(
            dbl_root.join("proc/sys/kernel/random/boot_id"),
            "550e8400-e29b-41d4-a716-446655440000\n\n",
        )
        .unwrap();
        let dbl_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(dbl_root.clone()),
            ..Default::default()
        };
        let dbl_collected = collect_host_identifier(&dbl_opts).unwrap();
        assert_eq!(
            dbl_collected.payload["continuity"]["boot_id"]["status"],
            "error"
        );
        assert_eq!(
            dbl_collected.payload["continuity"]["boot_id"]["reason"],
            "invalid-boot-id"
        );
        let _ = fs::remove_dir_all(&dbl_root);

        // FIFO ancestor at etc/ does not block and returns symlink-or-non-regular (GR-06)
        let fifo_root = temp_root("linux-fifo-ancestor");
        let fifo_path = fifo_root.join("etc");
        let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(fifo_root.clone()),
            ..Default::default()
        };
        let fifo_collected = collect_host_identifier(&fifo_opts).unwrap();
        assert!(fifo_collected.composite.is_none());
        assert_eq!(
            fifo_collected.payload["sources"][0]["reason"],
            "symlink-or-non-regular"
        );
        let _ = fs::remove_dir_all(&fifo_root);

        // DMI in-root sysfs symlink resolves cleanly, while symlink loop / escape fails closed (GR-02/GR-08)
        let sysfs_root = temp_root("linux-sysfs-symlink");
        fs::create_dir_all(sysfs_root.join("etc")).unwrap();
        fs::create_dir_all(sysfs_root.join("sys/devices/virtual/dmi/id")).unwrap();
        fs::create_dir_all(sysfs_root.join("sys/class/dmi")).unwrap();
        fs::write(sysfs_root.join("etc/machine-id"), format!("{sentinel}\n")).unwrap();
        fs::write(
            sysfs_root.join("sys/devices/virtual/dmi/id/product_uuid"),
            "550e8400-e29b-41d4-a716-446655440000\n",
        )
        .unwrap();
        symlink(
            "../../devices/virtual/dmi/id",
            sysfs_root.join("sys/class/dmi/id"),
        )
        .unwrap();
        let sysfs_opts = HostCollectionOptions {
            namespace: "example.test/hosts".to_string(),
            probe_dmi_product_uuid: true,
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            root_dir: Some(sysfs_root.clone()),
            ..Default::default()
        };
        let sysfs_collected = collect_host_identifier(&sysfs_opts).unwrap();
        assert_eq!(sysfs_collected.payload["sources"][1]["status"], "observed");
        let _ = fs::remove_dir_all(&sysfs_root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_host_identifier_collection_passes() {
        let opts = HostCollectionOptions {
            namespace: "example.test/darwin-qualification".to_string(),
            observed_at: Some("2026-11-30T12:00:00Z".to_string()),
            ..Default::default()
        };
        let collected = collect_host_identifier(&opts).unwrap();
        let comp = collected
            .composite
            .as_ref()
            .expect("darwin host must derive composite from IOPlatformUUID");
        assert_eq!(comp.stability, "device");
        assert_eq!(comp.clone_behavior, "unknown");
        assert!(comp.to_host_scope().is_ok());
        assert!(collected.composite_uuid_v8().unwrap().is_some());
        assert_eq!(
            collected.payload["continuity"]["boot_id"]["status"],
            "observed"
        );
    }
}
