// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-platform host load and pressure snapshot (`host-load-snapshot/v1`).
//!
//! Provides a single read-only, zero-fork, zero-sleep observation call
//! ([`host_load`]) returning host CPU capacity/load, physical memory, native
//! pressure signals (macOS VM pressure, Windows physical memory load, Linux
//! PSI), and the calling process's Linux cgroup v2 limits/usage as separate
//! observations with structured closed-vocabulary warnings.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos", windows))))]
use sysprims_core::get_platform;
use sysprims_core::schema::HOST_LOAD_SNAPSHOT_V1;
use sysprims_core::time::now_rfc3339;
use sysprims_core::{SysprimsError, SysprimsResult};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::HostMemoryPressureLevel;

#[cfg(target_os = "linux")]
const MAX_PROC_TEXT_BYTES: usize = 256 * 1024;
#[cfg(target_os = "linux")]
const MAX_SMALL_HOST_TEXT_BYTES: usize = 64 * 1024;

// ============================================================================
// Canonical u64 Decimal Wire Helpers
// ============================================================================

/// Parse a canonical unsigned 64-bit decimal string (`"0"`..`"18446744073709551615"`).
///
/// Rejects signs (`+`/`-`), leading zeros other than `"0"`, whitespace,
/// fractions, and values overflowing `u64::MAX`.
pub fn parse_canonical_u64_decimal(raw: &str) -> Result<u64, HostLoadWarningReason> {
    if raw.is_empty() {
        return Err(HostLoadWarningReason::Malformed);
    }
    let bytes = raw.as_bytes();
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(HostLoadWarningReason::Malformed);
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(HostLoadWarningReason::Malformed);
    }
    raw.parse::<u64>()
        .map_err(|_| HostLoadWarningReason::OutOfRange)
}

mod serde_u64_decimal {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let s = String::deserialize(deserializer)?;
        parse_canonical_u64_decimal(&s)
            .map_err(|_| de::Error::custom("invalid canonical u64 decimal string"))
    }
}

mod serde_u64_positive_decimal {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let v = serde_u64_decimal::deserialize(deserializer)?;
        if v == 0 {
            return Err(de::Error::custom("expected positive u64 decimal string"));
        }
        Ok(v)
    }
}

mod serde_opt_u64_decimal {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => serializer.serialize_some(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(s) => parse_canonical_u64_decimal(&s)
                .map(Some)
                .map_err(|_| de::Error::custom("invalid canonical u64 decimal string")),
        }
    }
}

// ============================================================================
// Public Contract Types
// ============================================================================

/// Basis for `memory.available_bytes` when available on the host platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostMemoryAvailableBasis {
    /// Linux `/proc/meminfo` `MemAvailable`.
    #[serde(rename = "linux_meminfo_mem_available")]
    LinuxMeminfoMemAvailable,
    /// Windows `MEMORYSTATUSEX.ullAvailPhys`.
    #[serde(rename = "windows_avail_phys")]
    WindowsAvailPhys,
}

/// Closed vocabulary of fields that may appear in [`HostLoadWarning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostLoadWarningField {
    #[serde(rename = "cpu.logical_cpus")]
    CpuLogicalCpus,
    #[serde(rename = "cpu.load_avg")]
    CpuLoadAvg,
    #[serde(rename = "memory.total_bytes")]
    MemoryTotalBytes,
    #[serde(rename = "memory.available_bytes")]
    MemoryAvailableBytes,
    #[serde(rename = "pressure.memory_level")]
    PressureMemoryLevel,
    #[serde(rename = "pressure.memory_load_pct")]
    PressureMemoryLoadPct,
    #[serde(rename = "pressure.psi")]
    PressurePsi,
    #[serde(rename = "pressure.psi.cpu")]
    PressurePsiCpu,
    #[serde(rename = "pressure.psi.memory")]
    PressurePsiMemory,
    #[serde(rename = "pressure.psi.io")]
    PressurePsiIo,
    #[serde(rename = "cgroup")]
    Cgroup,
    #[serde(rename = "cgroup.cpu_max")]
    CgroupCpuMax,
    #[serde(rename = "cgroup.memory_max_bytes")]
    CgroupMemoryMaxBytes,
    #[serde(rename = "cgroup.memory_current_bytes")]
    CgroupMemoryCurrentBytes,
}

impl HostLoadWarningField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuLogicalCpus => "cpu.logical_cpus",
            Self::CpuLoadAvg => "cpu.load_avg",
            Self::MemoryTotalBytes => "memory.total_bytes",
            Self::MemoryAvailableBytes => "memory.available_bytes",
            Self::PressureMemoryLevel => "pressure.memory_level",
            Self::PressureMemoryLoadPct => "pressure.memory_load_pct",
            Self::PressurePsi => "pressure.psi",
            Self::PressurePsiCpu => "pressure.psi.cpu",
            Self::PressurePsiMemory => "pressure.psi.memory",
            Self::PressurePsiIo => "pressure.psi.io",
            Self::Cgroup => "cgroup",
            Self::CgroupCpuMax => "cgroup.cpu_max",
            Self::CgroupMemoryMaxBytes => "cgroup.memory_max_bytes",
            Self::CgroupMemoryCurrentBytes => "cgroup.memory_current_bytes",
        }
    }
}

/// Closed vocabulary of warning reasons in [`HostLoadWarning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostLoadWarningReason {
    #[serde(rename = "permission_denied")]
    PermissionDenied,
    #[serde(rename = "unavailable")]
    Unavailable,
    #[serde(rename = "malformed")]
    Malformed,
    #[serde(rename = "out_of_range")]
    OutOfRange,
    #[serde(rename = "scope_unresolved")]
    ScopeUnresolved,
    #[serde(rename = "unsupported_backend")]
    UnsupportedBackend,
}

impl HostLoadWarningReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::Unavailable => "unavailable",
            Self::Malformed => "malformed",
            Self::OutOfRange => "out_of_range",
            Self::ScopeUnresolved => "scope_unresolved",
            Self::UnsupportedBackend => "unsupported_backend",
        }
    }
}

/// Structured, path-free diagnostic warning for a failed or inconsistent host-load field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLoadWarning {
    pub field: HostLoadWarningField,
    pub reason: HostLoadWarningReason,
}

/// Unix 1/5/15-minute scheduler load averages.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// Host CPU capacity and scheduler load average observations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLoadCpu {
    pub logical_cpus: Option<u32>,
    pub load_avg: Option<HostLoadAvg>,
}

/// Host physical memory observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLoadMemory {
    #[serde(with = "serde_opt_u64_decimal")]
    pub total_bytes: Option<u64>,
    #[serde(with = "serde_opt_u64_decimal")]
    pub available_bytes: Option<u64>,
    pub available_basis: Option<HostMemoryAvailableBasis>,
}

/// Linux Pressure Stall Information (PSI) stall window averages and cumulative microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPsiStall {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    #[serde(with = "serde_u64_decimal")]
    pub total_us: u64,
}

/// Linux system CPU PSI (`some` only; compatibility `full` is intentionally omitted).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPsiCpuResource {
    pub some: HostPsiStall,
}

/// Linux system memory or I/O PSI (`some` required, `full` nullable).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPsiResource {
    pub some: HostPsiStall,
    pub full: Option<HostPsiStall>,
}

/// Linux system-wide Pressure Stall Information (`/proc/pressure/{cpu,memory,io}`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPsi {
    pub cpu: Option<HostPsiCpuResource>,
    pub memory: Option<HostPsiResource>,
    pub io: Option<HostPsiResource>,
}

/// Host memory and stall pressure observations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLoadPressure {
    pub memory_level: Option<HostMemoryPressureLevel>,
    pub memory_load_pct: Option<f64>,
    pub psi: Option<HostPsi>,
}

/// A cgroup v2 controller limit that is either `"max"` (no local ceiling) or a finite `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCgroupLimit {
    /// `"max"` — no local limit configured on this cgroup.
    Max,
    /// Finite limit (including `0`).
    Finite(u64),
}

impl Serialize for HostCgroupLimit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Max => serializer.serialize_str("max"),
            Self::Finite(v) => serializer.serialize_str(&v.to_string()),
        }
    }
}

impl<'de> Deserialize<'de> for HostCgroupLimit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s == "max" {
            return Ok(Self::Max);
        }
        parse_canonical_u64_decimal(&s)
            .map(Self::Finite)
            .map_err(|_| de::Error::custom("expected 'max' or canonical u64 decimal string"))
    }
}

/// Scope identifier for [`HostCgroupV2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostCgroupScope {
    #[serde(rename = "current_cgroup")]
    CurrentCgroup,
}

/// Linux cgroup v2 `cpu.max` bandwidth pair (`quota_us` and positive `period_us`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCgroupCpuMax {
    pub quota_us: HostCgroupLimit,
    #[serde(with = "serde_u64_positive_decimal")]
    pub period_us: u64,
}

/// Calling process's local Linux cgroup v2 controller limits and usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCgroupV2 {
    pub version: u8,
    pub scope: HostCgroupScope,
    pub cpu_max: Option<HostCgroupCpuMax>,
    pub memory_max_bytes: Option<HostCgroupLimit>,
    #[serde(with = "serde_opt_u64_decimal")]
    pub memory_current_bytes: Option<u64>,
}

/// Read-only host load, memory, pressure, and caller cgroup v2 snapshot (`host-load-snapshot/v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLoadSnapshot {
    pub schema_id: String,
    pub timestamp: String,
    pub platform: String,
    pub cpu: HostLoadCpu,
    pub memory: HostLoadMemory,
    pub pressure: HostLoadPressure,
    pub cgroup: Option<HostCgroupV2>,
    pub warnings: Vec<HostLoadWarning>,
}

impl HostLoadSnapshot {
    /// Validate semantic invariants beyond structural JSON deserialization.
    pub fn validate(&self) -> SysprimsResult<()> {
        if self.schema_id != HOST_LOAD_SNAPSHOT_V1 {
            return Err(SysprimsError::invalid_argument(format!(
                "unexpected schema_id {:?}, expected {:?}",
                self.schema_id, HOST_LOAD_SNAPSHOT_V1
            )));
        }
        if !is_strict_rfc3339(&self.timestamp) {
            return Err(SysprimsError::invalid_argument(
                "timestamp must be a valid RFC 3339 date-time",
            ));
        }
        if !matches!(self.platform.as_str(), "linux" | "macos" | "windows") {
            return Err(SysprimsError::invalid_argument(
                "platform must be one of linux, macos, or windows",
            ));
        }
        match self.platform.as_str() {
            "linux" => {
                if matches!(
                    self.memory.available_basis,
                    Some(HostMemoryAvailableBasis::WindowsAvailPhys)
                ) {
                    return Err(SysprimsError::invalid_argument(
                        "linux snapshot must not use windows_avail_phys memory.available_basis",
                    ));
                }
                if self.pressure.memory_level.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "linux snapshot must have pressure.memory_level = null",
                    ));
                }
                if self.pressure.memory_load_pct.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "linux snapshot must have pressure.memory_load_pct = null",
                    ));
                }
            }
            "macos" => {
                if self.memory.available_bytes.is_some() || self.memory.available_basis.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "macos snapshot must have memory.available_bytes and available_basis = null",
                    ));
                }
                if self.pressure.memory_load_pct.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "macos snapshot must have pressure.memory_load_pct = null",
                    ));
                }
                if self.pressure.psi.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "macos snapshot must have pressure.psi = null",
                    ));
                }
                if self.cgroup.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "macos snapshot must have cgroup = null",
                    ));
                }
            }
            "windows" => {
                if self.cpu.load_avg.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "windows snapshot must have cpu.load_avg = null",
                    ));
                }
                if matches!(
                    self.memory.available_basis,
                    Some(HostMemoryAvailableBasis::LinuxMeminfoMemAvailable)
                ) {
                    return Err(SysprimsError::invalid_argument(
                        "windows snapshot must not use linux_meminfo_mem_available memory.available_basis",
                    ));
                }
                if self.pressure.memory_level.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "windows snapshot must have pressure.memory_level = null",
                    ));
                }
                if self.pressure.psi.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "windows snapshot must have pressure.psi = null",
                    ));
                }
                if self.cgroup.is_some() {
                    return Err(SysprimsError::invalid_argument(
                        "windows snapshot must have cgroup = null",
                    ));
                }
            }
            _ => {}
        }
        if let Some(cpus) = self.cpu.logical_cpus {
            if cpus == 0 {
                return Err(SysprimsError::invalid_argument(
                    "cpu.logical_cpus must be >= 1",
                ));
            }
        }
        if let Some(la) = &self.cpu.load_avg {
            for (label, v) in [("one", la.one), ("five", la.five), ("fifteen", la.fifteen)] {
                if !v.is_finite() || v < 0.0 {
                    return Err(SysprimsError::invalid_argument(format!(
                        "cpu.load_avg.{label} must be finite and >= 0"
                    )));
                }
            }
        }
        if self.memory.total_bytes == Some(0) {
            return Err(SysprimsError::invalid_argument(
                "memory.total_bytes must be >= 1",
            ));
        }
        match (&self.memory.available_bytes, &self.memory.available_basis) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(SysprimsError::invalid_argument(
                    "memory.available_bytes and memory.available_basis must either both be null or both be set",
                ));
            }
            (Some(avail), Some(_)) => {
                if let Some(total) = self.memory.total_bytes {
                    if *avail > total {
                        return Err(SysprimsError::invalid_argument(
                            "memory.available_bytes must not exceed memory.total_bytes",
                        ));
                    }
                }
            }
            (None, None) => {}
        }
        if let Some(pct) = self.pressure.memory_load_pct {
            if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                return Err(SysprimsError::invalid_argument(
                    "pressure.memory_load_pct must be finite in [0, 100]",
                ));
            }
        }
        if let Some(psi) = &self.pressure.psi {
            if psi.cpu.is_none() && psi.memory.is_none() && psi.io.is_none() {
                return Err(SysprimsError::invalid_argument(
                    "pressure.psi must be null when all resources are null",
                ));
            }
            if let Some(cpu) = &psi.cpu {
                validate_psi_stall(&cpu.some, "pressure.psi.cpu.some")?;
            }
            if let Some(mem) = &psi.memory {
                validate_psi_stall(&mem.some, "pressure.psi.memory.some")?;
                if let Some(full) = &mem.full {
                    validate_psi_stall(full, "pressure.psi.memory.full")?;
                }
            }
            if let Some(io) = &psi.io {
                validate_psi_stall(&io.some, "pressure.psi.io.some")?;
                if let Some(full) = &io.full {
                    validate_psi_stall(full, "pressure.psi.io.full")?;
                }
            }
        }
        if let Some(cg) = &self.cgroup {
            if cg.version != 2 {
                return Err(SysprimsError::invalid_argument(
                    "cgroup.version must equal 2",
                ));
            }
            if let Some(cm) = &cg.cpu_max {
                if cm.period_us == 0 {
                    return Err(SysprimsError::invalid_argument(
                        "cgroup.cpu_max.period_us must be >= 1",
                    ));
                }
            }
        }
        if !self.has_any_observation() {
            return Err(SysprimsError::invalid_argument(
                "snapshot must contain at least one concrete observation",
            ));
        }
        Ok(())
    }

    /// Returns `true` when at least one concrete host or cgroup measurement is present.
    pub fn has_any_observation(&self) -> bool {
        self.cpu.logical_cpus.is_some()
            || self.cpu.load_avg.is_some()
            || self.memory.total_bytes.is_some()
            || self.memory.available_bytes.is_some()
            || self.pressure.memory_level.is_some()
            || self.pressure.memory_load_pct.is_some()
            || self
                .pressure
                .psi
                .as_ref()
                .is_some_and(|p| p.cpu.is_some() || p.memory.is_some() || p.io.is_some())
            || self.cgroup.as_ref().is_some_and(|cg| {
                cg.cpu_max.is_some()
                    || cg.memory_max_bytes.is_some()
                    || cg.memory_current_bytes.is_some()
            })
    }
}

fn validate_psi_stall(stall: &HostPsiStall, label: &str) -> SysprimsResult<()> {
    for (name, v) in [
        ("avg10", stall.avg10),
        ("avg60", stall.avg60),
        ("avg300", stall.avg300),
    ] {
        if !v.is_finite() || !(0.0..=100.0).contains(&v) {
            return Err(SysprimsError::invalid_argument(format!(
                "{label}.{name} must be finite in [0, 100]"
            )));
        }
    }
    Ok(())
}

fn is_strict_rfc3339(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits_at = |start: usize, count: usize| -> bool {
        b.get(start..start + count)
            .is_some_and(|slice| slice.iter().all(u8::is_ascii_digit))
    };
    if !digits_at(0, 4)
        || b[4] != b'-'
        || !digits_at(5, 2)
        || b[7] != b'-'
        || !digits_at(8, 2)
        || b[10] != b'T'
        || !digits_at(11, 2)
        || b[13] != b':'
        || !digits_at(14, 2)
        || b[16] != b':'
        || !digits_at(17, 2)
        || &b[17..19] == b"60"
    {
        return false;
    }
    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_len = idx - frac_start;
        if !(1..=9).contains(&frac_len) {
            return false;
        }
    }
    let tz_ok = match b.get(idx..) {
        Some(b"Z") => true,
        Some([sign, h1, h2, b':', m1, m2])
            if (*sign == b'+' || *sign == b'-')
                && h1.is_ascii_digit()
                && h2.is_ascii_digit()
                && m1.is_ascii_digit()
                && m2.is_ascii_digit() =>
        {
            let hh = (h1 - b'0') * 10 + (h2 - b'0');
            let mm = (m1 - b'0') * 10 + (m2 - b'0');
            hh <= 23 && mm <= 59
        }
        _ => false,
    };
    tz_ok && OffsetDateTime::parse(raw, &Rfc3339).is_ok()
}

#[derive(Debug)]
enum StrictWireValue {
    Null,
    Bool,
    Number,
    Str,
    Array(Vec<StrictWireValue>),
    Object(BTreeMap<String, StrictWireValue>),
}

impl<'de> Deserialize<'de> for StrictWireValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictWireValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Null)
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Bool)
            }

            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Number)
            }

            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Number)
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Number)
            }

            fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Str)
            }

            fn visit_string<E: de::Error>(self, _v: String) -> Result<Self::Value, E> {
                Ok(StrictWireValue::Str)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element()? {
                    out.push(elem);
                }
                Ok(StrictWireValue::Array(out))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, StrictWireValue>()? {
                    if out.insert(k.clone(), v).is_some() {
                        return Err(de::Error::custom(format!(
                            "duplicate JSON object key {k:?}"
                        )));
                    }
                }
                Ok(StrictWireValue::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

fn require_wire_object<'a>(
    v: &'a StrictWireValue,
    expected_keys: &[&str],
    label: &str,
) -> SysprimsResult<&'a BTreeMap<String, StrictWireValue>> {
    let StrictWireValue::Object(obj) = v else {
        return Err(SysprimsError::invalid_argument(format!(
            "{label} must be a JSON object"
        )));
    };
    if obj.len() != expected_keys.len() || !expected_keys.iter().all(|k| obj.contains_key(*k)) {
        return Err(SysprimsError::invalid_argument(format!(
            "{label} has missing or unexpected keys"
        )));
    }
    Ok(obj)
}

fn validate_wire_psi_stall(v: &StrictWireValue, label: &str) -> SysprimsResult<()> {
    let obj = require_wire_object(v, &["avg10", "avg60", "avg300", "total_us"], label)?;
    for k in ["avg10", "avg60", "avg300"] {
        if !matches!(obj.get(k), Some(StrictWireValue::Number)) {
            return Err(SysprimsError::invalid_argument(format!(
                "{label}.{k} must be a JSON number"
            )));
        }
    }
    if !matches!(obj.get("total_us"), Some(StrictWireValue::Str)) {
        return Err(SysprimsError::invalid_argument(format!(
            "{label}.total_us must be a JSON string"
        )));
    }
    Ok(())
}

fn validate_strict_wire_shape(root: &StrictWireValue) -> SysprimsResult<()> {
    let top = require_wire_object(
        root,
        &[
            "schema_id",
            "timestamp",
            "platform",
            "cpu",
            "memory",
            "pressure",
            "cgroup",
            "warnings",
        ],
        "host-load-snapshot",
    )?;
    for k in ["schema_id", "timestamp", "platform"] {
        if !matches!(top.get(k), Some(StrictWireValue::Str)) {
            return Err(SysprimsError::invalid_argument(format!(
                "{k} must be a JSON string"
            )));
        }
    }

    let cpu = require_wire_object(&top["cpu"], &["logical_cpus", "load_avg"], "cpu")?;
    if !matches!(
        cpu["logical_cpus"],
        StrictWireValue::Null | StrictWireValue::Number
    ) {
        return Err(SysprimsError::invalid_argument(
            "cpu.logical_cpus must be null or integer",
        ));
    }
    if !matches!(cpu["load_avg"], StrictWireValue::Null) {
        let la = require_wire_object(
            &cpu["load_avg"],
            &["one", "five", "fifteen"],
            "cpu.load_avg",
        )?;
        for k in ["one", "five", "fifteen"] {
            if !matches!(la.get(k), Some(StrictWireValue::Number)) {
                return Err(SysprimsError::invalid_argument(format!(
                    "cpu.load_avg.{k} must be a JSON number"
                )));
            }
        }
    }

    let mem = require_wire_object(
        &top["memory"],
        &["total_bytes", "available_bytes", "available_basis"],
        "memory",
    )?;
    for k in ["total_bytes", "available_bytes", "available_basis"] {
        if !matches!(mem[k], StrictWireValue::Null | StrictWireValue::Str) {
            return Err(SysprimsError::invalid_argument(format!(
                "memory.{k} must be null or string"
            )));
        }
    }

    let pres = require_wire_object(
        &top["pressure"],
        &["memory_level", "memory_load_pct", "psi"],
        "pressure",
    )?;
    if !matches!(
        pres["memory_level"],
        StrictWireValue::Null | StrictWireValue::Str
    ) {
        return Err(SysprimsError::invalid_argument(
            "pressure.memory_level must be null or string",
        ));
    }
    if !matches!(
        pres["memory_load_pct"],
        StrictWireValue::Null | StrictWireValue::Number
    ) {
        return Err(SysprimsError::invalid_argument(
            "pressure.memory_load_pct must be null or number",
        ));
    }
    if !matches!(pres["psi"], StrictWireValue::Null) {
        let psi = require_wire_object(&pres["psi"], &["cpu", "memory", "io"], "pressure.psi")?;
        if !matches!(psi["cpu"], StrictWireValue::Null) {
            let pcpu = require_wire_object(&psi["cpu"], &["some"], "pressure.psi.cpu")?;
            validate_wire_psi_stall(&pcpu["some"], "pressure.psi.cpu.some")?;
        }
        for k in ["memory", "io"] {
            if !matches!(psi[k], StrictWireValue::Null) {
                let label = format!("pressure.psi.{k}");
                let pres_res = require_wire_object(&psi[k], &["some", "full"], &label)?;
                validate_wire_psi_stall(&pres_res["some"], &format!("{label}.some"))?;
                if !matches!(pres_res["full"], StrictWireValue::Null) {
                    validate_wire_psi_stall(&pres_res["full"], &format!("{label}.full"))?;
                }
            }
        }
    }

    if !matches!(top["cgroup"], StrictWireValue::Null) {
        let cg = require_wire_object(
            &top["cgroup"],
            &[
                "version",
                "scope",
                "cpu_max",
                "memory_max_bytes",
                "memory_current_bytes",
            ],
            "cgroup",
        )?;
        if !matches!(cg["version"], StrictWireValue::Number) {
            return Err(SysprimsError::invalid_argument(
                "cgroup.version must be a JSON integer",
            ));
        }
        if !matches!(cg["scope"], StrictWireValue::Str) {
            return Err(SysprimsError::invalid_argument(
                "cgroup.scope must be a JSON string",
            ));
        }
        if !matches!(cg["cpu_max"], StrictWireValue::Null) {
            let cm =
                require_wire_object(&cg["cpu_max"], &["quota_us", "period_us"], "cgroup.cpu_max")?;
            for k in ["quota_us", "period_us"] {
                if !matches!(cm[k], StrictWireValue::Str) {
                    return Err(SysprimsError::invalid_argument(format!(
                        "cgroup.cpu_max.{k} must be a JSON string"
                    )));
                }
            }
        }
        for k in ["memory_max_bytes", "memory_current_bytes"] {
            if !matches!(cg[k], StrictWireValue::Null | StrictWireValue::Str) {
                return Err(SysprimsError::invalid_argument(format!(
                    "cgroup.{k} must be null or string"
                )));
            }
        }
    }

    let StrictWireValue::Array(warnings) = &top["warnings"] else {
        return Err(SysprimsError::invalid_argument(
            "warnings must be a JSON array",
        ));
    };
    for w in warnings {
        let w_obj = require_wire_object(w, &["field", "reason"], "warnings[]")?;
        for k in ["field", "reason"] {
            if !matches!(w_obj[k], StrictWireValue::Str) {
                return Err(SysprimsError::invalid_argument(format!(
                    "warnings[].{k} must be a JSON string"
                )));
            }
        }
    }
    Ok(())
}

/// Parse and strictly validate a `host-load-snapshot/v1` JSON string.
///
/// Rejects unknown or omitted required wire keys, duplicate JSON object keys,
/// non-canonical `u64` strings, non-RFC3339 timestamps, unknown platforms,
/// out-of-range percentages, and inconsistent `available_bytes`/`available_basis` pairs.
pub fn parse_host_load_snapshot_json(raw: &str) -> SysprimsResult<HostLoadSnapshot> {
    let wire_shape: StrictWireValue = serde_json::from_str(raw).map_err(|err| {
        SysprimsError::invalid_argument(format!("invalid host-load-snapshot JSON: {err}"))
    })?;
    validate_strict_wire_shape(&wire_shape)?;
    let snap: HostLoadSnapshot = serde_json::from_str(raw).map_err(|err| {
        SysprimsError::invalid_argument(format!("invalid host-load-snapshot JSON: {err}"))
    })?;
    snap.validate()?;
    Ok(snap)
}

fn finalize_snapshot(
    mut snap: HostLoadSnapshot,
    first_errno: i32,
) -> SysprimsResult<HostLoadSnapshot> {
    snap.warnings.sort_by(|a, b| {
        (a.field.as_str(), a.reason.as_str()).cmp(&(b.field.as_str(), b.reason.as_str()))
    });
    snap.warnings.dedup();
    if !snap.has_any_observation() {
        return Err(SysprimsError::system(
            "no usable host load observations available",
            first_errno,
        ));
    }
    Ok(snap)
}

// ============================================================================
// Pure Cross-Platform Parsers (Shared by Live Collectors & Fixture Tests)
// ============================================================================

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum RawSourceError {
    PermissionDenied(i32),
    NotFound(i32),
    Unsupported(i32),
    Other(i32),
}

impl RawSourceError {
    fn warning_reason(&self) -> HostLoadWarningReason {
        match self {
            Self::PermissionDenied(_) => HostLoadWarningReason::PermissionDenied,
            Self::NotFound(_) | Self::Other(_) => HostLoadWarningReason::Unavailable,
            Self::Unsupported(_) => HostLoadWarningReason::UnsupportedBackend,
        }
    }

    fn errno(&self) -> i32 {
        match self {
            Self::PermissionDenied(e)
            | Self::NotFound(e)
            | Self::Unsupported(e)
            | Self::Other(e) => *e,
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_canonical_u32(raw: &str) -> Result<u32, HostLoadWarningReason> {
    let v = parse_canonical_u64_decimal(raw)?;
    u32::try_from(v).map_err(|_| HostLoadWarningReason::OutOfRange)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_cpu_online_list(text: &str) -> Result<u32, HostLoadWarningReason> {
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(HostLoadWarningReason::Malformed);
    }
    let mut total: u32 = 0;
    let mut prev_end: Option<u32> = None;
    for part in trimmed.split(',') {
        if part.is_empty() {
            return Err(HostLoadWarningReason::Malformed);
        }
        let (start, end) = if let Some((a, b)) = part.split_once('-') {
            let s = parse_canonical_u32(a)?;
            let e = parse_canonical_u32(b)?;
            if s > e {
                return Err(HostLoadWarningReason::Malformed);
            }
            (s, e)
        } else {
            let s = parse_canonical_u32(part)?;
            (s, s)
        };
        if let Some(prev) = prev_end {
            if start <= prev {
                return Err(HostLoadWarningReason::Malformed);
            }
        }
        let span = end
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or(HostLoadWarningReason::OutOfRange)?;
        total = total
            .checked_add(span)
            .ok_or(HostLoadWarningReason::OutOfRange)?;
        prev_end = Some(end);
    }
    if total == 0 {
        return Err(HostLoadWarningReason::Malformed);
    }
    Ok(total)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_loadavg(text: &str) -> Result<HostLoadAvg, HostLoadWarningReason> {
    let mut fields = text.split_whitespace();
    let parse_one = |tok: Option<&str>| -> Result<f64, HostLoadWarningReason> {
        let s = tok.ok_or(HostLoadWarningReason::Malformed)?;
        let v: f64 = s.parse().map_err(|_| HostLoadWarningReason::Malformed)?;
        if !v.is_finite() || v < 0.0 {
            return Err(HostLoadWarningReason::Malformed);
        }
        Ok(v)
    };
    let one = parse_one(fields.next())?;
    let five = parse_one(fields.next())?;
    let fifteen = parse_one(fields.next())?;
    Ok(HostLoadAvg { one, five, fifteen })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_meminfo(
    text: &str,
) -> (
    Option<u64>,
    Option<HostLoadWarningReason>,
    Option<u64>,
    Option<HostLoadWarningReason>,
) {
    let mut total: Option<Result<u64, HostLoadWarningReason>> = None;
    let mut avail: Option<Result<u64, HostLoadWarningReason>> = None;

    let parse_kb_line = |rest: &str| -> Result<u64, HostLoadWarningReason> {
        let mut toks = rest.split_whitespace();
        let num_tok = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
        let unit_tok = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
        if toks.next().is_some() || unit_tok != "kB" {
            return Err(HostLoadWarningReason::Malformed);
        }
        let kb = parse_canonical_u64_decimal(num_tok)?;
        kb.checked_mul(1024)
            .ok_or(HostLoadWarningReason::OutOfRange)
    };

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if total.is_some() {
                total = Some(Err(HostLoadWarningReason::Malformed));
            } else {
                total = Some(parse_kb_line(rest));
            }
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if avail.is_some() {
                avail = Some(Err(HostLoadWarningReason::Malformed));
            } else {
                avail = Some(parse_kb_line(rest));
            }
        }
    }

    let (total_val, total_warn) = match total {
        Some(Ok(0)) => (None, Some(HostLoadWarningReason::OutOfRange)),
        Some(Ok(v)) => (Some(v), None),
        Some(Err(r)) => (None, Some(r)),
        None => (None, Some(HostLoadWarningReason::Unavailable)),
    };
    let (mut avail_val, mut avail_warn) = match avail {
        Some(Ok(v)) => (Some(v), None),
        Some(Err(r)) => (None, Some(r)),
        None => (None, Some(HostLoadWarningReason::Unavailable)),
    };

    if let (Some(t), Some(a)) = (total_val, avail_val) {
        if a > t {
            avail_val = None;
            avail_warn = Some(HostLoadWarningReason::OutOfRange);
        }
    }

    (total_val, total_warn, avail_val, avail_warn)
}

#[cfg(any(target_os = "linux", test))]
fn parse_psi_stall_tokens<'a, I>(tokens: I) -> Result<HostPsiStall, HostLoadWarningReason>
where
    I: Iterator<Item = &'a str>,
{
    let mut avg10: Option<f64> = None;
    let mut avg60: Option<f64> = None;
    let mut avg300: Option<f64> = None;
    let mut total_us: Option<u64> = None;

    let parse_pct = |val: &str| -> Result<f64, HostLoadWarningReason> {
        let v: f64 = val.parse().map_err(|_| HostLoadWarningReason::Malformed)?;
        if !v.is_finite() {
            return Err(HostLoadWarningReason::Malformed);
        }
        if !(0.0..=100.0).contains(&v) {
            return Err(HostLoadWarningReason::OutOfRange);
        }
        Ok(v)
    };

    for tok in tokens {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(HostLoadWarningReason::Malformed);
        };
        match k {
            "avg10" => {
                if avg10.is_some() {
                    return Err(HostLoadWarningReason::Malformed);
                }
                avg10 = Some(parse_pct(v)?);
            }
            "avg60" => {
                if avg60.is_some() {
                    return Err(HostLoadWarningReason::Malformed);
                }
                avg60 = Some(parse_pct(v)?);
            }
            "avg300" => {
                if avg300.is_some() {
                    return Err(HostLoadWarningReason::Malformed);
                }
                avg300 = Some(parse_pct(v)?);
            }
            "total" => {
                if total_us.is_some() {
                    return Err(HostLoadWarningReason::Malformed);
                }
                total_us = Some(parse_canonical_u64_decimal(v)?);
            }
            _ => {
                if k.is_empty() || v.is_empty() {
                    return Err(HostLoadWarningReason::Malformed);
                }
            }
        }
    }

    Ok(HostPsiStall {
        avg10: avg10.ok_or(HostLoadWarningReason::Malformed)?,
        avg60: avg60.ok_or(HostLoadWarningReason::Malformed)?,
        avg300: avg300.ok_or(HostLoadWarningReason::Malformed)?,
        total_us: total_us.ok_or(HostLoadWarningReason::Malformed)?,
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_psi_resource(
    text: &str,
) -> Result<(HostPsiStall, Option<HostPsiStall>), HostLoadWarningReason> {
    let mut some: Option<HostPsiStall> = None;
    let mut full: Option<HostPsiStall> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut toks = trimmed.split_whitespace();
        let kind = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
        match kind {
            "some" => {
                if some.is_some() {
                    return Err(HostLoadWarningReason::Malformed);
                }
                some = Some(parse_psi_stall_tokens(toks)?);
            }
            "full" => {
                if full.is_some() {
                    return Err(HostLoadWarningReason::Malformed);
                }
                full = Some(parse_psi_stall_tokens(toks)?);
            }
            _ => {
                for tok in toks {
                    if !tok.contains('=') {
                        return Err(HostLoadWarningReason::Malformed);
                    }
                }
            }
        }
    }

    let some = some.ok_or(HostLoadWarningReason::Malformed)?;
    Ok((some, full))
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CgroupV2Membership {
    V1Only,
    Unified(String),
}

#[cfg(any(target_os = "linux", test))]
fn is_safe_abs_cgroup_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\0') || path.ends_with(" (deleted)") {
        return false;
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_self_cgroup_v2(
    text: &str,
) -> Result<CgroupV2Membership, HostLoadWarningReason> {
    if text.trim().is_empty() {
        return Err(HostLoadWarningReason::Malformed);
    }
    let mut unified: Option<String> = None;
    let mut saw_any_valid_line = false;

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let Some(id) = parts.next() else {
            return Err(HostLoadWarningReason::Malformed);
        };
        let Some(controllers) = parts.next() else {
            return Err(HostLoadWarningReason::Malformed);
        };
        let Some(path) = parts.next() else {
            return Err(HostLoadWarningReason::Malformed);
        };
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HostLoadWarningReason::Malformed);
        }
        saw_any_valid_line = true;
        if id == "0" && controllers.is_empty() {
            if unified.is_some() {
                return Err(HostLoadWarningReason::Malformed);
            }
            if !is_safe_abs_cgroup_path(path) {
                return Err(HostLoadWarningReason::ScopeUnresolved);
            }
            unified = Some(normalize_abs_path(path));
        }
    }

    if !saw_any_valid_line {
        return Err(HostLoadWarningReason::Malformed);
    }
    match unified {
        Some(path) => Ok(CgroupV2Membership::Unified(path)),
        None => Ok(CgroupV2Membership::V1Only),
    }
}

#[cfg(any(target_os = "linux", test))]
fn normalize_abs_path(path: &str) -> String {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mountinfo_field(raw: &str) -> Result<String, HostLoadWarningReason> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len() {
                return Err(HostLoadWarningReason::Malformed);
            }
            let d1 = bytes[i + 1];
            let d2 = bytes[i + 2];
            let d3 = bytes[i + 3];
            if !(b'0'..=b'3').contains(&d1)
                || !(b'0'..=b'7').contains(&d2)
                || !(b'0'..=b'7').contains(&d3)
            {
                return Err(HostLoadWarningReason::Malformed);
            }
            let val = ((d1 - b'0') << 6) | ((d2 - b'0') << 3) | (d3 - b'0');
            if val == 0 {
                return Err(HostLoadWarningReason::Malformed);
            }
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| HostLoadWarningReason::Malformed)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_cgroup_v2_dir(
    self_cgroup_path: &str,
    mountinfo_text: &str,
) -> Result<String, HostLoadWarningReason> {
    let mut candidates: Vec<String> = Vec::new();
    let mut saw_cgroup2_mount = false;

    for line in mountinfo_text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(" - ") else {
            continue;
        };
        let lfields: Vec<&str> = lhs.split_whitespace().collect();
        let rfields: Vec<&str> = rhs.split_whitespace().collect();
        if lfields.len() < 6 || rfields.len() < 2 {
            continue;
        }
        if rfields[0] != "cgroup2" {
            continue;
        }
        saw_cgroup2_mount = true;
        let mount_root = unescape_mountinfo_field(lfields[3])?;
        let mount_point = unescape_mountinfo_field(lfields[4])?;
        if !is_safe_abs_cgroup_path(&mount_root) || !is_safe_abs_cgroup_path(&mount_point) {
            return Err(HostLoadWarningReason::ScopeUnresolved);
        }
        let norm_root = normalize_abs_path(&mount_root);
        let norm_mp = normalize_abs_path(&mount_point);

        let rel_subpath = if norm_root == "/" {
            Some(self_cgroup_path.trim_start_matches('/'))
        } else if self_cgroup_path == norm_root {
            Some("")
        } else {
            self_cgroup_path
                .strip_prefix(&norm_root)
                .and_then(|rest| rest.strip_prefix('/'))
        };

        if let Some(rel) = rel_subpath {
            let resolved = if rel.is_empty() {
                norm_mp
            } else if norm_mp == "/" {
                format!("/{rel}")
            } else {
                format!("{norm_mp}/{rel}")
            };
            if !candidates.contains(&resolved) {
                candidates.push(resolved);
            }
        }
    }

    if !saw_cgroup2_mount {
        return Err(HostLoadWarningReason::Unavailable);
    }
    match candidates.len() {
        1 => Ok(candidates.into_iter().next().unwrap()),
        _ => Err(HostLoadWarningReason::ScopeUnresolved),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_cpu_max(text: &str) -> Result<HostCgroupCpuMax, HostLoadWarningReason> {
    let mut toks = text.split_whitespace();
    let quota_tok = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
    let period_tok = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
    if toks.next().is_some() {
        return Err(HostLoadWarningReason::Malformed);
    }
    let quota_us = if quota_tok == "max" {
        HostCgroupLimit::Max
    } else {
        HostCgroupLimit::Finite(parse_canonical_u64_decimal(quota_tok)?)
    };
    let period_us = parse_canonical_u64_decimal(period_tok)?;
    if period_us == 0 {
        return Err(HostLoadWarningReason::OutOfRange);
    }
    Ok(HostCgroupCpuMax {
        quota_us,
        period_us,
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_memory_max(
    text: &str,
) -> Result<HostCgroupLimit, HostLoadWarningReason> {
    let mut toks = text.split_whitespace();
    let tok = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
    if toks.next().is_some() {
        return Err(HostLoadWarningReason::Malformed);
    }
    if tok == "max" {
        Ok(HostCgroupLimit::Max)
    } else {
        Ok(HostCgroupLimit::Finite(parse_canonical_u64_decimal(tok)?))
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_cgroup_memory_current(text: &str) -> Result<u64, HostLoadWarningReason> {
    let mut toks = text.split_whitespace();
    let tok = toks.next().ok_or(HostLoadWarningReason::Malformed)?;
    if toks.next().is_some() {
        return Err(HostLoadWarningReason::Malformed);
    }
    parse_canonical_u64_decimal(tok)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_macos_loadavg_bytes(raw: &[u8]) -> Result<HostLoadAvg, HostLoadWarningReason> {
    // 64-bit Darwin struct loadavg: uint32_t ldavg[3] (0..12), 4B pad (12..16), int64_t fscale (16..24).
    if raw.len() != 24 {
        return Err(HostLoadWarningReason::Malformed);
    }
    let ld0 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let ld1 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let ld2 = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let fscale = i64::from_le_bytes(raw[16..24].try_into().unwrap());
    if fscale <= 0 {
        return Err(HostLoadWarningReason::Malformed);
    }
    let scale = fscale as f64;
    let one = (ld0 as f64) / scale;
    let five = (ld1 as f64) / scale;
    let fifteen = (ld2 as f64) / scale;
    if !one.is_finite() || !five.is_finite() || !fifteen.is_finite() {
        return Err(HostLoadWarningReason::Malformed);
    }
    Ok(HostLoadAvg { one, five, fifteen })
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_macos_pressure_level(
    level: i32,
) -> Result<HostMemoryPressureLevel, HostLoadWarningReason> {
    match level {
        1 => Ok(HostMemoryPressureLevel::Normal),
        2 => Ok(HostMemoryPressureLevel::Warn),
        4 => Ok(HostMemoryPressureLevel::Critical),
        _ => Err(HostLoadWarningReason::Malformed),
    }
}

// ============================================================================
// Abstract Collector Assembly (Used by Live OS Readers & Conformance Fixtures)
// ============================================================================

#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_linux_host_load<F>(
    timestamp: String,
    cpu_online: Result<String, RawSourceError>,
    loadavg: Result<String, RawSourceError>,
    meminfo: Result<String, RawSourceError>,
    psi_cpu: Result<String, RawSourceError>,
    psi_memory: Result<String, RawSourceError>,
    psi_io: Result<String, RawSourceError>,
    self_cgroup_before: Result<String, RawSourceError>,
    mountinfo: Result<String, RawSourceError>,
    mut read_cgroup_file: F,
    mut read_self_cgroup_after: impl FnMut() -> Result<String, RawSourceError>,
) -> SysprimsResult<HostLoadSnapshot>
where
    F: FnMut(&str) -> Result<String, RawSourceError>,
{
    let mut warnings = Vec::new();
    let mut first_errno: i32 = 0;
    let mut note_errno = |e: i32| {
        if first_errno == 0 && e != 0 {
            first_errno = e;
        }
    };

    let logical_cpus = match cpu_online {
        Ok(text) => match parse_linux_cpu_online_list(&text) {
            Ok(n) => Some(n),
            Err(reason) => {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::CpuLogicalCpus,
                    reason,
                });
                None
            }
        },
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLogicalCpus,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let load_avg = match loadavg {
        Ok(text) => match parse_linux_loadavg(&text) {
            Ok(la) => Some(la),
            Err(reason) => {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::CpuLoadAvg,
                    reason,
                });
                None
            }
        },
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLoadAvg,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let (total_bytes, available_bytes, available_basis) = match meminfo {
        Ok(text) => {
            let (tot, tot_w, avail, avail_w) = parse_linux_meminfo(&text);
            if let Some(reason) = tot_w {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::MemoryTotalBytes,
                    reason,
                });
            }
            if let Some(reason) = avail_w {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::MemoryAvailableBytes,
                    reason,
                });
            }
            let basis = avail.map(|_| HostMemoryAvailableBasis::LinuxMeminfoMemAvailable);
            (tot, avail, basis)
        }
        Err(err) => {
            note_errno(err.errno());
            let reason = err.warning_reason();
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::MemoryTotalBytes,
                reason,
            });
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::MemoryAvailableBytes,
                reason,
            });
            (None, None, None)
        }
    };

    let psi_cpu_val = match psi_cpu {
        Ok(text) => match parse_linux_psi_resource(&text) {
            Ok((some, _compat_full)) => Some(HostPsiCpuResource { some }),
            Err(reason) => {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::PressurePsiCpu,
                    reason,
                });
                None
            }
        },
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::PressurePsiCpu,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let mut eval_full_psi = |res: Result<String, RawSourceError>,
                             field: HostLoadWarningField|
     -> Option<HostPsiResource> {
        match res {
            Ok(text) => match parse_linux_psi_resource(&text) {
                Ok((some, full)) => Some(HostPsiResource { some, full }),
                Err(reason) => {
                    warnings.push(HostLoadWarning { field, reason });
                    None
                }
            },
            Err(err) => {
                note_errno(err.errno());
                warnings.push(HostLoadWarning {
                    field,
                    reason: err.warning_reason(),
                });
                None
            }
        }
    };

    let psi_mem_val = eval_full_psi(psi_memory, HostLoadWarningField::PressurePsiMemory);
    let psi_io_val = eval_full_psi(psi_io, HostLoadWarningField::PressurePsiIo);

    let psi = if psi_cpu_val.is_some() || psi_mem_val.is_some() || psi_io_val.is_some() {
        Some(HostPsi {
            cpu: psi_cpu_val,
            memory: psi_mem_val,
            io: psi_io_val,
        })
    } else {
        None
    };

    let cgroup = match self_cgroup_before {
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::Cgroup,
                reason: err.warning_reason(),
            });
            None
        }
        Ok(before_text) => match parse_proc_self_cgroup_v2(&before_text) {
            Err(reason) => {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::Cgroup,
                    reason,
                });
                None
            }
            Ok(CgroupV2Membership::V1Only) => None,
            Ok(CgroupV2Membership::Unified(cg_path)) => match mountinfo {
                Err(err) => {
                    note_errno(err.errno());
                    warnings.push(HostLoadWarning {
                        field: HostLoadWarningField::Cgroup,
                        reason: err.warning_reason(),
                    });
                    None
                }
                Ok(mi_text) => match resolve_cgroup_v2_dir(&cg_path, &mi_text) {
                    Err(reason) => {
                        warnings.push(HostLoadWarning {
                            field: HostLoadWarningField::Cgroup,
                            reason,
                        });
                        None
                    }
                    Ok(dir) => {
                        let join_cg = |name: &str| -> String {
                            if dir == "/" {
                                format!("/{name}")
                            } else {
                                format!("{dir}/{name}")
                            }
                        };
                        let mut cg_warnings = Vec::new();

                        let cpu_max = match read_cgroup_file(&join_cg("cpu.max")) {
                            Ok(t) => match parse_cgroup_cpu_max(&t) {
                                Ok(v) => Some(v),
                                Err(reason) => {
                                    cg_warnings.push(HostLoadWarning {
                                        field: HostLoadWarningField::CgroupCpuMax,
                                        reason,
                                    });
                                    None
                                }
                            },
                            Err(err) => {
                                note_errno(err.errno());
                                cg_warnings.push(HostLoadWarning {
                                    field: HostLoadWarningField::CgroupCpuMax,
                                    reason: err.warning_reason(),
                                });
                                None
                            }
                        };

                        let memory_max_bytes = match read_cgroup_file(&join_cg("memory.max")) {
                            Ok(t) => match parse_cgroup_memory_max(&t) {
                                Ok(v) => Some(v),
                                Err(reason) => {
                                    cg_warnings.push(HostLoadWarning {
                                        field: HostLoadWarningField::CgroupMemoryMaxBytes,
                                        reason,
                                    });
                                    None
                                }
                            },
                            Err(err) => {
                                note_errno(err.errno());
                                cg_warnings.push(HostLoadWarning {
                                    field: HostLoadWarningField::CgroupMemoryMaxBytes,
                                    reason: err.warning_reason(),
                                });
                                None
                            }
                        };

                        let memory_current_bytes =
                            match read_cgroup_file(&join_cg("memory.current")) {
                                Ok(t) => match parse_cgroup_memory_current(&t) {
                                    Ok(v) => Some(v),
                                    Err(reason) => {
                                        cg_warnings.push(HostLoadWarning {
                                            field: HostLoadWarningField::CgroupMemoryCurrentBytes,
                                            reason,
                                        });
                                        None
                                    }
                                },
                                Err(err) => {
                                    note_errno(err.errno());
                                    cg_warnings.push(HostLoadWarning {
                                        field: HostLoadWarningField::CgroupMemoryCurrentBytes,
                                        reason: err.warning_reason(),
                                    });
                                    None
                                }
                            };

                        // Recheck /proc/self/cgroup membership after controller reads.
                        let still_same = match read_self_cgroup_after() {
                            Ok(after_text) => matches!(
                                parse_proc_self_cgroup_v2(&after_text),
                                Ok(CgroupV2Membership::Unified(after_path)) if after_path == cg_path
                            ),
                            Err(err) => {
                                note_errno(err.errno());
                                false
                            }
                        };

                        if still_same {
                            warnings.extend(cg_warnings);
                            Some(HostCgroupV2 {
                                version: 2,
                                scope: HostCgroupScope::CurrentCgroup,
                                cpu_max,
                                memory_max_bytes,
                                memory_current_bytes,
                            })
                        } else {
                            warnings.push(HostLoadWarning {
                                field: HostLoadWarningField::Cgroup,
                                reason: HostLoadWarningReason::ScopeUnresolved,
                            });
                            None
                        }
                    }
                },
            },
        },
    };

    finalize_snapshot(
        HostLoadSnapshot {
            schema_id: HOST_LOAD_SNAPSHOT_V1.to_string(),
            timestamp,
            platform: "linux".to_string(),
            cpu: HostLoadCpu {
                logical_cpus,
                load_avg,
            },
            memory: HostLoadMemory {
                total_bytes,
                available_bytes,
                available_basis,
            },
            pressure: HostLoadPressure {
                memory_level: None,
                memory_load_pct: None,
                psi,
            },
            cgroup,
            warnings,
        },
        first_errno,
    )
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn assemble_macos_host_load(
    timestamp: String,
    hw_logicalcpu: Result<i32, RawSourceError>,
    vm_loadavg: Result<Vec<u8>, RawSourceError>,
    hw_memsize: Result<u64, RawSourceError>,
    vm_pressure_level: Result<i32, RawSourceError>,
) -> SysprimsResult<HostLoadSnapshot> {
    let mut warnings = Vec::new();
    let mut first_errno: i32 = 0;
    let mut note_errno = |e: i32| {
        if first_errno == 0 && e != 0 {
            first_errno = e;
        }
    };

    let logical_cpus = match hw_logicalcpu {
        Ok(v) if v > 0 => Some(v as u32),
        Ok(_) => {
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLogicalCpus,
                reason: HostLoadWarningReason::OutOfRange,
            });
            None
        }
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLogicalCpus,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let load_avg = match vm_loadavg {
        Ok(bytes) => match parse_macos_loadavg_bytes(&bytes) {
            Ok(la) => Some(la),
            Err(reason) => {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::CpuLoadAvg,
                    reason,
                });
                None
            }
        },
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLoadAvg,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let total_bytes = match hw_memsize {
        Ok(v) if v > 0 => Some(v),
        Ok(_) => {
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::MemoryTotalBytes,
                reason: HostLoadWarningReason::OutOfRange,
            });
            None
        }
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::MemoryTotalBytes,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let memory_level = match vm_pressure_level {
        Ok(v) => match parse_macos_pressure_level(v) {
            Ok(lvl) => Some(lvl),
            Err(reason) => {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::PressureMemoryLevel,
                    reason,
                });
                None
            }
        },
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::PressureMemoryLevel,
                reason: err.warning_reason(),
            });
            None
        }
    };

    finalize_snapshot(
        HostLoadSnapshot {
            schema_id: HOST_LOAD_SNAPSHOT_V1.to_string(),
            timestamp,
            platform: "macos".to_string(),
            cpu: HostLoadCpu {
                logical_cpus,
                load_avg,
            },
            memory: HostLoadMemory {
                total_bytes,
                available_bytes: None,
                available_basis: None,
            },
            pressure: HostLoadPressure {
                memory_level,
                memory_load_pct: None,
                psi: None,
            },
            cgroup: None,
            warnings,
        },
        first_errno,
    )
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawWindowsMemoryStatus {
    pub memory_load: u32,
    pub total_phys: u64,
    pub avail_phys: u64,
}

#[cfg(any(windows, test))]
pub(crate) fn assemble_windows_host_load(
    timestamp: String,
    active_processor_count: Result<u32, RawSourceError>,
    memory_status: Result<RawWindowsMemoryStatus, RawSourceError>,
) -> SysprimsResult<HostLoadSnapshot> {
    let mut warnings = Vec::new();
    let mut first_errno: i32 = 0;
    let mut note_errno = |e: i32| {
        if first_errno == 0 && e != 0 {
            first_errno = e;
        }
    };

    let logical_cpus = match active_processor_count {
        Ok(v) if v > 0 => Some(v),
        Ok(_) => {
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLogicalCpus,
                reason: HostLoadWarningReason::OutOfRange,
            });
            None
        }
        Err(err) => {
            note_errno(err.errno());
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::CpuLogicalCpus,
                reason: err.warning_reason(),
            });
            None
        }
    };

    let (total_bytes, available_bytes, available_basis, memory_load_pct) = match memory_status {
        Ok(ms) => {
            let total = if ms.total_phys > 0 {
                Some(ms.total_phys)
            } else {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::MemoryTotalBytes,
                    reason: HostLoadWarningReason::OutOfRange,
                });
                None
            };
            let (avail, basis) = if let Some(t) = total {
                if ms.avail_phys <= t {
                    (
                        Some(ms.avail_phys),
                        Some(HostMemoryAvailableBasis::WindowsAvailPhys),
                    )
                } else {
                    warnings.push(HostLoadWarning {
                        field: HostLoadWarningField::MemoryAvailableBytes,
                        reason: HostLoadWarningReason::OutOfRange,
                    });
                    (None, None)
                }
            } else {
                (
                    Some(ms.avail_phys),
                    Some(HostMemoryAvailableBasis::WindowsAvailPhys),
                )
            };
            let load_pct = if ms.memory_load <= 100 {
                Some(ms.memory_load as f64)
            } else {
                warnings.push(HostLoadWarning {
                    field: HostLoadWarningField::PressureMemoryLoadPct,
                    reason: HostLoadWarningReason::OutOfRange,
                });
                None
            };
            (total, avail, basis, load_pct)
        }
        Err(err) => {
            note_errno(err.errno());
            let reason = err.warning_reason();
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::MemoryTotalBytes,
                reason,
            });
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::MemoryAvailableBytes,
                reason,
            });
            warnings.push(HostLoadWarning {
                field: HostLoadWarningField::PressureMemoryLoadPct,
                reason,
            });
            (None, None, None, None)
        }
    };

    finalize_snapshot(
        HostLoadSnapshot {
            schema_id: HOST_LOAD_SNAPSHOT_V1.to_string(),
            timestamp,
            platform: "windows".to_string(),
            cpu: HostLoadCpu {
                logical_cpus,
                load_avg: None,
            },
            memory: HostLoadMemory {
                total_bytes,
                available_bytes,
                available_basis,
            },
            pressure: HostLoadPressure {
                memory_level: None,
                memory_load_pct,
                psi: None,
            },
            cgroup: None,
            warnings,
        },
        first_errno,
    )
}

// ============================================================================
// Live OS Collectors
// ============================================================================

/// Capture a single read-only, zero-fork, zero-sleep host load and pressure snapshot.
///
/// Returns a partial [`HostLoadSnapshot`] with structured [`HostLoadWarning`]
/// entries when at least one observation succeeds, or [`SysprimsError::System`]
/// (or [`SysprimsError::NotSupported`] on unrecognized OSes) if no observation
/// succeeds.
pub fn host_load() -> SysprimsResult<HostLoadSnapshot> {
    let timestamp = now_rfc3339();
    collect_live_host_load(timestamp)
}

#[cfg(target_os = "linux")]
fn map_linux_io_error(err: std::io::Error) -> RawSourceError {
    let errno = err.raw_os_error().unwrap_or(0);
    match errno {
        libc::EPERM | libc::EACCES => RawSourceError::PermissionDenied(errno),
        libc::ENOENT | libc::ENOTDIR | libc::ESRCH => RawSourceError::NotFound(errno),
        libc::EOPNOTSUPP => RawSourceError::Unsupported(errno),
        _ => match err.kind() {
            std::io::ErrorKind::PermissionDenied => RawSourceError::PermissionDenied(errno),
            std::io::ErrorKind::NotFound => RawSourceError::NotFound(errno),
            _ => RawSourceError::Other(errno),
        },
    }
}

#[cfg(target_os = "linux")]
fn read_bounded_linux_text(path: &str, max_bytes: usize) -> Result<String, RawSourceError> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(map_linux_io_error)?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(map_linux_io_error)?;
    if buf.len() > max_bytes {
        return Err(RawSourceError::Other(libc::EFBIG));
    }
    String::from_utf8(buf).map_err(|_| RawSourceError::Other(libc::EINVAL))
}

#[cfg(target_os = "linux")]
fn collect_live_host_load(timestamp: String) -> SysprimsResult<HostLoadSnapshot> {
    assemble_linux_host_load(
        timestamp,
        read_bounded_linux_text("/sys/devices/system/cpu/online", MAX_SMALL_HOST_TEXT_BYTES),
        read_bounded_linux_text("/proc/loadavg", MAX_SMALL_HOST_TEXT_BYTES),
        read_bounded_linux_text("/proc/meminfo", MAX_PROC_TEXT_BYTES),
        read_bounded_linux_text("/proc/pressure/cpu", MAX_SMALL_HOST_TEXT_BYTES),
        read_bounded_linux_text("/proc/pressure/memory", MAX_SMALL_HOST_TEXT_BYTES),
        read_bounded_linux_text("/proc/pressure/io", MAX_SMALL_HOST_TEXT_BYTES),
        read_bounded_linux_text("/proc/self/cgroup", MAX_SMALL_HOST_TEXT_BYTES),
        read_bounded_linux_text("/proc/self/mountinfo", MAX_PROC_TEXT_BYTES),
        |cg_file| read_bounded_linux_text(cg_file, MAX_SMALL_HOST_TEXT_BYTES),
        || read_bounded_linux_text("/proc/self/cgroup", MAX_SMALL_HOST_TEXT_BYTES),
    )
}

#[cfg(target_os = "macos")]
fn map_macos_errno(errno: i32) -> RawSourceError {
    match errno {
        libc::EPERM | libc::EACCES => RawSourceError::PermissionDenied(errno),
        libc::ENOENT => RawSourceError::NotFound(errno),
        libc::ENOTSUP | libc::EOPNOTSUPP => RawSourceError::Unsupported(errno),
        _ => RawSourceError::Other(errno),
    }
}

#[cfg(target_os = "macos")]
fn sysctl_raw_macos(name: &std::ffi::CStr, max_len: usize) -> Result<Vec<u8>, RawSourceError> {
    let mut buf = vec![0u8; max_len];
    let mut size: libc::size_t = buf.len();
    // SAFETY: `name` is NUL-terminated, `buf` and `size` point to valid owned
    // storage of `max_len` bytes, and no new sysctl value is written.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(map_macos_errno(errno));
    }
    if size > buf.len() {
        return Err(RawSourceError::Other(libc::ENOMEM));
    }
    buf.truncate(size);
    Ok(buf)
}

#[cfg(target_os = "macos")]
fn sysctl_i32_macos(name: &std::ffi::CStr) -> Result<i32, RawSourceError> {
    let bytes = sysctl_raw_macos(name, std::mem::size_of::<i32>())?;
    if bytes.len() != std::mem::size_of::<i32>() {
        return Err(RawSourceError::Other(libc::EINVAL));
    }
    Ok(i32::from_ne_bytes(bytes.try_into().unwrap()))
}

#[cfg(target_os = "macos")]
fn sysctl_u64_macos(name: &std::ffi::CStr) -> Result<u64, RawSourceError> {
    let bytes = sysctl_raw_macos(name, std::mem::size_of::<u64>())?;
    if bytes.len() != std::mem::size_of::<u64>() {
        return Err(RawSourceError::Other(libc::EINVAL));
    }
    Ok(u64::from_ne_bytes(bytes.try_into().unwrap()))
}

#[cfg(target_os = "macos")]
fn collect_live_host_load(timestamp: String) -> SysprimsResult<HostLoadSnapshot> {
    assemble_macos_host_load(
        timestamp,
        sysctl_i32_macos(c"hw.logicalcpu"),
        sysctl_raw_macos(c"vm.loadavg", 64),
        sysctl_u64_macos(c"hw.memsize"),
        sysctl_i32_macos(c"kern.memorystatus_vm_pressure_level"),
    )
}

#[cfg(windows)]
fn collect_live_host_load(timestamp: String) -> SysprimsResult<HostLoadSnapshot> {
    use std::mem;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::{GetActiveProcessorCount, ALL_PROCESSOR_GROUPS};

    let map_win_err = |code: u32| -> RawSourceError {
        let errno = i32::try_from(code).unwrap_or(i32::MAX);
        if code == ERROR_ACCESS_DENIED {
            RawSourceError::PermissionDenied(errno)
        } else {
            RawSourceError::Other(errno)
        }
    };

    // SAFETY: `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)` takes a constant group selector.
    let active_cpus = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    let cpu_res = if active_cpus > 0 {
        Ok(active_cpus)
    } else {
        let code = unsafe { GetLastError() };
        Err(map_win_err(code))
    };

    let mem_res = unsafe {
        let mut status: MEMORYSTATUSEX = mem::zeroed();
        status.dwLength = mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) != 0 {
            Ok(RawWindowsMemoryStatus {
                memory_load: status.dwMemoryLoad,
                total_phys: status.ullTotalPhys,
                avail_phys: status.ullAvailPhys,
            })
        } else {
            Err(map_win_err(GetLastError()))
        }
    };

    assemble_windows_host_load(timestamp, cpu_res, mem_res)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn collect_live_host_load(_timestamp: String) -> SysprimsResult<HostLoadSnapshot> {
    Err(SysprimsError::not_supported("host_load", get_platform()))
}

// ============================================================================
// Unit & Conformance Fixture Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[derive(Debug, Clone, Deserialize)]
    struct FixtureSource {
        status: String,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        raw_hex: Option<String>,
        #[serde(default)]
        i32: Option<i32>,
        #[serde(default)]
        u32: Option<u32>,
        #[serde(default)]
        u64: Option<String>,
        #[serde(default)]
        memory_load: Option<u32>,
        #[serde(default)]
        total_phys: Option<String>,
        #[serde(default)]
        avail_phys: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct FixtureInputs {
        #[serde(default)]
        cpu_online: Option<FixtureSource>,
        #[serde(default)]
        loadavg: Option<FixtureSource>,
        #[serde(default)]
        meminfo: Option<FixtureSource>,
        #[serde(default)]
        psi_cpu: Option<FixtureSource>,
        #[serde(default)]
        psi_memory: Option<FixtureSource>,
        #[serde(default)]
        psi_io: Option<FixtureSource>,
        #[serde(default)]
        self_cgroup_before: Option<FixtureSource>,
        #[serde(default)]
        self_cgroup_after: Option<FixtureSource>,
        #[serde(default)]
        mountinfo: Option<FixtureSource>,
        #[serde(default)]
        cgroup_files: BTreeMap<String, FixtureSource>,
        #[serde(default)]
        hw_logicalcpu: Option<FixtureSource>,
        #[serde(default)]
        vm_loadavg: Option<FixtureSource>,
        #[serde(default)]
        hw_memsize: Option<FixtureSource>,
        #[serde(default)]
        vm_pressure_level: Option<FixtureSource>,
        #[serde(default)]
        active_processor_count: Option<FixtureSource>,
        #[serde(default)]
        memory_status: Option<FixtureSource>,
    }

    #[derive(Debug, Deserialize)]
    struct CollectorVector {
        id: String,
        platform: String,
        timestamp: String,
        inputs: FixtureInputs,
        #[serde(default)]
        expected_snapshot: Option<serde_json::Value>,
        #[serde(default)]
        expected_error_category: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct WireRejectionVector {
        id: String,
        payload: serde_json::Value,
    }

    #[derive(Debug, Deserialize)]
    struct RawWireRejectionVector {
        id: String,
        raw_json: String,
    }

    #[derive(Debug, Deserialize)]
    struct HostLoadConformanceDoc {
        schema_id: String,
        collector_vectors: Vec<CollectorVector>,
        wire_rejection_vectors: Vec<WireRejectionVector>,
        #[serde(default)]
        raw_wire_rejection_vectors: Vec<RawWireRejectionVector>,
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn status_to_err(status: &str) -> RawSourceError {
        match status {
            "permission_denied" => RawSourceError::PermissionDenied(13),
            "not_found" => RawSourceError::NotFound(2),
            "unsupported" => RawSourceError::Unsupported(95),
            _ => RawSourceError::Other(5),
        }
    }

    fn src_text(opt: &Option<FixtureSource>) -> Result<String, RawSourceError> {
        let Some(s) = opt else {
            return Err(RawSourceError::NotFound(2));
        };
        if s.status == "ok" {
            Ok(s.text.clone().unwrap_or_default())
        } else {
            Err(status_to_err(&s.status))
        }
    }

    fn src_i32(opt: &Option<FixtureSource>) -> Result<i32, RawSourceError> {
        let Some(s) = opt else {
            return Err(RawSourceError::NotFound(2));
        };
        if s.status == "ok" {
            Ok(s.i32.expect("missing i32 in ok fixture"))
        } else {
            Err(status_to_err(&s.status))
        }
    }

    fn src_u32(opt: &Option<FixtureSource>) -> Result<u32, RawSourceError> {
        let Some(s) = opt else {
            return Err(RawSourceError::NotFound(2));
        };
        if s.status == "ok" {
            Ok(s.u32.expect("missing u32 in ok fixture"))
        } else {
            Err(status_to_err(&s.status))
        }
    }

    fn src_u64(opt: &Option<FixtureSource>) -> Result<u64, RawSourceError> {
        let Some(s) = opt else {
            return Err(RawSourceError::NotFound(2));
        };
        if s.status == "ok" {
            Ok(s.u64
                .as_deref()
                .expect("missing u64 string in ok fixture")
                .parse::<u64>()
                .unwrap())
        } else {
            Err(status_to_err(&s.status))
        }
    }

    fn src_bytes(opt: &Option<FixtureSource>) -> Result<Vec<u8>, RawSourceError> {
        let Some(s) = opt else {
            return Err(RawSourceError::NotFound(2));
        };
        if s.status == "ok" {
            Ok(decode_hex(s.raw_hex.as_deref().unwrap_or_default()))
        } else {
            Err(status_to_err(&s.status))
        }
    }

    fn host_load_vectors_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("testdata")
            .join("conformance")
            .join("proc")
            .join("host-load-v1.json")
    }

    #[test]
    fn test_host_load_conformance_vectors() {
        let raw = std::fs::read_to_string(host_load_vectors_path()).unwrap();
        let doc: HostLoadConformanceDoc = serde_json::from_str(&raw).unwrap();
        assert_eq!(doc.schema_id, HOST_LOAD_SNAPSHOT_V1);

        for v in &doc.collector_vectors {
            let result = match v.platform.as_str() {
                "linux" => assemble_linux_host_load(
                    v.timestamp.clone(),
                    src_text(&v.inputs.cpu_online),
                    src_text(&v.inputs.loadavg),
                    src_text(&v.inputs.meminfo),
                    src_text(&v.inputs.psi_cpu),
                    src_text(&v.inputs.psi_memory),
                    src_text(&v.inputs.psi_io),
                    src_text(&v.inputs.self_cgroup_before),
                    src_text(&v.inputs.mountinfo),
                    |path| {
                        let opt = v.inputs.cgroup_files.get(path).cloned();
                        src_text(&opt)
                    },
                    || src_text(&v.inputs.self_cgroup_after),
                ),
                "macos" => assemble_macos_host_load(
                    v.timestamp.clone(),
                    src_i32(&v.inputs.hw_logicalcpu),
                    src_bytes(&v.inputs.vm_loadavg),
                    src_u64(&v.inputs.hw_memsize),
                    src_i32(&v.inputs.vm_pressure_level),
                ),
                "windows" => {
                    let mem_status = match &v.inputs.memory_status {
                        Some(s) if s.status == "ok" => Ok(RawWindowsMemoryStatus {
                            memory_load: s.memory_load.unwrap(),
                            total_phys: s.total_phys.as_deref().unwrap().parse().unwrap(),
                            avail_phys: s.avail_phys.as_deref().unwrap().parse().unwrap(),
                        }),
                        Some(s) => Err(status_to_err(&s.status)),
                        None => Err(RawSourceError::NotFound(2)),
                    };
                    assemble_windows_host_load(
                        v.timestamp.clone(),
                        src_u32(&v.inputs.active_processor_count),
                        mem_status,
                    )
                }
                other => panic!("unexpected fixture platform: {other}"),
            };

            if let Some(expected) = &v.expected_snapshot {
                let snap =
                    result.unwrap_or_else(|e| panic!("vector {} failed unexpectedly: {e}", v.id));
                snap.validate().unwrap();
                let got_val = serde_json::to_value(&snap).unwrap();
                assert_eq!(&got_val, expected, "vector {} wire mismatch", v.id);

                // Verify strict round-trip deserialization.
                let encoded = serde_json::to_string(&snap).unwrap();
                let round_tripped = parse_host_load_snapshot_json(&encoded).unwrap();
                assert_eq!(round_tripped, snap, "vector {} round-trip mismatch", v.id);
            } else if let Some(expected_cat) = &v.expected_error_category {
                let err = result.expect_err(&format!("vector {} expected error", v.id));
                assert_eq!(
                    expected_cat, "system",
                    "unexpected expected_error_category in {}",
                    v.id
                );
                assert!(
                    matches!(err, SysprimsError::System { .. }),
                    "vector {} expected System error, got {err:?}",
                    v.id
                );
            } else {
                panic!("vector {} missing expected outcome", v.id);
            }
        }

        for rv in &doc.wire_rejection_vectors {
            let raw_payload = serde_json::to_string(&rv.payload).unwrap();
            let res = parse_host_load_snapshot_json(&raw_payload);
            assert!(
                matches!(res, Err(SysprimsError::InvalidArgument { .. })),
                "wire rejection vector {} should fail with InvalidArgument, got {res:?}",
                rv.id
            );
        }

        for rrv in &doc.raw_wire_rejection_vectors {
            let res = parse_host_load_snapshot_json(&rrv.raw_json);
            assert!(
                matches!(res, Err(SysprimsError::InvalidArgument { .. })),
                "raw wire rejection vector {} should fail with InvalidArgument, got {res:?}",
                rrv.id
            );
        }
    }

    #[test]
    fn test_live_host_load_smoke() {
        let snap = host_load().expect("live host_load() must succeed on supported dev/CI host");
        snap.validate().unwrap();
        assert_eq!(snap.schema_id, HOST_LOAD_SNAPSHOT_V1);
        assert_eq!(snap.platform, get_platform());
        assert!(snap.has_any_observation());
        assert!(snap.cpu.logical_cpus.unwrap_or(0) >= 1);
        assert!(snap.memory.total_bytes.unwrap_or(0) > 0);
    }
}
