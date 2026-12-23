// SPDX-License-Identifier: MIT OR Apache-2.0

//! Example consumer-owned admission gate built on `sysprims_proc::host_load()`.
//!
//! `sysprims` emits raw, honest platform and caller-cgroup observations without
//! embedding admission thresholds or cross-OS scalar projections. Callers own:
//! 1. Monotonic freshness and collection-latency bounds (deferring on stale
//!    evidence rather than acting on old observations),
//! 2. Explicit required-evidence rules per platform (distinguishing structurally
//!    unsupported OS fields from missing/degraded observations), and
//! 3. Independent evaluation of host-wide metrics vs local caller cgroup v2
//!    limits (never dividing system load average by local cgroup CPU quota).

use std::time::{Duration, Instant};

use sysprims_proc::{
    host_load, HostCgroupLimit, HostLoadSnapshot, HostLoadWarningField, HostMemoryPressureLevel,
};

#[derive(Debug, Clone)]
struct ObservedHostLoad {
    snapshot: HostLoadSnapshot,
    collected_at: Instant,
    collection_duration: Duration,
}

impl ObservedHostLoad {
    fn collect() -> Result<Self, sysprims_core::SysprimsError> {
        let started = Instant::now();
        let snapshot = host_load()?;
        let finished = Instant::now();
        Ok(Self {
            snapshot,
            collected_at: finished,
            collection_duration: finished.saturating_duration_since(started),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdmissionDecision {
    Admit,
    Defer { reason: String },
}

#[derive(Debug, Clone)]
struct AdmissionPolicy {
    /// Maximum monotonic age of a snapshot before it is treated as stale.
    max_snapshot_age: Duration,
    /// Maximum collection duration before treating the host probe itself as stalled.
    max_collection_duration: Duration,
    /// Maximum host 1-minute load average per host logical CPU (Linux & macOS).
    max_host_load_per_logical_cpu: f64,
    /// Minimum local cgroup v2 CPU bandwidth budget in cores (`quota_us / period_us`).
    min_cgroup_cpu_quota_cores: f64,
    /// Minimum required available host or cgroup memory headroom in bytes.
    min_headroom_bytes: u64,
    /// Maximum Windows physical memory load percentage (`0.0..=100.0`).
    max_windows_memory_load_pct: f64,
    /// Maximum Linux memory PSI `some.avg10` stall percentage (`0.0..=100.0`).
    max_linux_memory_psi_some_avg10: f64,
    /// Require complete Linux caller cgroup v2 controller evidence (`cpu.max` + `memory.*`).
    require_linux_cgroup_limits: bool,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            max_snapshot_age: Duration::from_secs(2),
            max_collection_duration: Duration::from_millis(250),
            max_host_load_per_logical_cpu: 1.5,
            min_cgroup_cpu_quota_cores: 0.25,
            min_headroom_bytes: 256 * 1024 * 1024, // 256 MiB
            max_windows_memory_load_pct: 90.0,
            max_linux_memory_psi_some_avg10: 25.0,
            require_linux_cgroup_limits: true,
        }
    }
}

fn has_warning_for(snapshot: &HostLoadSnapshot, fields: &[HostLoadWarningField]) -> bool {
    snapshot.warnings.iter().any(|w| fields.contains(&w.field))
}

fn evaluate_admission(
    observed: &ObservedHostLoad,
    now: Instant,
    policy: &AdmissionPolicy,
) -> AdmissionDecision {
    // 0. Monotonic freshness and collection-latency check (stale evidence defers).
    if observed.collection_duration > policy.max_collection_duration {
        return AdmissionDecision::Defer {
            reason: format!(
                "host_load collection took {:?}, exceeding {:?}",
                observed.collection_duration, policy.max_collection_duration
            ),
        };
    }
    let Some(age) = now.checked_duration_since(observed.collected_at) else {
        return AdmissionDecision::Defer {
            reason: "evaluation timestamp precedes observation timestamp".to_string(),
        };
    };
    if age > policy.max_snapshot_age {
        return AdmissionDecision::Defer {
            reason: format!(
                "snapshot age {:?} exceeds max_snapshot_age {:?}",
                age, policy.max_snapshot_age
            ),
        };
    }

    let snapshot = &observed.snapshot;

    // 1. Host CPU capacity is required on every platform; Unix also requires load_avg.
    let Some(host_cpus) = snapshot.cpu.logical_cpus.filter(|&n| n > 0) else {
        return AdmissionDecision::Defer {
            reason: "required cpu.logical_cpus observation is unavailable".to_string(),
        };
    };

    if matches!(snapshot.platform.as_str(), "linux" | "macos") {
        let Some(load_avg) = snapshot.cpu.load_avg else {
            return AdmissionDecision::Defer {
                reason: "required Unix cpu.load_avg observation is unavailable".to_string(),
            };
        };
        let ratio = load_avg.one / f64::from(host_cpus);
        if ratio > policy.max_host_load_per_logical_cpu {
            return AdmissionDecision::Defer {
                reason: format!(
                    "host 1m load/logical_cpus ratio {:.2} exceeds threshold {:.2}",
                    ratio, policy.max_host_load_per_logical_cpu
                ),
            };
        }
    }

    // 2. Caller cgroup v2 local constraints (Linux only; structurally null on macOS/Windows).
    if snapshot.platform == "linux" {
        let cgroup_degraded = has_warning_for(
            snapshot,
            &[
                HostLoadWarningField::Cgroup,
                HostLoadWarningField::CgroupCpuMax,
                HostLoadWarningField::CgroupMemoryMaxBytes,
                HostLoadWarningField::CgroupMemoryCurrentBytes,
            ],
        );
        if cgroup_degraded && policy.require_linux_cgroup_limits {
            return AdmissionDecision::Defer {
                reason: "caller cgroup v2 observation is degraded or unresolved".to_string(),
            };
        }

        match snapshot.cgroup.as_ref() {
            Some(cg) => {
                match cg.cpu_max.as_ref() {
                    Some(cpu_max) => {
                        if let HostCgroupLimit::Finite(quota_us) = cpu_max.quota_us {
                            let quota_cores = (quota_us as f64) / (cpu_max.period_us as f64);
                            if quota_cores < policy.min_cgroup_cpu_quota_cores {
                                return AdmissionDecision::Defer {
                                    reason: format!(
                                        "caller cgroup cpu.max quota {:.2} cores is below minimum {:.2}",
                                        quota_cores, policy.min_cgroup_cpu_quota_cores
                                    ),
                                };
                            }
                        }
                    }
                    None if policy.require_linux_cgroup_limits => {
                        return AdmissionDecision::Defer {
                            reason: "required Linux cgroup.cpu_max is unavailable".to_string(),
                        };
                    }
                    None => {}
                }

                match cg.memory_max_bytes {
                    Some(HostCgroupLimit::Finite(max_b)) => {
                        let Some(cur_b) = cg.memory_current_bytes else {
                            return AdmissionDecision::Defer {
                                reason:
                                    "caller cgroup has finite memory.max but memory.current is unavailable"
                                        .to_string(),
                            };
                        };
                        let remaining = max_b.saturating_sub(cur_b);
                        if remaining < policy.min_headroom_bytes {
                            return AdmissionDecision::Defer {
                                reason: format!(
                                    "caller cgroup memory headroom {} B is below required {} B",
                                    remaining, policy.min_headroom_bytes
                                ),
                            };
                        }
                    }
                    Some(HostCgroupLimit::Max) => {}
                    None if policy.require_linux_cgroup_limits => {
                        return AdmissionDecision::Defer {
                            reason: "required Linux cgroup.memory_max_bytes is unavailable"
                                .to_string(),
                        };
                    }
                    None => {}
                }
            }
            None if policy.require_linux_cgroup_limits => {
                return AdmissionDecision::Defer {
                    reason: "required Linux caller cgroup v2 limits are unavailable".to_string(),
                };
            }
            None => {}
        }
    }

    // 3. Platform-specific required host memory / pressure evidence.
    match snapshot.platform.as_str() {
        "linux" => {
            let Some(avail) = snapshot.memory.available_bytes else {
                return AdmissionDecision::Defer {
                    reason: "required Linux memory.available_bytes is unavailable".to_string(),
                };
            };
            if avail < policy.min_headroom_bytes {
                return AdmissionDecision::Defer {
                    reason: format!(
                        "Linux available memory {} B is below required {} B",
                        avail, policy.min_headroom_bytes
                    ),
                };
            }
            let Some(mem_psi) = snapshot
                .pressure
                .psi
                .as_ref()
                .and_then(|p| p.memory.as_ref())
            else {
                return AdmissionDecision::Defer {
                    reason: "required Linux pressure.psi.memory is unavailable".to_string(),
                };
            };
            if mem_psi.some.avg10 > policy.max_linux_memory_psi_some_avg10 {
                return AdmissionDecision::Defer {
                    reason: format!(
                        "Linux memory PSI some.avg10 {:.2}% exceeds {:.2}%",
                        mem_psi.some.avg10, policy.max_linux_memory_psi_some_avg10
                    ),
                };
            }
        }
        "macos" => {
            // On macOS, memory.available_bytes is structurally unsupported (null);
            // VM pressure level is the required native host memory signal.
            let Some(level) = snapshot.pressure.memory_level else {
                return AdmissionDecision::Defer {
                    reason: "required macOS pressure.memory_level is unavailable".to_string(),
                };
            };
            if matches!(
                level,
                HostMemoryPressureLevel::Warn | HostMemoryPressureLevel::Critical
            ) {
                return AdmissionDecision::Defer {
                    reason: format!("macOS memory pressure level is {:?}", level),
                };
            }
        }
        "windows" => {
            // On Windows, cpu.load_avg is structurally unsupported (null);
            // both available physical bytes and memory_load_pct are required.
            let Some(avail) = snapshot.memory.available_bytes else {
                return AdmissionDecision::Defer {
                    reason: "required Windows memory.available_bytes is unavailable".to_string(),
                };
            };
            if avail < policy.min_headroom_bytes {
                return AdmissionDecision::Defer {
                    reason: format!(
                        "Windows available memory {} B is below required {} B",
                        avail, policy.min_headroom_bytes
                    ),
                };
            }
            let Some(pct) = snapshot.pressure.memory_load_pct else {
                return AdmissionDecision::Defer {
                    reason: "required Windows pressure.memory_load_pct is unavailable".to_string(),
                };
            };
            if pct > policy.max_windows_memory_load_pct {
                return AdmissionDecision::Defer {
                    reason: format!(
                        "Windows memory_load_pct {:.1}% exceeds {:.1}%",
                        pct, policy.max_windows_memory_load_pct
                    ),
                };
            }
        }
        other => {
            return AdmissionDecision::Defer {
                reason: format!("unrecognized platform {other:?}"),
            };
        }
    }

    AdmissionDecision::Admit
}

fn main() {
    let observed = match ObservedHostLoad::collect() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("host_load failed: {err}");
            std::process::exit(1);
        }
    };

    let policy = AdmissionPolicy::default();
    let decision = evaluate_admission(&observed, Instant::now(), &policy);
    println!(
        "platform={} collected_in={:?} warnings={} decision={:?}",
        observed.snapshot.platform,
        observed.collection_duration,
        observed.snapshot.warnings.len(),
        decision
    );
}
