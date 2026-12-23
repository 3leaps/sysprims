// SPDX-License-Identifier: MIT OR Apache-2.0

//! Example consumer-owned admission gate built on `sysprims_proc::host_load()`.
//!
//! `sysprims` emits raw, honest platform and caller-cgroup observations without
//! embedding admission thresholds or cross-OS scalar projections. Host-wide
//! metrics (`cpu`, `memory`, `pressure`) and local caller cgroup v2 limits
//! (`cgroup`) have distinct scopes and are evaluated independently — system
//! load average is never divided by local cgroup CPU quota.

use sysprims_proc::{host_load, HostCgroupLimit, HostLoadSnapshot, HostMemoryPressureLevel};

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdmissionDecision {
    Admit,
    Defer { reason: String },
}

#[derive(Debug, Clone)]
struct AdmissionPolicy {
    /// Maximum host 1-minute load average per host logical CPU (Unix / Linux).
    max_host_load_per_logical_cpu: f64,
    /// Minimum local cgroup v2 CPU bandwidth budget in cores (`quota_us / period_us`).
    min_cgroup_cpu_quota_cores: f64,
    /// Minimum required available host or cgroup memory headroom in bytes.
    min_headroom_bytes: u64,
    /// Maximum Windows physical memory load percentage (`0.0..=100.0`).
    max_windows_memory_load_pct: f64,
    /// Maximum Linux memory PSI `some.avg10` stall percentage (`0.0..=100.0`).
    max_linux_memory_psi_some_avg10: f64,
    /// When true, missing memory headroom/pressure signals defer rather than admit.
    require_memory_signal: bool,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            max_host_load_per_logical_cpu: 1.5,
            min_cgroup_cpu_quota_cores: 0.25,
            min_headroom_bytes: 256 * 1024 * 1024, // 256 MiB
            max_windows_memory_load_pct: 90.0,
            max_linux_memory_psi_some_avg10: 25.0,
            require_memory_signal: true,
        }
    }
}

fn evaluate_admission(snapshot: &HostLoadSnapshot, policy: &AdmissionPolicy) -> AdmissionDecision {
    // 1. Host-wide scheduler saturation check (host load normalized by host logical CPUs only).
    if let Some(load_avg) = snapshot.cpu.load_avg {
        match snapshot.cpu.logical_cpus {
            Some(host_cpus) if host_cpus > 0 => {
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
            _ => {
                return AdmissionDecision::Defer {
                    reason: "host logical_cpus is unavailable while evaluating load_avg"
                        .to_string(),
                };
            }
        }
    }

    // 2. Caller cgroup v2 local constraints (evaluated independently of host-wide load).
    if let Some(cg) = snapshot.cgroup.as_ref() {
        if let Some(cpu_max) = cg.cpu_max.as_ref() {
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

        if let Some(HostCgroupLimit::Finite(max_b)) = cg.memory_max_bytes {
            match cg.memory_current_bytes {
                Some(cur_b) => {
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
                None => {
                    return AdmissionDecision::Defer {
                        reason:
                            "caller cgroup has a finite memory.max but memory.current is unavailable"
                                .to_string(),
                    };
                }
            }
        }
    }

    // 3. Platform-native host memory / pressure checks (kept separate per OS).
    let mut observed_memory_signal = false;

    if let Some(avail) = snapshot.memory.available_bytes {
        observed_memory_signal = true;
        if avail < policy.min_headroom_bytes {
            return AdmissionDecision::Defer {
                reason: format!(
                    "host available memory {} B is below required {} B",
                    avail, policy.min_headroom_bytes
                ),
            };
        }
    }

    if let Some(level) = snapshot.pressure.memory_level {
        observed_memory_signal = true;
        if matches!(
            level,
            HostMemoryPressureLevel::Warn | HostMemoryPressureLevel::Critical
        ) {
            return AdmissionDecision::Defer {
                reason: format!("macOS memory pressure level is {:?}", level),
            };
        }
    }

    if let Some(pct) = snapshot.pressure.memory_load_pct {
        observed_memory_signal = true;
        if pct > policy.max_windows_memory_load_pct {
            return AdmissionDecision::Defer {
                reason: format!(
                    "Windows memory_load_pct {:.1}% exceeds {:.1}%",
                    pct, policy.max_windows_memory_load_pct
                ),
            };
        }
    }

    if let Some(mem_psi) = snapshot
        .pressure
        .psi
        .as_ref()
        .and_then(|p| p.memory.as_ref())
    {
        observed_memory_signal = true;
        if mem_psi.some.avg10 > policy.max_linux_memory_psi_some_avg10 {
            return AdmissionDecision::Defer {
                reason: format!(
                    "Linux memory PSI some.avg10 {:.2}% exceeds {:.2}%",
                    mem_psi.some.avg10, policy.max_linux_memory_psi_some_avg10
                ),
            };
        }
    }

    if policy.require_memory_signal && !observed_memory_signal {
        return AdmissionDecision::Defer {
            reason: "no host memory headroom or pressure signal was available".to_string(),
        };
    }

    AdmissionDecision::Admit
}

fn main() {
    let snapshot = match host_load() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("host_load failed: {err}");
            std::process::exit(1);
        }
    };

    let policy = AdmissionPolicy::default();
    let decision = evaluate_admission(&snapshot, &policy);
    println!(
        "platform={} warnings={} decision={:?}",
        snapshot.platform,
        snapshot.warnings.len(),
        decision
    );
}
