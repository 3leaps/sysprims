// SPDX-License-Identifier: MIT OR Apache-2.0

//! Example consumer-owned admission gate built on `sysprims_proc::host_load()`.
//!
//! `sysprims` emits raw, honest platform and caller-cgroup observations without
//! embedding admission thresholds or cross-OS scalar projections. Callers own
//! their policy thresholds and explicitly decide whether missing (`None`)
//! signals defer work or fall back to another signal.

use sysprims_proc::{host_load, HostCgroupLimit, HostLoadSnapshot, HostMemoryPressureLevel};

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdmissionDecision {
    Admit,
    Defer { reason: String },
}

#[derive(Debug, Clone)]
struct AdmissionPolicy {
    /// Maximum 1-minute load average per effective CPU (Unix / Linux).
    max_load_per_cpu: f64,
    /// Minimum required available host or cgroup memory in bytes.
    min_headroom_bytes: u64,
    /// Maximum Windows physical memory load percentage (`0.0..=100.0`).
    max_windows_memory_load_pct: f64,
    /// Maximum Linux memory PSI `some.avg10` stall percentage (`0.0..=100.0`).
    max_linux_memory_psi_some_avg10: f64,
    /// When true, missing memory headroom signals defer rather than admit.
    require_memory_signal: bool,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            max_load_per_cpu: 1.5,
            min_headroom_bytes: 256 * 1024 * 1024, // 256 MiB
            max_windows_memory_load_pct: 90.0,
            max_linux_memory_psi_some_avg10: 25.0,
            require_memory_signal: true,
        }
    }
}

fn effective_cpu_capacity(snapshot: &HostLoadSnapshot) -> Option<f64> {
    let host_cpus = snapshot.cpu.logical_cpus.map(f64::from);
    let cgroup_cpus = snapshot.cgroup.as_ref().and_then(|cg| {
        let cpu_max = cg.cpu_max.as_ref()?;
        match cpu_max.quota_us {
            HostCgroupLimit::Max => None,
            HostCgroupLimit::Finite(quota_us) => {
                Some((quota_us as f64) / (cpu_max.period_us as f64))
            }
        }
    });

    match (host_cpus, cgroup_cpus) {
        (Some(h), Some(c)) => Some(h.min(c)),
        (Some(h), None) => Some(h),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

fn evaluate_admission(snapshot: &HostLoadSnapshot, policy: &AdmissionPolicy) -> AdmissionDecision {
    // 1. CPU saturation check (Unix load average normalized by effective CPU ceiling).
    if let Some(load_avg) = snapshot.cpu.load_avg {
        match effective_cpu_capacity(snapshot) {
            Some(cpus) if cpus > 0.0 => {
                let ratio = load_avg.one / cpus;
                if ratio > policy.max_load_per_cpu {
                    return AdmissionDecision::Defer {
                        reason: format!(
                            "1m load/cpu ratio {:.2} exceeds threshold {:.2}",
                            ratio, policy.max_load_per_cpu
                        ),
                    };
                }
            }
            _ => {
                return AdmissionDecision::Defer {
                    reason: "effective CPU capacity is unavailable or zero".to_string(),
                };
            }
        }
    }

    // 2. Caller cgroup v2 memory ceiling check (Linux containers).
    if let Some(cg) = snapshot.cgroup.as_ref() {
        if let (Some(HostCgroupLimit::Finite(max_b)), Some(cur_b)) =
            (cg.memory_max_bytes, cg.memory_current_bytes)
        {
            let remaining = max_b.saturating_sub(cur_b);
            if remaining < policy.min_headroom_bytes {
                return AdmissionDecision::Defer {
                    reason: format!(
                        "cgroup memory headroom {} B is below required {} B",
                        remaining, policy.min_headroom_bytes
                    ),
                };
            }
        }
    }

    // 3. Platform-native memory / pressure checks (kept separate per OS).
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
