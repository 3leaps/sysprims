// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live OS `process-identifier:v0` collector chaining live host scope and
//! `native-process-observation:v0` process observation.

use crate::observation::host::{
    collect_host_identifier, default_host_producer_revision, HostCollectionError,
    HostCollectionOptions, HOST_COLLECTOR_NAME, HOST_COLLECTOR_VERSION,
};
use crate::observation::{observe_process, HostScope, ObservationOptions};
use serde_json::{json, Value};
use sysprims_evidence::{
    build_observation_only_report_envelope, canonical_sha256_value, derive_process_identifier,
    parse_strict_utc_unix, to_canonical_json_bytes, to_uuid_v8,
    validate_identifier_report_admission, validate_namespace, validate_process_identifier_payload,
    HostScopeDescriptor, ObservedProcessIdentifier, ProcessIdentifierInput, ProfileRef,
    ReportProducer, PROCESS_IDENTIFIER_DERIVATION_ID, PROCESS_IDENTIFIER_PROFILE_ID,
    PROCESS_IDENTIFIER_PROFILE_REVISION,
};
use thiserror::Error;
use time::OffsetDateTime;

/// Errors returned by [`collect_process_identifier`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProcessCollectionError {
    #[error("invalid pid: must be in 1..={max} (got {0})", max = i32::MAX)]
    InvalidPid(u32),
    #[error("invalid namespace: {0}")]
    InvalidNamespace(String),
    #[error("invalid host_namespace: {0}")]
    InvalidHostNamespace(String),
    #[error("invalid observed_at timestamp (expected YYYY-MM-DDTHH:MM:SSZ)")]
    InvalidObservedAt,
    #[error("host collection failed: {0}")]
    HostCollection(#[from] HostCollectionError),
    #[error("process observation failed: {0}")]
    ObservationFailed(String),
    #[error("contract validation failed: {0}")]
    ContractViolation(String),
    #[error("canonicalization failed: {0}")]
    CanonicalizationFailed(String),
}

/// Options controlling live `process-identifier:v0` collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCollectionOptions {
    /// Target process identifier namespace (default: `"local/process"`).
    pub namespace: String,
    /// Host scope identifier namespace (default: `"local/host"`).
    pub host_namespace: String,
    /// Optional explicit UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    /// Defaults to current UTC wall clock when `None`.
    pub observed_at: Option<String>,
    /// Optional report ID (`^[a-z][a-z0-9-]{0,63}$`). Defaults to `"process-identifier"`.
    pub report_id: String,
    /// Build-pinned non-zero `producer.revision` (`sha256:<64 lowercase hex>`).
    pub producer_revision: String,
}

impl Default for ProcessCollectionOptions {
    fn default() -> Self {
        Self {
            namespace: "local/process".to_string(),
            host_namespace: "local/host".to_string(),
            observed_at: None,
            report_id: "process-identifier".to_string(),
            producer_revision: default_host_producer_revision(),
        }
    }
}

/// Collected `process-identifier:v0` evidence and its observation-only report envelope.
#[derive(Debug, Clone)]
pub struct CollectedProcessEvidence {
    /// Derived `process-incarnation:v0` identifier.
    pub identifier: ObservedProcessIdentifier,
    /// Established live host scope bound into the process identifier preimage.
    pub host_scope: HostScopeDescriptor,
    /// Admitted `process-identifier:v0` evidence payload JSON.
    pub payload: Value,
    /// Admitted `identity-evidence/v0` observation-only report envelope JSON.
    pub report: Value,
}

impl CollectedProcessEvidence {
    /// Serialize the `process-identifier:v0` payload as RFC 8785 canonical JSON bytes.
    pub fn canonical_payload_bytes(&self) -> Result<Vec<u8>, ProcessCollectionError> {
        to_canonical_json_bytes(&self.payload)
            .map_err(|e| ProcessCollectionError::CanonicalizationFailed(e.to_string()))
    }

    /// Serialize the `identity-evidence/v0` report envelope as RFC 8785 canonical JSON bytes.
    pub fn canonical_report_bytes(&self) -> Result<Vec<u8>, ProcessCollectionError> {
        to_canonical_json_bytes(&self.report)
            .map_err(|e| ProcessCollectionError::CanonicalizationFailed(e.to_string()))
    }

    /// One-way RFC 9562 UUIDv8 display projection of the derived process identifier.
    pub fn uuid_v8(&self) -> Result<String, ProcessCollectionError> {
        to_uuid_v8(&self.identifier.value)
            .map_err(|e| ProcessCollectionError::ContractViolation(e.as_str().to_string()))
    }
}

/// Collect live `process-identifier:v0` evidence for `pid` on the current host.
///
/// Chains live host-identifier collection (`host-composite:v0`) with
/// `native-process-observation:v0` process observation and strict
/// `process-identifier:v0` derivation and report-bundle admission.
pub fn collect_process_identifier(
    pid: u32,
    options: &ProcessCollectionOptions,
) -> Result<CollectedProcessEvidence, ProcessCollectionError> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(ProcessCollectionError::InvalidPid(pid));
    }
    validate_namespace(&options.namespace)
        .map_err(|e| ProcessCollectionError::InvalidNamespace(e.as_str().to_string()))?;
    validate_namespace(&options.host_namespace)
        .map_err(|e| ProcessCollectionError::InvalidHostNamespace(e.as_str().to_string()))?;

    let observed_at = match options.observed_at {
        Some(ref ts) => {
            if parse_strict_utc_unix(ts).is_none() {
                return Err(ProcessCollectionError::InvalidObservedAt);
            }
            ts.clone()
        }
        None => now_utc_second_timestamp(),
    };

    let host_opts = HostCollectionOptions {
        namespace: options.host_namespace.clone(),
        probe_dmi_product_uuid: false,
        observed_at: Some(observed_at.clone()),
        producer_revision: options.producer_revision.clone(),
        ..Default::default()
    };
    let host_collected = collect_host_identifier(&host_opts)?;
    let host_composite = host_collected.composite.as_ref().ok_or_else(|| {
        ProcessCollectionError::ContractViolation(
            "host-scope-unavailable: live host composite identifier could not be established"
                .to_string(),
        )
    })?;
    let host_scope = host_composite
        .to_host_scope()
        .map_err(|e| ProcessCollectionError::ContractViolation(e.as_str().to_string()))?;

    let obs_host_scope = HostScope {
        identifier_ref: Some("id-host-composite".to_string()),
        namespace: host_scope.namespace.clone(),
        value: host_scope.value.clone(),
        derivation: host_scope.derivation.clone(),
        stability: host_scope.stability.clone(),
        clone_behavior: host_scope.clone_behavior.clone(),
    };
    let obs_opts = ObservationOptions {
        observed_at: Some(observed_at.clone()),
        subject_ref: "process-target".to_string(),
        ..Default::default()
    };
    let obs = observe_process(pid, &obs_host_scope, &obs_opts).map_err(|e| {
        ProcessCollectionError::ObservationFailed(format!("{}: {}", e.code, e.detail))
    })?;

    let observer = obs
        .get("observer")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ProcessCollectionError::ObservationFailed("observation missing observer".to_string())
        })?;
    let proc_obj = obs
        .get("process")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ProcessCollectionError::ObservationFailed("observation missing process".to_string())
        })?;

    let platform_family = observer
        .get("platform_family")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let architecture = observer
        .get("architecture")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let time_ns = observer
        .get("time_namespace")
        .cloned()
        .unwrap_or(Value::Null);
    let boot_id = proc_obj.get("boot_id").cloned().unwrap_or(Value::Null);
    let pid_ns = proc_obj
        .get("pid_numbering_namespace")
        .cloned()
        .unwrap_or(Value::Null);
    let start_id = proc_obj
        .get("start_identity")
        .cloned()
        .unwrap_or(Value::Null);

    let mut start_profile = ProfileRef {
        id: start_id
            .get("profile")
            .and_then(|p| p.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        revision: start_id
            .get("profile")
            .and_then(|p| p.get("revision"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    };
    if platform_family == "linux"
        && start_profile.id == "urn:3leaps:identity-evidence:start-identity:linux-procfs-stat:v0"
    {
        start_profile.id =
            "urn:3leaps:identity-evidence:start-identity:linux-procfs-stat-timens-scoped:v0"
                .to_string();
    }

    let pid_str = pid.to_string();
    let input = ProcessIdentifierInput {
        platform_family: platform_family.clone(),
        namespace: options.namespace.clone(),
        derivation_id: PROCESS_IDENTIFIER_DERIVATION_ID.to_string(),
        host_scope: host_scope.clone(),
        boot_id_status: boot_id
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        boot_id: boot_id
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string),
        pid_numbering_namespace_status: pid_ns
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        pid_numbering_namespace: pid_ns
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string),
        pid: pid_str.clone(),
        observer_time_namespace_status: time_ns
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        observer_time_namespace_value: time_ns
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string),
        start_identity_status: start_id
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        start_identity_profile: start_profile.clone(),
        raw_start_ticks: start_id
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string),
    };

    let identifier = derive_process_identifier(&input)
        .map_err(|e| ProcessCollectionError::ContractViolation(e.as_str().to_string()))?;

    let project_fact = |v: &Value| -> Value {
        let status = v.get("status").and_then(Value::as_str).unwrap_or("error");
        if status == "observed" {
            json!({
                "status": "observed",
                "value": v.get("value").and_then(Value::as_str).unwrap_or_default(),
            })
        } else {
            let reason = v
                .get("reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("unavailable");
            json!({
                "status": status,
                "reason": reason,
            })
        }
    };

    let payload = json!({
        "profile": {
            "id": PROCESS_IDENTIFIER_PROFILE_ID,
            "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
        },
        "observed_at": observed_at,
        "namespace": options.namespace,
        "identifier_ref": "id-proc-incarnation",
        "host_scope": {
            "namespace": host_scope.namespace,
            "value": host_scope.value,
            "derivation": {
                "id": host_scope.derivation.id,
                "revision": host_scope.derivation.revision,
            },
            "stability": host_scope.stability,
            "clone_behavior": host_scope.clone_behavior,
        },
        "observer": {
            "platform_family": platform_family,
            "architecture": architecture,
            "time_namespace": project_fact(&time_ns),
        },
        "process": {
            "subject_ref": "process-target",
            "boot_id": project_fact(&boot_id),
            "pid_numbering_namespace": project_fact(&pid_ns),
            "pid": pid_str,
            "start_identity": {
                "status": "observed",
                "profile": {
                    "id": start_profile.id,
                    "revision": start_profile.revision,
                },
                "value": identifier.projected_start_identity,
            },
        },
        "collector": {
            "name": HOST_COLLECTOR_NAME,
            "version": HOST_COLLECTOR_VERSION,
        },
    });

    validate_process_identifier_payload(&payload)
        .map_err(|e| ProcessCollectionError::ContractViolation(e.as_str().to_string()))?;

    let payload_digest = canonical_sha256_value(&payload)
        .map_err(|e| ProcessCollectionError::CanonicalizationFailed(e.code))?;

    let observer_source = match platform_family.as_str() {
        "linux" => "linux-process-observer",
        "macos" => "macos-process-observer",
        _ => "unsupported-process-observer",
    };

    let report_identifier = json!({
        "id": "id-proc-incarnation",
        "subject_ref": "process-target",
        "namespace": identifier.namespace,
        "value": identifier.value,
        "derivation": {
            "id": identifier.derivation.id,
            "revision": identifier.derivation.revision,
        },
        "stability": identifier.stability,
        "clone_behavior": identifier.clone_behavior,
    });

    let ev_rec = json!({
        "id": "ev-process-identifier",
        "subject_ref": "process-target",
        "identifier_ref": "id-proc-incarnation",
        "method": "os-observation",
        "source": observer_source,
        "collector": HOST_COLLECTOR_NAME,
        "collected_at": observed_at,
        "format_profile": {
            "id": PROCESS_IDENTIFIER_PROFILE_ID,
            "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
        },
        "digest": payload_digest,
    });

    let report = build_observation_only_report_envelope(
        &options.report_id,
        &observed_at,
        &ReportProducer {
            name: HOST_COLLECTOR_NAME.to_string(),
            revision: options.producer_revision.clone(),
        },
        vec![json!({
            "id": "process-target",
            "kind": "process",
        })],
        vec![report_identifier],
        vec![ev_rec],
    );

    validate_identifier_report_admission(&report, &payload, PROCESS_IDENTIFIER_PROFILE_ID)
        .map_err(|e| ProcessCollectionError::ContractViolation(e.as_str().to_string()))?;

    Ok(CollectedProcessEvidence {
        identifier,
        host_scope,
        payload,
        report,
    })
}

fn now_utc_second_timestamp() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_pids() {
        let opts = ProcessCollectionOptions::default();
        assert!(matches!(
            collect_process_identifier(0, &opts),
            Err(ProcessCollectionError::InvalidPid(0))
        ));
        assert!(matches!(
            collect_process_identifier(u32::MAX, &opts),
            Err(ProcessCollectionError::InvalidPid(u32::MAX))
        ));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn live_self_process_identifier_collection_passes() {
        let pid = std::process::id();
        let opts = ProcessCollectionOptions {
            namespace: "example.test/processes".to_string(),
            host_namespace: "example.test/hosts".to_string(),
            observed_at: Some("2026-12-01T12:00:00Z".to_string()),
            ..Default::default()
        };
        let host = collect_host_identifier(&HostCollectionOptions {
            namespace: opts.host_namespace.clone(),
            observed_at: opts.observed_at.clone(),
            ..Default::default()
        })
        .unwrap();
        if host.composite.is_none() {
            #[cfg(target_os = "linux")]
            {
                // Minimal containers without /etc/machine-id must fail closed.
                let err = collect_process_identifier(pid, &opts).unwrap_err();
                assert!(
                    matches!(err, ProcessCollectionError::ContractViolation(ref msg) if msg.contains("host-scope-unavailable")),
                    "expected fail-closed host-scope-unavailable, got {err:?}"
                );
                return;
            }
            #[cfg(not(target_os = "linux"))]
            panic!("expected established host composite on non-Linux Unix host");
        }
        let a1 = collect_process_identifier(pid, &opts).unwrap();
        let a2 = collect_process_identifier(pid, &opts).unwrap();
        assert_eq!(a1.identifier.value, a2.identifier.value);
        assert_eq!(a1.uuid_v8().unwrap(), a2.uuid_v8().unwrap());
        assert_eq!(
            a1.canonical_report_bytes().unwrap(),
            a2.canonical_report_bytes().unwrap()
        );
        assert_eq!(a1.identifier.stability, "process");
        assert_eq!(a1.identifier.clone_behavior, "unknown");
    }
}
