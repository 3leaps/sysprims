// SPDX-License-Identifier: MIT OR Apache-2.0

//! Portable `host-identifier:v0`, `host-declaration:v0`, `process-identifier:v0`,
//! and `process-declaration:v0` derivation, source validation, RFC 9562 UUIDv8
//! display projection, and deterministic host comparison.
//!
//! Pure logic only: `#![forbid(unsafe_code)]`, zero OS calls, zero asymmetric
//! cryptography (`sha2` via `canonprims-core` + RFC 8785 JCS via `canonprims-json`).

use std::collections::BTreeMap;

use canonprims_core::DigestAlg;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::observation::LINUX_PROCFS_STAT_TIMENS_SCOPED_PROFILE_ID;
use crate::wire::to_canonical_json_bytes;
use crate::{is_sha256_digest, parse_strict_utc_unix, ProfileRef};

/// `host-identifier:v0` profile identifier.
pub const HOST_IDENTIFIER_PROFILE_ID: &str = "urn:3leaps:identity-evidence:host-identifier:v0";
/// `host-identifier:v0` pinned specification revision (`crucible` `v0.2.15`).
pub const HOST_IDENTIFIER_PROFILE_REVISION: &str =
    "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076";
/// `host-identifier:v0` pinned schema revision (`crucible` `v0.2.15`).
pub const HOST_IDENTIFIER_SCHEMA_REVISION: &str =
    "sha256:cd12001ccc66afd538110e2247042282666f9050a02c60d4015a6fd3277880ba";

/// `host-declaration:v0` profile identifier.
pub const HOST_DECLARATION_PROFILE_ID: &str = "urn:3leaps:identity-evidence:host-declaration:v0";
/// `host-declaration:v0` pinned specification revision (`crucible` `v0.2.15`).
pub const HOST_DECLARATION_PROFILE_REVISION: &str =
    "sha256:260aabe29bf5bb7cd7a51d7bcb99b42c04dfe0a7bd4cb9d3983645545a7dcba0";
/// `host-declaration:v0` derivation identifier.
pub const HOST_DECLARATION_DERIVATION_ID: &str =
    "urn:3leaps:identity-evidence:host-declaration-token:v0";

/// `process-identifier:v0` profile identifier.
pub const PROCESS_IDENTIFIER_PROFILE_ID: &str =
    "urn:3leaps:identity-evidence:process-identifier:v0";
/// `process-identifier:v0` pinned specification revision (`crucible` `v0.2.15`).
pub const PROCESS_IDENTIFIER_PROFILE_REVISION: &str =
    "sha256:5eb580be9d25f03f1b2fa30da5f728ec2f3a14f608830cd9263ce86ee9e66077";
/// `process-identifier:v0` derivation identifier.
pub const PROCESS_IDENTIFIER_DERIVATION_ID: &str =
    "urn:3leaps:identity-evidence:process-incarnation:v0";

/// `process-declaration:v0` profile identifier.
pub const PROCESS_DECLARATION_PROFILE_ID: &str =
    "urn:3leaps:identity-evidence:process-declaration:v0";
/// `process-declaration:v0` pinned specification revision (`crucible` `v0.2.15`).
pub const PROCESS_DECLARATION_PROFILE_REVISION: &str =
    "sha256:a1fc2f0ac8f4135ab3314f5e76c5478c7d996ac38803febfe264d72e7742745a";
/// `process-declaration:v0` derivation identifier.
pub const PROCESS_DECLARATION_DERIVATION_ID: &str =
    "urn:3leaps:identity-evidence:process-declaration-token:v0";

/// `host-composite:v0` derivation identifier.
pub const HOST_COMPOSITE_DERIVATION_ID: &str = "urn:3leaps:identity-evidence:host-composite:v0";

/// Reused macOS `kinfo_proc` `p_starttime` start-identity profile ID.
pub const MACOS_KINFO_STARTTIME_PROFILE_ID: &str =
    "urn:3leaps:identity-evidence:start-identity:macos-kinfo-starttime:v0";
/// Reused Windows reserved start-identity profile ID.
pub const WINDOWS_FILETIME_PROFILE_ID: &str =
    "urn:3leaps:identity-evidence:start-identity:windows-filetime:v0";
/// Pinned `native-process-observation:v0` README revision shared by start-identity profiles.
pub const START_IDENTITY_PROFILE_REVISION: &str =
    "sha256:8a4347fcec0ad51874f28c6c1dfc6ca0888e9ccf2e25f239ba46b9be9d3749cb";

/// Maximum namespace length in Unicode scalar values.
pub const MAX_NAMESPACE_SCALARS: usize = 512;
/// Maximum number of `labels` entries in declaration properties.
pub const MAX_DECLARATION_LABELS: usize = 32;

const DOMAIN_HOST_SOURCE: &[u8] = b"3leaps.identity-evidence.host-identifier.source.v0\0";
const DOMAIN_HOST_COMPOSITE: &[u8] = b"3leaps.identity-evidence.host-identifier.composite.v0\0";
const DOMAIN_HOST_DECLARATION: &[u8] = b"3leaps.identity-evidence.host-declaration.v0\0";
const DOMAIN_PROCESS_IDENTIFIER: &[u8] = b"3leaps.identity-evidence.process-identifier.v0\0";
const DOMAIN_PROCESS_DECLARATION: &[u8] = b"3leaps.identity-evidence.process-declaration.v0\0";

const KNOWN_PLACEHOLDERS: &[&str] = &[
    "not settable",
    "not specified",
    "to be filled by o.e.m.",
    "default string",
    "system uuid",
    "03000200-0400-0500-0006-000700080009",
];

/// Closed host identifier source names (`host-identifier:v0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HostSource {
    #[serde(rename = "machine-id")]
    MachineId,
    #[serde(rename = "dmi-product-uuid")]
    DmiProductUuid,
    #[serde(rename = "io-platform-uuid")]
    IoPlatformUuid,
    #[serde(rename = "container-id")]
    ContainerId,
    #[serde(rename = "smbios-uuid")]
    SmbiosUuid,
    #[serde(rename = "machine-guid")]
    MachineGuid,
}

impl HostSource {
    /// Parse a closed `host-identifier:v0` source slug.
    pub fn from_slug(s: &str) -> Option<Self> {
        match s {
            "machine-id" => Some(Self::MachineId),
            "dmi-product-uuid" => Some(Self::DmiProductUuid),
            "io-platform-uuid" => Some(Self::IoPlatformUuid),
            "container-id" => Some(Self::ContainerId),
            "smbios-uuid" => Some(Self::SmbiosUuid),
            "machine-guid" => Some(Self::MachineGuid),
            _ => None,
        }
    }

    /// Exact wire slug from `host-identifier:v0`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineId => "machine-id",
            Self::DmiProductUuid => "dmi-product-uuid",
            Self::IoPlatformUuid => "io-platform-uuid",
            Self::ContainerId => "container-id",
            Self::SmbiosUuid => "smbios-uuid",
            Self::MachineGuid => "machine-guid",
        }
    }

    /// Derivation URN for this source.
    pub const fn derivation_id(self) -> &'static str {
        match self {
            Self::MachineId => "urn:3leaps:identity-evidence:host-source:machine-id:v0",
            Self::DmiProductUuid => "urn:3leaps:identity-evidence:host-source:dmi-product-uuid:v0",
            Self::IoPlatformUuid => "urn:3leaps:identity-evidence:host-source:io-platform-uuid:v0",
            Self::ContainerId => "urn:3leaps:identity-evidence:host-source:container-id:v0",
            Self::SmbiosUuid => "urn:3leaps:identity-evidence:host-source:smbios-uuid:v0",
            Self::MachineGuid => "urn:3leaps:identity-evidence:host-source:machine-guid:v0",
        }
    }

    /// Source tier (`base`, `elevated`, `weak`, `reserved`).
    pub const fn tier(self) -> &'static str {
        match self {
            Self::MachineId | Self::IoPlatformUuid => "base",
            Self::DmiProductUuid => "elevated",
            Self::ContainerId => "weak",
            Self::SmbiosUuid | Self::MachineGuid => "reserved",
        }
    }

    /// Normative stability classification for this source.
    pub const fn stability(self) -> &'static str {
        match self {
            Self::MachineId | Self::MachineGuid => "installation",
            Self::DmiProductUuid | Self::IoPlatformUuid | Self::SmbiosUuid => "device",
            Self::ContainerId => "process",
        }
    }

    /// Normative clone behavior classification for this source.
    pub const fn clone_behavior(self) -> &'static str {
        match self {
            Self::MachineId | Self::MachineGuid => "copyable",
            Self::DmiProductUuid | Self::IoPlatformUuid | Self::ContainerId | Self::SmbiosUuid => {
                "unknown"
            }
        }
    }

    /// Maximum raw input byte length before refusal (`oversize`).
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::MachineId => 33,
            Self::DmiProductUuid | Self::IoPlatformUuid | Self::SmbiosUuid | Self::MachineGuid => {
                64
            }
            Self::ContainerId => 128,
        }
    }
}

/// File kind observed by a host source collector before reading bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceFileKind {
    Regular,
    Symlink,
    Directory,
    OtherNonRegular,
}

impl SourceFileKind {
    /// Parse a vector fixture `file_kind` string.
    pub fn from_slug(s: &str) -> Self {
        match s {
            "regular" => Self::Regular,
            "symlink" => Self::Symlink,
            "directory" => Self::Directory,
            _ => Self::OtherNonRegular,
        }
    }
}

/// Closed deny-list and source-validation refusal slugs (`host-identifier:v0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[error("{}", self.as_str())]
pub enum SourceValidationRefusal {
    Empty,
    Oversize,
    SymlinkOrNonRegular,
    Malformed,
    AllZero,
    AllOnes,
    Uninitialized,
    KnownPlaceholder,
}

impl SourceValidationRefusal {
    /// Exact wire refusal slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Oversize => "oversize",
            Self::SymlinkOrNonRegular => "symlink-or-non-regular",
            Self::Malformed => "malformed",
            Self::AllZero => "all-zero",
            Self::AllOnes => "all-ones",
            Self::Uninitialized => "uninitialized",
            Self::KnownPlaceholder => "known-placeholder",
        }
    }
}

/// Typed refusal codes across host/process identifier derivation and admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[error("{}", self.as_str())]
pub enum IdentifierRefusal {
    InvalidNamespace,
    InvalidDerivationId,
    InvalidSha256Value,
    SourceValidation(SourceValidationRefusal),
    BaseTierSourceUnavailable,
    UnsupportedPlatform,
    InvalidDeclaredProperty,
    TooManyLabels,
    UnestablishedHostScope,
    WindowsCollectorNotQualified,
    MissingBootId,
    MissingStartIdentity,
    MissingPidNamespace,
    IncompatibleStartIdentityProfile,
    UnprojectedTimeNamespace,
    ClockDomainMismatch,
    InvalidMacosNamespaceState,
    InvalidStartIdentity,
    InvalidPid,
    MethodMismatch,
    ObservationOnlyViolation,
    CanonicalizationFailed,
}

impl IdentifierRefusal {
    /// Exact normative refusal slug matching `crucible` `v0.2.15`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidNamespace => "invalid-namespace",
            Self::InvalidDerivationId => "invalid-derivation-id",
            Self::InvalidSha256Value => "invalid-sha256-value",
            Self::SourceValidation(r) => r.as_str(),
            Self::BaseTierSourceUnavailable => "base-tier-source-unavailable",
            Self::UnsupportedPlatform => "unsupported-platform",
            Self::InvalidDeclaredProperty => "invalid-declared-property",
            Self::TooManyLabels => "too-many-labels",
            Self::UnestablishedHostScope => "unestablished-host-scope",
            Self::WindowsCollectorNotQualified => "windows-collector-not-qualified",
            Self::MissingBootId => "missing-boot-id",
            Self::MissingStartIdentity => "missing-start-identity",
            Self::MissingPidNamespace => "missing-pid-namespace",
            Self::IncompatibleStartIdentityProfile => "incompatible-start-identity-profile",
            Self::UnprojectedTimeNamespace => "unprojected-time-namespace",
            Self::ClockDomainMismatch => "clock-domain-mismatch",
            Self::InvalidMacosNamespaceState => "invalid-macos-namespace-state",
            Self::InvalidStartIdentity => "invalid-start-identity",
            Self::InvalidPid => "invalid-pid",
            Self::MethodMismatch => "method-mismatch",
            Self::ObservationOnlyViolation => "observation-only-violation",
            Self::CanonicalizationFailed => "canonicalization-failed",
        }
    }
}

/// Host scope descriptor carried in `native-process-observation:v0` and `process-identifier:v0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostScopeDescriptor {
    pub namespace: String,
    pub value: String,
    pub derivation: ProfileRef,
    pub stability: String,
    pub clone_behavior: String,
}

/// Observed host identifier (`method: "os-observation"`).
///
/// Distinct at compile time from [`DeclaredHostIdentifier`]: only an
/// `ObservedHostIdentifier` with established stability (`boot`, `installation`,
/// `enrollment`, or `device`) can convert to a [`HostScopeDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedHostIdentifier {
    pub namespace: String,
    pub value: String,
    pub derivation: ProfileRef,
    pub stability: String,
    pub clone_behavior: String,
    pub sources: Vec<HostSource>,
}

impl ObservedHostIdentifier {
    /// Convert to a [`HostScopeDescriptor`] if and only if stability is
    /// established (`boot`, `installation`, `enrollment`, or `device`).
    pub fn to_host_scope(&self) -> Result<HostScopeDescriptor, IdentifierRefusal> {
        if !is_established_stability(&self.stability) {
            return Err(IdentifierRefusal::UnestablishedHostScope);
        }
        Ok(HostScopeDescriptor {
            namespace: self.namespace.clone(),
            value: self.value.clone(),
            derivation: self.derivation.clone(),
            stability: self.stability.clone(),
            clone_behavior: self.clone_behavior.clone(),
        })
    }

    /// Deterministic one-way RFC 9562 UUIDv8 display projection.
    pub fn to_uuid_v8(&self) -> Result<String, IdentifierRefusal> {
        to_uuid_v8(&self.value)
    }

    /// Serialize this identifier to deterministic RFC 8785 canonical JSON bytes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, IdentifierRefusal> {
        let v =
            serde_json::to_value(self).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
        to_canonical_json_bytes(&v).map_err(|_| IdentifierRefusal::CanonicalizationFailed)
    }
}

/// Off-host bare-claim host identifier (`method: "declaration"`).
///
/// Intentionally exposes no conversion to [`HostScopeDescriptor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredHostIdentifier {
    pub namespace: String,
    pub value: String,
    pub derivation: ProfileRef,
    pub stability: String,
    pub clone_behavior: String,
}

impl DeclaredHostIdentifier {
    /// Deterministic one-way RFC 9562 UUIDv8 display projection.
    pub fn to_uuid_v8(&self) -> Result<String, IdentifierRefusal> {
        to_uuid_v8(&self.value)
    }

    /// Serialize this identifier to deterministic RFC 8785 canonical JSON bytes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, IdentifierRefusal> {
        let v =
            serde_json::to_value(self).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
        to_canonical_json_bytes(&v).map_err(|_| IdentifierRefusal::CanonicalizationFailed)
    }
}

/// Observed process incarnation identifier (`process-identifier:v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProcessIdentifier {
    pub namespace: String,
    pub value: String,
    pub derivation: ProfileRef,
    pub stability: String,
    pub clone_behavior: String,
    pub projected_start_identity: String,
}

impl ObservedProcessIdentifier {
    /// Deterministic one-way RFC 9562 UUIDv8 display projection.
    pub fn to_uuid_v8(&self) -> Result<String, IdentifierRefusal> {
        to_uuid_v8(&self.value)
    }

    /// Serialize this identifier to deterministic RFC 8785 canonical JSON bytes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, IdentifierRefusal> {
        let v =
            serde_json::to_value(self).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
        to_canonical_json_bytes(&v).map_err(|_| IdentifierRefusal::CanonicalizationFailed)
    }
}

/// Off-host bare-claim process identifier (`process-declaration:v0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredProcessIdentifier {
    pub namespace: String,
    pub value: String,
    pub derivation: ProfileRef,
    pub stability: String,
    pub clone_behavior: String,
}

impl DeclaredProcessIdentifier {
    /// Deterministic one-way RFC 9562 UUIDv8 display projection.
    pub fn to_uuid_v8(&self) -> Result<String, IdentifierRefusal> {
        to_uuid_v8(&self.value)
    }

    /// Serialize this identifier to deterministic RFC 8785 canonical JSON bytes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, IdentifierRefusal> {
        let v =
            serde_json::to_value(self).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
        to_canonical_json_bytes(&v).map_err(|_| IdentifierRefusal::CanonicalizationFailed)
    }
}

/// Closed `declared_properties` for `host-declaration:v0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDeclarationProperties {
    pub platform: String,
    pub host_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_or_project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
}

/// Closed `declared_properties` for `process-declaration:v0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessDeclarationProperties {
    pub workload_name: String,
    pub incarnation_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_identifier_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
}

/// Inputs for `process-identifier:v0` derivation and semantic admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentifierInput {
    pub platform_family: String,
    pub namespace: String,
    pub derivation_id: String,
    pub host_scope: HostScopeDescriptor,
    pub boot_id_status: String,
    pub boot_id: Option<String>,
    pub pid_numbering_namespace_status: String,
    pub pid_numbering_namespace: Option<String>,
    pub pid: String,
    pub observer_time_namespace_status: String,
    pub observer_time_namespace_value: Option<String>,
    pub start_identity_status: String,
    pub start_identity_profile: ProfileRef,
    pub raw_start_ticks: Option<String>,
}

/// Outcome class for `compare_host_identifiers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostCompareOutcome {
    Match,
    Mismatch,
    Insufficient,
}

impl HostCompareOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Mismatch => "mismatch",
            Self::Insufficient => "insufficient",
        }
    }
}

/// Exact outcome/refusal code for `compare_host_identifiers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HostCompareCode {
    #[serde(rename = "host-match")]
    HostMatch,
    #[serde(rename = "host-match-rebooted")]
    HostMatchRebooted,
    #[serde(rename = "host-identifier-mismatch")]
    HostIdentifierMismatch,
    #[serde(rename = "missing-policy")]
    MissingPolicy,
    #[serde(rename = "declaration-not-comparable")]
    DeclarationNotComparable,
    #[serde(rename = "namespace-mismatch")]
    NamespaceMismatch,
    #[serde(rename = "composite-basis-differs")]
    CompositeBasisDiffers,
    #[serde(rename = "derivation-revision-mismatch")]
    DerivationRevisionMismatch,
    #[serde(rename = "source-unavailable")]
    SourceUnavailable,
    #[serde(rename = "unestablished-stability")]
    UnestablishedStability,
    #[serde(rename = "disallowed-clone-behavior")]
    DisallowedCloneBehavior,
}

impl HostCompareCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostMatch => "host-match",
            Self::HostMatchRebooted => "host-match-rebooted",
            Self::HostIdentifierMismatch => "host-identifier-mismatch",
            Self::MissingPolicy => "missing-policy",
            Self::DeclarationNotComparable => "declaration-not-comparable",
            Self::NamespaceMismatch => "namespace-mismatch",
            Self::CompositeBasisDiffers => "composite-basis-differs",
            Self::DerivationRevisionMismatch => "derivation-revision-mismatch",
            Self::SourceUnavailable => "source-unavailable",
            Self::UnestablishedStability => "unestablished-stability",
            Self::DisallowedCloneBehavior => "disallowed-clone-behavior",
        }
    }
}

/// Explicit host comparison policy (no implicit defaults).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostComparePolicy {
    pub allowed_clone_behaviors: Option<Vec<String>>,
    pub require_established_stability: Option<bool>,
}

/// One side of a `compare_host_identifiers` comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCompareSide {
    pub method: String,
    #[serde(default)]
    pub format_profile: Option<String>,
    pub namespace: String,
    pub derivation_id: String,
    pub derivation_revision: String,
    pub value: Option<String>,
    pub sources: Vec<String>,
    pub stability: String,
    pub clone_behavior: String,
    pub boot_id: Option<String>,
    pub status: String,
}

/// Deterministic verdict returned by `compare_host_identifiers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostCompareVerdict {
    pub outcome: HostCompareOutcome,
    pub code: HostCompareCode,
}

impl HostCompareVerdict {
    /// Combined `"<outcome>:<code>"` slug (e.g. `"match:host-match"`).
    pub fn qualified_slug(self) -> String {
        format!("{}:{}", self.outcome.as_str(), self.code.as_str())
    }
}

/// Validate a caller-supplied namespace: non-empty UTF-8, `<= 512` Unicode
/// scalar values, and no NUL (`\0`).
pub fn validate_namespace(namespace: &str) -> Result<(), IdentifierRefusal> {
    if namespace.is_empty()
        || namespace.contains('\0')
        || namespace.chars().count() > MAX_NAMESPACE_SCALARS
    {
        return Err(IdentifierRefusal::InvalidNamespace);
    }
    Ok(())
}

/// Returns true iff `stability` is established (`boot`, `installation`,
/// `enrollment`, or `device`).
pub fn is_established_stability(stability: &str) -> bool {
    matches!(stability, "boot" | "installation" | "enrollment" | "device")
}

/// Validate and normalize one raw host source input against `host-identifier:v0`
/// grammar and deny-list rules. Never echoes raw input in errors.
pub fn validate_host_source_value(
    source: HostSource,
    raw: &str,
    file_kind: SourceFileKind,
) -> Result<String, SourceValidationRefusal> {
    if file_kind != SourceFileKind::Regular {
        return Err(SourceValidationRefusal::SymlinkOrNonRegular);
    }
    if raw.len() > source.max_bytes() {
        return Err(SourceValidationRefusal::Oversize);
    }
    let stripped = raw.strip_suffix('\n').unwrap_or(raw);
    if stripped.is_empty() || stripped.chars().all(char::is_whitespace) {
        return Err(SourceValidationRefusal::Empty);
    }
    if stripped.contains('\0') {
        return Err(SourceValidationRefusal::Malformed);
    }
    if stripped.eq_ignore_ascii_case("uninitialized") {
        return Err(SourceValidationRefusal::Uninitialized);
    }
    let trimmed_lower = stripped.trim().to_ascii_lowercase();
    if KNOWN_PLACEHOLDERS.contains(&trimmed_lower.as_str()) {
        return Err(SourceValidationRefusal::KnownPlaceholder);
    }

    let candidate = match source {
        HostSource::IoPlatformUuid => stripped.to_ascii_lowercase(),
        _ => stripped.to_string(),
    };

    let valid_grammar = match source {
        HostSource::MachineId => is_lower_hex(&candidate, 32),
        HostSource::ContainerId => is_lower_hex(&candidate, 64),
        HostSource::DmiProductUuid
        | HostSource::IoPlatformUuid
        | HostSource::SmbiosUuid
        | HostSource::MachineGuid => is_canonical_lower_uuid(&candidate),
    };
    if !valid_grammar {
        return Err(SourceValidationRefusal::Malformed);
    }

    if is_all_hex_char(&candidate, b'0') {
        return Err(SourceValidationRefusal::AllZero);
    }
    if is_all_hex_char(&candidate, b'f') {
        return Err(SourceValidationRefusal::AllOnes);
    }
    Ok(candidate)
}

/// Derive a per-source host identifier token (`sha256:<64 lowercase hex>`).
pub fn derive_host_source_token(
    namespace: &str,
    derivation_id: &str,
    source_name: &str,
    canonical_value: &str,
) -> Result<String, IdentifierRefusal> {
    validate_namespace(namespace)?;
    if derivation_id.is_empty() || derivation_id.contains('\0') {
        return Err(IdentifierRefusal::InvalidDerivationId);
    }
    let mut preimage = Vec::new();
    preimage.extend_from_slice(DOMAIN_HOST_SOURCE);
    push_lp(&mut preimage, namespace.as_bytes());
    push_lp(&mut preimage, derivation_id.as_bytes());
    push_lp(&mut preimage, source_name.as_bytes());
    push_lp(&mut preimage, canonical_value.as_bytes());
    Ok(DigestAlg::Sha256.format(&preimage))
}

/// Derive an [`ObservedHostIdentifier`] for one validated host source.
pub fn derive_observed_host_source(
    namespace: &str,
    source: HostSource,
    canonical_value: &str,
) -> Result<ObservedHostIdentifier, IdentifierRefusal> {
    let value = derive_host_source_token(
        namespace,
        source.derivation_id(),
        source.as_str(),
        canonical_value,
    )?;
    Ok(ObservedHostIdentifier {
        namespace: namespace.to_string(),
        value,
        derivation: ProfileRef::new(source.derivation_id(), HOST_IDENTIFIER_PROFILE_REVISION),
        stability: source.stability().to_string(),
        clone_behavior: source.clone_behavior().to_string(),
        sources: vec![source],
    })
}

/// Derive the fixed unprivileged base-tier host composite (`host-composite:v0`).
///
/// Never degrades: if any required base-tier source for `platform_family` is
/// absent from `observed_sources`, returns [`IdentifierRefusal::BaseTierSourceUnavailable`].
/// Elevated (`dmi-product-uuid`) and weak (`container-id`) sources in
/// `observed_sources` are ignored so the composite is privilege-invariant.
pub fn derive_host_composite(
    namespace: &str,
    platform_family: &str,
    observed_sources: &BTreeMap<HostSource, String>,
) -> Result<ObservedHostIdentifier, IdentifierRefusal> {
    validate_namespace(namespace)?;
    let required: &[HostSource] = match platform_family {
        "linux" => &[HostSource::MachineId],
        "macos" => &[HostSource::IoPlatformUuid],
        "windows" => return Err(IdentifierRefusal::WindowsCollectorNotQualified),
        _ => return Err(IdentifierRefusal::UnsupportedPlatform),
    };

    let mut pairs: Vec<(HostSource, &str)> = Vec::with_capacity(required.len());
    for &src in required {
        match observed_sources.get(&src) {
            Some(val) => pairs.push((src, val.as_str())),
            None => return Err(IdentifierRefusal::BaseTierSourceUnavailable),
        }
    }
    pairs.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

    let mut preimage = Vec::new();
    preimage.extend_from_slice(DOMAIN_HOST_COMPOSITE);
    push_lp(&mut preimage, namespace.as_bytes());
    push_lp(&mut preimage, HOST_COMPOSITE_DERIVATION_ID.as_bytes());
    push_lp(&mut preimage, platform_family.as_bytes());
    preimage.extend_from_slice(&(pairs.len() as u32).to_be_bytes());
    for (src, val) in &pairs {
        push_lp(&mut preimage, src.as_str().as_bytes());
        push_lp(&mut preimage, val.as_bytes());
    }

    let stability = pairs
        .iter()
        .map(|(s, _)| s.stability())
        .min_by_key(|s| stability_rank(s))
        .unwrap_or("unknown");
    let clone_behavior = pairs
        .iter()
        .map(|(s, _)| s.clone_behavior())
        .max_by_key(|c| clone_behavior_rank(c))
        .unwrap_or("unknown");

    Ok(ObservedHostIdentifier {
        namespace: namespace.to_string(),
        value: DigestAlg::Sha256.format(&preimage),
        derivation: ProfileRef::new(
            HOST_COMPOSITE_DERIVATION_ID,
            HOST_IDENTIFIER_PROFILE_REVISION,
        ),
        stability: stability.to_string(),
        clone_behavior: clone_behavior.to_string(),
        sources: pairs.into_iter().map(|(s, _)| s).collect(),
    })
}

/// Project a validated `sha256:<64 lowercase hex>` identifier value to a
/// deterministic one-way RFC 9562 UUIDv8 display string (`8-4-4-4-12`).
///
/// Refuses malformed or non-`sha256:` inputs. Never store UUIDv8 in reports or
/// `HostScope`, and never pass UUIDv8 to [`compare_host_identifiers`].
pub fn to_uuid_v8(sha256_value: &str) -> Result<String, IdentifierRefusal> {
    if !is_sha256_digest(sha256_value) {
        return Err(IdentifierRefusal::InvalidSha256Value);
    }
    let hex_part = &sha256_value["sha256:".len()..];
    let mut b = [0u8; 16];
    for (i, slot) in b.iter_mut().enumerate() {
        let hi =
            hex_nibble(hex_part.as_bytes()[2 * i]).ok_or(IdentifierRefusal::InvalidSha256Value)?;
        let lo = hex_nibble(hex_part.as_bytes()[2 * i + 1])
            .ok_or(IdentifierRefusal::InvalidSha256Value)?;
        *slot = (hi << 4) | lo;
    }
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// Derive a [`DeclaredHostIdentifier`] (`host-declaration:v0`) using strict
/// reject-not-trim validation and RFC 8785 JCS serialization.
pub fn derive_host_declaration(
    namespace: &str,
    props: &HostDeclarationProperties,
) -> Result<(DeclaredHostIdentifier, Vec<u8>), IdentifierRefusal> {
    validate_namespace(namespace)?;
    validate_declared_string(&props.platform)?;
    validate_declared_string(&props.host_name)?;
    if let Some(ref v) = props.account_or_project {
        validate_declared_string(v)?;
    }
    if let Some(ref v) = props.region {
        validate_declared_string(v)?;
    }
    if let Some(ref labels) = props.labels {
        validate_declared_labels(labels)?;
    }

    let val = serde_json::to_value(props).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
    let jcs_bytes =
        to_canonical_json_bytes(&val).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;

    let mut preimage = Vec::new();
    preimage.extend_from_slice(DOMAIN_HOST_DECLARATION);
    push_lp(&mut preimage, namespace.as_bytes());
    push_lp(&mut preimage, HOST_DECLARATION_DERIVATION_ID.as_bytes());
    push_lp(&mut preimage, &jcs_bytes);

    let ident = DeclaredHostIdentifier {
        namespace: namespace.to_string(),
        value: DigestAlg::Sha256.format(&preimage),
        derivation: ProfileRef::new(
            HOST_DECLARATION_DERIVATION_ID,
            HOST_DECLARATION_PROFILE_REVISION,
        ),
        stability: "unknown".to_string(),
        clone_behavior: "copyable".to_string(),
    };
    Ok((ident, jcs_bytes))
}

/// Derive a [`DeclaredProcessIdentifier`] (`process-declaration:v0`) using
/// strict reject-not-trim validation and RFC 8785 JCS serialization.
pub fn derive_process_declaration(
    namespace: &str,
    props: &ProcessDeclarationProperties,
) -> Result<(DeclaredProcessIdentifier, Vec<u8>), IdentifierRefusal> {
    validate_namespace(namespace)?;
    validate_declared_string(&props.workload_name)?;
    validate_declared_string(&props.incarnation_ref)?;
    if let Some(ref v) = props.host_identifier_ref {
        validate_declared_string(v)?;
    }
    if let Some(ref v) = props.started_at {
        validate_declared_string(v)?;
        if parse_strict_utc_unix(v).is_none() {
            return Err(IdentifierRefusal::InvalidDeclaredProperty);
        }
    }
    if let Some(ref labels) = props.labels {
        validate_declared_labels(labels)?;
    }

    let val = serde_json::to_value(props).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
    let jcs_bytes =
        to_canonical_json_bytes(&val).map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;

    let mut preimage = Vec::new();
    preimage.extend_from_slice(DOMAIN_PROCESS_DECLARATION);
    push_lp(&mut preimage, namespace.as_bytes());
    push_lp(&mut preimage, PROCESS_DECLARATION_DERIVATION_ID.as_bytes());
    push_lp(&mut preimage, &jcs_bytes);

    let ident = DeclaredProcessIdentifier {
        namespace: namespace.to_string(),
        value: DigestAlg::Sha256.format(&preimage),
        derivation: ProfileRef::new(
            PROCESS_DECLARATION_DERIVATION_ID,
            PROCESS_DECLARATION_PROFILE_REVISION,
        ),
        stability: "unknown".to_string(),
        clone_behavior: "copyable".to_string(),
    };
    Ok((ident, jcs_bytes))
}

/// Derive an [`ObservedProcessIdentifier`] (`process-identifier:v0`), enforcing
/// all semantic admission rules and clock-domain-scoped `start_identity`
/// projection with revision-independent `HostScope` framing.
pub fn derive_process_identifier(
    input: &ProcessIdentifierInput,
) -> Result<ObservedProcessIdentifier, IdentifierRefusal> {
    validate_namespace(&input.namespace)?;
    if input.derivation_id.is_empty() || input.derivation_id.contains('\0') {
        return Err(IdentifierRefusal::InvalidDerivationId);
    }
    if !is_established_stability(&input.host_scope.stability) {
        return Err(IdentifierRefusal::UnestablishedHostScope);
    }
    match input.platform_family.as_str() {
        "windows" => return Err(IdentifierRefusal::WindowsCollectorNotQualified),
        "linux" | "macos" => {}
        _ => return Err(IdentifierRefusal::UnsupportedPlatform),
    }

    if input.boot_id_status != "observed" {
        return Err(IdentifierRefusal::MissingBootId);
    }
    let boot_id = input
        .boot_id
        .as_deref()
        .filter(|s| is_canonical_lower_uuid(s))
        .ok_or(IdentifierRefusal::MissingBootId)?;

    if input.start_identity_status != "observed" {
        return Err(IdentifierRefusal::MissingStartIdentity);
    }
    let raw_start = input
        .raw_start_ticks
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(IdentifierRefusal::MissingStartIdentity)?;

    // Validate PID (strict positive decimal integer within 1..=i32::MAX).
    let pid_num: i32 = input
        .pid
        .parse()
        .map_err(|_| IdentifierRefusal::InvalidPid)?;
    if pid_num <= 0 || pid_num.to_string() != input.pid {
        return Err(IdentifierRefusal::InvalidPid);
    }

    let (pid_ns_framed, projected_start) = match input.platform_family.as_str() {
        "linux" => {
            if input.pid_numbering_namespace_status != "observed" {
                return Err(IdentifierRefusal::MissingPidNamespace);
            }
            let pid_ns = input
                .pid_numbering_namespace
                .as_deref()
                .filter(|s| is_valid_ns_token(s, "pidns"))
                .ok_or(IdentifierRefusal::MissingPidNamespace)?;

            if input.start_identity_profile.id != LINUX_PROCFS_STAT_TIMENS_SCOPED_PROFILE_ID
                || input.start_identity_profile.revision != START_IDENTITY_PROFILE_REVISION
            {
                return Err(IdentifierRefusal::IncompatibleStartIdentityProfile);
            }

            let clock_domain = match input.observer_time_namespace_status.as_str() {
                "observed" => {
                    let timens = input
                        .observer_time_namespace_value
                        .as_deref()
                        .filter(|s| is_valid_ns_token(s, "timens"))
                        .ok_or(IdentifierRefusal::UnprojectedTimeNamespace)?;
                    timens
                }
                "not-present" => "host-boottime",
                _ => return Err(IdentifierRefusal::UnprojectedTimeNamespace),
            };

            let projected = if let Some((dom, rest)) = raw_start.split_once(";ticks=") {
                if dom != clock_domain || !is_valid_u64_decimal(rest) {
                    return Err(IdentifierRefusal::ClockDomainMismatch);
                }
                raw_start.to_string()
            } else if is_valid_u64_decimal(raw_start) {
                format!("{clock_domain};ticks={raw_start}")
            } else {
                return Err(IdentifierRefusal::ClockDomainMismatch);
            };
            (pid_ns, projected)
        }
        "macos" => {
            if input.pid_numbering_namespace_status != "unsupported"
                || input.observer_time_namespace_status != "unsupported"
            {
                return Err(IdentifierRefusal::InvalidMacosNamespaceState);
            }
            if input.start_identity_profile.id != MACOS_KINFO_STARTTIME_PROFILE_ID
                || input.start_identity_profile.revision != START_IDENTITY_PROFILE_REVISION
            {
                return Err(IdentifierRefusal::IncompatibleStartIdentityProfile);
            }
            if !is_valid_macos_starttime(raw_start) {
                return Err(IdentifierRefusal::InvalidStartIdentity);
            }
            ("", raw_start.to_string())
        }
        _ => return Err(IdentifierRefusal::UnsupportedPlatform),
    };

    let mut preimage = Vec::new();
    preimage.extend_from_slice(DOMAIN_PROCESS_IDENTIFIER);
    push_lp(&mut preimage, input.namespace.as_bytes());
    push_lp(&mut preimage, input.derivation_id.as_bytes());
    push_lp(&mut preimage, input.host_scope.namespace.as_bytes());
    push_lp(&mut preimage, input.host_scope.value.as_bytes());
    push_lp(&mut preimage, input.host_scope.derivation.id.as_bytes());
    push_lp(&mut preimage, input.host_scope.stability.as_bytes());
    push_lp(&mut preimage, input.host_scope.clone_behavior.as_bytes());
    push_lp(&mut preimage, boot_id.as_bytes());
    push_lp(&mut preimage, pid_ns_framed.as_bytes());
    push_lp(&mut preimage, input.pid.as_bytes());
    push_lp(&mut preimage, input.start_identity_profile.id.as_bytes());
    push_lp(&mut preimage, projected_start.as_bytes());

    Ok(ObservedProcessIdentifier {
        namespace: input.namespace.clone(),
        value: DigestAlg::Sha256.format(&preimage),
        derivation: ProfileRef::new(
            input.derivation_id.clone(),
            PROCESS_IDENTIFIER_PROFILE_REVISION,
        ),
        stability: "process".to_string(),
        clone_behavior: "unknown".to_string(),
        projected_start_identity: projected_start,
    })
}

/// Compare two host identifier observations under an explicit policy with no
/// implicit defaults (`host-identifier:v0` §Host comparison rules).
pub fn compare_host_identifiers(
    baseline: &HostCompareSide,
    candidate: &HostCompareSide,
    policy: &HostComparePolicy,
) -> HostCompareVerdict {
    // 1. Policy check (no defaults).
    let (Some(allowed_clones), Some(require_established)) = (
        policy.allowed_clone_behaviors.as_ref(),
        policy.require_established_stability,
    ) else {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::MissingPolicy,
        };
    };

    // 2. Method / declaration check.
    if is_declaration_side(baseline) || is_declaration_side(candidate) {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::DeclarationNotComparable,
        };
    }

    // 3. Namespace check.
    if baseline.namespace != candidate.namespace {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::NamespaceMismatch,
        };
    }

    // 4. Composite basis & derivation pin check.
    if baseline.derivation_id != candidate.derivation_id
        || sorted_sources(&baseline.sources) != sorted_sources(&candidate.sources)
    {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::CompositeBasisDiffers,
        };
    }
    if baseline.derivation_revision != candidate.derivation_revision {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::DerivationRevisionMismatch,
        };
    }

    // 5. Availability check.
    if baseline.status != "observed"
        || candidate.status != "observed"
        || baseline.value.is_none()
        || candidate.value.is_none()
    {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::SourceUnavailable,
        };
    }

    // 6. Stability check.
    if require_established
        && (!is_established_stability(&baseline.stability)
            || !is_established_stability(&candidate.stability))
    {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::UnestablishedStability,
        };
    }

    // 7. Clone-behavior check.
    if !allowed_clones.iter().any(|c| c == &baseline.clone_behavior)
        || !allowed_clones
            .iter()
            .any(|c| c == &candidate.clone_behavior)
    {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::DisallowedCloneBehavior,
        };
    }

    // 8. Value comparison (never accepts non-sha256 values such as UUIDv8).
    let (Some(b_val), Some(c_val)) = (baseline.value.as_deref(), candidate.value.as_deref()) else {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::SourceUnavailable,
        };
    };
    if !is_sha256_digest(b_val) || !is_sha256_digest(c_val) {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::SourceUnavailable,
        };
    }

    if b_val != c_val {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Mismatch,
            code: HostCompareCode::HostIdentifierMismatch,
        };
    }

    if let (Some(b_boot), Some(c_boot)) =
        (baseline.boot_id.as_deref(), candidate.boot_id.as_deref())
    {
        if !b_boot.is_empty() && !c_boot.is_empty() && b_boot != c_boot {
            return HostCompareVerdict {
                outcome: HostCompareOutcome::Match,
                code: HostCompareCode::HostMatchRebooted,
            };
        }
    }

    HostCompareVerdict {
        outcome: HostCompareOutcome::Match,
        code: HostCompareCode::HostMatch,
    }
}

/// Validate observation-only and method-separation invariants on an admitted
/// `identity-evidence/v0` report for one of the four identifier profiles.
pub fn validate_identifier_report_admission(
    report: &Value,
    expected_profile_id: &str,
) -> Result<(), IdentifierRefusal> {
    let obj = report
        .as_object()
        .ok_or(IdentifierRefusal::ObservationOnlyViolation)?;
    if obj.contains_key("evaluator") {
        return Err(IdentifierRefusal::ObservationOnlyViolation);
    }
    match obj.get("assessments").and_then(Value::as_array) {
        Some(a) if a.is_empty() => {}
        _ => return Err(IdentifierRefusal::ObservationOnlyViolation),
    }

    let expected_method = match expected_profile_id {
        HOST_IDENTIFIER_PROFILE_ID | PROCESS_IDENTIFIER_PROFILE_ID => "os-observation",
        HOST_DECLARATION_PROFILE_ID | PROCESS_DECLARATION_PROFILE_ID => "declaration",
        _ => return Err(IdentifierRefusal::MethodMismatch),
    };

    let evidence = obj
        .get("evidence")
        .and_then(Value::as_array)
        .ok_or(IdentifierRefusal::MethodMismatch)?;
    if evidence.is_empty() {
        return Err(IdentifierRefusal::MethodMismatch);
    }
    for rec in evidence {
        let rec_obj = rec.as_object().ok_or(IdentifierRefusal::MethodMismatch)?;
        let method = rec_obj
            .get("method")
            .and_then(Value::as_str)
            .ok_or(IdentifierRefusal::MethodMismatch)?;
        let profile_id = rec_obj
            .get("format_profile")
            .and_then(Value::as_object)
            .and_then(|p| p.get("id"))
            .and_then(Value::as_str)
            .ok_or(IdentifierRefusal::MethodMismatch)?;
        if method != expected_method || profile_id != expected_profile_id {
            return Err(IdentifierRefusal::MethodMismatch);
        }
    }
    Ok(())
}

/// Producer metadata for an observation-only `identity-evidence/v0` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportProducer {
    pub name: String,
    pub version: String,
    pub revision: String,
}

/// Build an observation-only `identity-evidence/v0` report JSON object
/// (convenience helper for emitters; always `assessments: []`, no `evaluator`).
pub fn build_observation_only_report_envelope(
    report_id: &str,
    produced_at: &str,
    producer: &ReportProducer,
    subject: Value,
    identifiers: Vec<Value>,
    evidence: Vec<Value>,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "contract".to_string(),
        Value::String(crate::IDENTITY_EVIDENCE_CONTRACT.to_string()),
    );
    map.insert(
        "report_id".to_string(),
        Value::String(report_id.to_string()),
    );
    map.insert(
        "produced_at".to_string(),
        Value::String(produced_at.to_string()),
    );
    map.insert(
        "producer".to_string(),
        serde_json::json!({
            "name": producer.name,
            "version": producer.version,
            "revision": producer.revision,
        }),
    );
    map.insert("subject".to_string(), subject);
    map.insert("identifiers".to_string(), Value::Array(identifiers));
    map.insert("evidence".to_string(), Value::Array(evidence));
    map.insert("assessments".to_string(), Value::Array(Vec::new()));
    Value::Object(map)
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn stability_rank(s: &str) -> u8 {
    match s {
        "unknown" => 0,
        "process" => 1,
        "boot" => 2,
        "installation" => 3,
        "enrollment" => 4,
        "device" => 5,
        _ => 0,
    }
}

fn clone_behavior_rank(c: &str) -> u8 {
    match c {
        "device-bound" => 0,
        "regenerated" => 1,
        "copyable" => 2,
        "unknown" => 3,
        _ => 3,
    }
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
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

fn is_all_hex_char(s: &str, target: u8) -> bool {
    s.bytes().all(|b| b == b'-' || b == target)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn validate_declared_string(s: &str) -> Result<(), IdentifierRefusal> {
    if s.is_empty() || s.contains('\0') || s.trim() != s {
        return Err(IdentifierRefusal::InvalidDeclaredProperty);
    }
    Ok(())
}

fn validate_declared_labels(labels: &BTreeMap<String, String>) -> Result<(), IdentifierRefusal> {
    if labels.len() > MAX_DECLARATION_LABELS {
        return Err(IdentifierRefusal::TooManyLabels);
    }
    for (k, v) in labels {
        validate_declared_string(k)?;
        validate_declared_string(v)?;
    }
    Ok(())
}

fn is_valid_u64_decimal(s: &str) -> bool {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}

fn is_valid_ns_token(s: &str, prefix: &str) -> bool {
    let Some(rest) = s.strip_prefix(prefix).and_then(|r| r.strip_prefix(':')) else {
        return false;
    };
    let mut parts = rest.split(':');
    let (Some(maj), Some(min), Some(ino), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let ok_u32 = |x: &str| {
        !(x.is_empty() || (x.len() > 1 && x.starts_with('0')))
            && x.bytes().all(|b| b.is_ascii_digit())
            && x.parse::<u32>().is_ok()
    };
    ok_u32(maj) && ok_u32(min) && is_valid_u64_decimal(ino)
}

fn is_valid_macos_starttime(s: &str) -> bool {
    let Some((secs, usecs)) = s.split_once('.') else {
        return false;
    };
    if usecs.len() != 6 || !usecs.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if secs.is_empty() || (secs.len() > 1 && secs.starts_with('0')) {
        return false;
    }
    secs.bytes().all(|b| b.is_ascii_digit()) && secs.parse::<i64>().is_ok_and(|n| n >= 0)
}

fn is_declaration_side(side: &HostCompareSide) -> bool {
    if side.method == "declaration" {
        return true;
    }
    if let Some(ref fp) = side.format_profile {
        if fp == HOST_DECLARATION_PROFILE_ID || fp == PROCESS_DECLARATION_PROFILE_ID {
            return true;
        }
    }
    false
}

fn sorted_sources(sources: &[String]) -> Vec<&str> {
    let mut v: Vec<&str> = sources.iter().map(String::as_str).collect();
    v.sort_unstable();
    v
}
