// SPDX-License-Identifier: MIT OR Apache-2.0

//! Portable `host-identifier:v0`, `host-declaration:v0`, `process-identifier:v0`,
//! and `process-declaration:v0` derivation, source validation, RFC 9562 UUIDv8
//! display projection, and deterministic host comparison.
//!
//! Pure logic only: `#![forbid(unsafe_code)]`, zero OS calls, zero asymmetric
//! cryptography (`sha2` via `canonprims-core` + RFC 8785 JCS via `canonprims-json`).

use std::collections::BTreeMap;

use canonprims_core::DigestAlg;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::observation::LINUX_PROCFS_STAT_TIMENS_SCOPED_PROFILE_ID;
use crate::report::{necessary_conditions, validate_report_shape};
use crate::wire::{admit_report_bytes, canonical_sha256_value, to_canonical_json_bytes};
use crate::{is_local_id, is_nonempty_512, is_sha256_digest, parse_strict_utc_unix, ProfileRef};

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
/// `process-identifier:v0` pinned specification revision (`crucible` `v0.2.16`).
pub const PROCESS_IDENTIFIER_PROFILE_REVISION: &str =
    "sha256:b59ff0da2d9cb416ece8249845512140e68055f9ad0fc49eff45957f1d144a5f";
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
/// Maximum length in Unicode scalar values for `declared_properties` strings (`non-empty-string`).
pub const MAX_DECLARED_STRING_SCALARS: usize = 256;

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
    InvalidPayload,
    DigestMismatch,
    IdentifierBindingMismatch,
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
            Self::InvalidPayload => "invalid-payload",
            Self::DigestMismatch => "digest-mismatch",
            Self::IdentifierBindingMismatch => "identifier-binding-mismatch",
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

fn deserialize_optional_non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Closed `declared_properties` for `host-declaration:v0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDeclarationProperties {
    pub platform: String,
    pub host_name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_non_null"
    )]
    pub account_or_project: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_non_null"
    )]
    pub region: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_non_null"
    )]
    pub labels: Option<BTreeMap<String, String>>,
}

/// Closed `declared_properties` for `process-declaration:v0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessDeclarationProperties {
    pub workload_name: String,
    pub incarnation_ref: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_non_null"
    )]
    pub host_identifier_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_non_null"
    )]
    pub started_at: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_non_null"
    )]
    pub labels: Option<BTreeMap<String, String>>,
}

/// Strictly decode and validate closed `host-declaration:v0` `declared_properties` JSON bytes.
///
/// Enforces duplicate-free, unrepaired strict JSON (rejects duplicate keys including
/// inside `labels`, invalid UTF-8, and lone UTF-16 surrogates) before typed decoding.
pub fn parse_host_declaration_properties(
    bytes: &[u8],
) -> Result<HostDeclarationProperties, IdentifierRefusal> {
    admit_report_bytes(bytes).map_err(|_| IdentifierRefusal::InvalidDeclaredProperty)?;
    let props: HostDeclarationProperties =
        serde_json::from_slice(bytes).map_err(|_| IdentifierRefusal::InvalidDeclaredProperty)?;
    validate_host_declaration_properties(&props)?;
    Ok(props)
}

/// Strictly decode and validate closed `process-declaration:v0` `declared_properties` JSON bytes.
///
/// Enforces duplicate-free, unrepaired strict JSON (rejects duplicate keys including
/// inside `labels`, invalid UTF-8, and lone UTF-16 surrogates) before typed decoding.
pub fn parse_process_declaration_properties(
    bytes: &[u8],
) -> Result<ProcessDeclarationProperties, IdentifierRefusal> {
    admit_report_bytes(bytes).map_err(|_| IdentifierRefusal::InvalidDeclaredProperty)?;
    let props: ProcessDeclarationProperties =
        serde_json::from_slice(bytes).map_err(|_| IdentifierRefusal::InvalidDeclaredProperty)?;
    validate_process_declaration_properties(&props)?;
    Ok(props)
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
    #[serde(rename = "method-not-comparable")]
    MethodNotComparable,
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
            Self::MethodNotComparable => "method-not-comparable",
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

    let mut pairs: Vec<(HostSource, String)> = Vec::with_capacity(required.len());
    for &src in required {
        match observed_sources.get(&src) {
            Some(raw) => match validate_host_source_value(src, raw, SourceFileKind::Regular) {
                Ok(canonical) => pairs.push((src, canonical)),
                Err(_) => return Err(IdentifierRefusal::BaseTierSourceUnavailable),
            },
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

fn validate_host_declaration_properties(
    props: &HostDeclarationProperties,
) -> Result<(), IdentifierRefusal> {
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
    Ok(())
}

fn validate_process_declaration_properties(
    props: &ProcessDeclarationProperties,
) -> Result<(), IdentifierRefusal> {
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
    Ok(())
}

/// Derive a [`DeclaredHostIdentifier`] (`host-declaration:v0`) using strict
/// reject-not-trim validation and RFC 8785 JCS serialization.
pub fn derive_host_declaration(
    namespace: &str,
    props: &HostDeclarationProperties,
) -> Result<(DeclaredHostIdentifier, Vec<u8>), IdentifierRefusal> {
    validate_namespace(namespace)?;
    validate_host_declaration_properties(props)?;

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
    validate_process_declaration_properties(props)?;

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
    if input.derivation_id != PROCESS_IDENTIFIER_DERIVATION_ID {
        return Err(IdentifierRefusal::InvalidDerivationId);
    }
    match input.platform_family.as_str() {
        "windows" => return Err(IdentifierRefusal::WindowsCollectorNotQualified),
        "linux" | "macos" => {}
        _ => return Err(IdentifierRefusal::UnsupportedPlatform),
    }
    if !is_valid_process_host_scope(&input.platform_family, &input.host_scope) {
        return Err(IdentifierRefusal::UnestablishedHostScope);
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
    if !is_observed_host_side(baseline) || !is_observed_host_side(candidate) {
        return HostCompareVerdict {
            outcome: HostCompareOutcome::Insufficient,
            code: HostCompareCode::MethodNotComparable,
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

const FACT_STATUSES: &[&str] = &[
    "observed",
    "not-present",
    "inaccessible",
    "unsupported",
    "not-probed",
    "error",
    "unknown",
];

const HOST_SUBJECT_KINDS: &[&str] = &[
    "physical-device",
    "os-installation",
    "virtual-machine",
    "container",
];

const SOURCE_TIERS: &[&str] = &["base", "elevated", "weak", "reserved"];

const STABILITIES: &[&str] = &[
    "unknown",
    "process",
    "boot",
    "installation",
    "enrollment",
    "device",
];

const CLONE_BEHAVIORS: &[&str] = &["unknown", "copyable", "regenerated", "device-bound"];

fn check_closed_keys(obj: &Map<String, Value>, required: &[&str], optional: &[&str]) -> bool {
    for &k in required {
        if !obj.contains_key(k) {
            return false;
        }
    }
    for k in obj.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return false;
        }
    }
    true
}

fn check_profile_pin(v: &Value, expected_id: &str, expected_rev: &str) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.len() == 2
        && obj.get("id").and_then(Value::as_str) == Some(expected_id)
        && obj.get("revision").and_then(Value::as_str) == Some(expected_rev)
}

fn check_collector_obj(v: &Value, require_operator_role: bool) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    let req: &[&str] = if require_operator_role {
        &["name", "version", "role"]
    } else {
        &["name", "version"]
    };
    if !check_closed_keys(obj, req, &[]) {
        return false;
    }
    let name_ok = obj
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|s| (1..=128).contains(&s.chars().count()));
    let ver_ok = obj
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(|s| (1..=128).contains(&s.chars().count()));
    let role_ok =
        !require_operator_role || obj.get("role").and_then(Value::as_str) == Some("operator-side");
    name_ok && ver_ok && role_ok
}

fn check_boot_id_fact(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !check_closed_keys(obj, &["status"], &["value", "reason"]) {
        return false;
    }
    let Some(status) = obj.get("status").and_then(Value::as_str) else {
        return false;
    };
    if !FACT_STATUSES.contains(&status) {
        return false;
    }
    if status == "observed" {
        obj.get("reason").is_none()
            && obj
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(is_canonical_lower_uuid)
    } else {
        obj.get("value").is_none()
            && obj
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(is_nonempty_512)
    }
}

fn check_namespace_fact(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if !check_closed_keys(obj, &["status"], &["value", "reason"]) {
        return false;
    }
    let Some(status) = obj.get("status").and_then(Value::as_str) else {
        return false;
    };
    if !FACT_STATUSES.contains(&status) {
        return false;
    }
    if status == "observed" {
        if obj.get("reason").is_some() {
            return false;
        }
        let Some(val) = obj.get("value").and_then(Value::as_str) else {
            return false;
        };
        let Some((scheme, rest)) = val.split_once(':') else {
            return false;
        };
        let scheme_b = scheme.as_bytes();
        let scheme_ok = (2..=32).contains(&scheme_b.len())
            && scheme_b[0].is_ascii_lowercase()
            && scheme_b[1..]
                .iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        let rest_ok =
            (1..=256).contains(&rest.len()) && rest.bytes().all(|b| (0x21..=0x7e).contains(&b));
        scheme_ok && rest_ok
    } else {
        obj.get("value").is_none()
            && obj
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(is_nonempty_512)
    }
}

fn is_valid_arch(s: &str) -> bool {
    (2..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate a `host-identifier:v0` evidence payload against its closed schema and pinned revision.
pub fn validate_host_identifier_payload(payload: &Value) -> Result<(), IdentifierRefusal> {
    let obj = payload
        .as_object()
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        obj,
        &[
            "profile",
            "observed_at",
            "namespace",
            "platform_family",
            "host_subject_kind",
            "sources",
            "composite",
            "continuity",
            "collector",
        ],
        &[],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_profile_pin(
        &obj["profile"],
        HOST_IDENTIFIER_PROFILE_ID,
        HOST_IDENTIFIER_PROFILE_REVISION,
    ) {
        return Err(IdentifierRefusal::MethodMismatch);
    }
    if obj
        .get("observed_at")
        .and_then(Value::as_str)
        .and_then(parse_strict_utc_unix)
        .is_none()
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let ns = obj
        .get("namespace")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    validate_namespace(ns)?;
    let platform = obj
        .get("platform_family")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !matches!(platform, "linux" | "macos" | "windows") {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let subject_kind = obj
        .get("host_subject_kind")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !HOST_SUBJECT_KINDS.contains(&subject_kind) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let sources = obj
        .get("sources")
        .and_then(Value::as_array)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if sources.is_empty() || sources.len() > 16 {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let mut seen_sources = std::collections::BTreeSet::new();
    let mut observed_sources = std::collections::BTreeSet::new();
    let mut source_statuses: BTreeMap<HostSource, &str> = BTreeMap::new();
    for sp in sources {
        let sp_obj = sp.as_object().ok_or(IdentifierRefusal::InvalidPayload)?;
        if !check_closed_keys(
            sp_obj,
            &["source", "tier", "status"],
            &["identifier_ref", "reason"],
        ) {
            return Err(IdentifierRefusal::InvalidPayload);
        }
        let src = sp_obj
            .get("source")
            .and_then(Value::as_str)
            .and_then(HostSource::from_slug)
            .ok_or(IdentifierRefusal::InvalidPayload)?;
        if !seen_sources.insert(src) || !source_allowed_on_platform(platform, src) {
            return Err(IdentifierRefusal::InvalidPayload);
        }
        let tier = sp_obj
            .get("tier")
            .and_then(Value::as_str)
            .ok_or(IdentifierRefusal::InvalidPayload)?;
        if !SOURCE_TIERS.contains(&tier) || tier != src.tier() {
            return Err(IdentifierRefusal::InvalidPayload);
        }
        let status = sp_obj
            .get("status")
            .and_then(Value::as_str)
            .ok_or(IdentifierRefusal::InvalidPayload)?;
        if !FACT_STATUSES.contains(&status) {
            return Err(IdentifierRefusal::InvalidPayload);
        }
        if platform == "windows" {
            if status != "unsupported"
                || sp_obj.get("identifier_ref").is_some()
                || sp_obj.get("reason").and_then(Value::as_str)
                    != Some("windows-collector-not-qualified")
            {
                return Err(IdentifierRefusal::InvalidPayload);
            }
        } else if status == "observed" {
            if sp_obj.get("reason").is_some()
                || !sp_obj
                    .get("identifier_ref")
                    .and_then(Value::as_str)
                    .is_some_and(is_local_id)
            {
                return Err(IdentifierRefusal::InvalidPayload);
            }
            observed_sources.insert(src);
        } else if sp_obj.get("identifier_ref").is_some()
            || !sp_obj
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(is_nonempty_512)
        {
            return Err(IdentifierRefusal::InvalidPayload);
        }
        source_statuses.insert(src, status);
    }

    let comp = obj
        .get("composite")
        .and_then(Value::as_object)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(comp, &["status", "sources"], &["identifier_ref", "reason"]) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let comp_status = comp
        .get("status")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let comp_sources_arr = comp
        .get("sources")
        .and_then(Value::as_array)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !FACT_STATUSES.contains(&comp_status) || comp_sources_arr.len() > 8 {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let mut comp_sources = Vec::with_capacity(comp_sources_arr.len());
    for s in comp_sources_arr {
        let src = s
            .as_str()
            .and_then(HostSource::from_slug)
            .ok_or(IdentifierRefusal::InvalidPayload)?;
        comp_sources.push(src);
    }
    let expected_basis: &[HostSource] = match platform {
        "linux" => &[HostSource::MachineId],
        "macos" => &[HostSource::IoPlatformUuid],
        _ => &[],
    };
    if platform == "windows" {
        if comp_status != "unsupported"
            || !comp_sources.is_empty()
            || comp.get("identifier_ref").is_some()
            || comp.get("reason").and_then(Value::as_str) != Some("windows-collector-not-qualified")
        {
            return Err(IdentifierRefusal::InvalidPayload);
        }
    } else if comp_status == "observed" {
        if comp_sources.as_slice() != expected_basis
            || !comp_sources.iter().all(|s| observed_sources.contains(s))
            || comp.get("reason").is_some()
            || !comp
                .get("identifier_ref")
                .and_then(Value::as_str)
                .is_some_and(is_local_id)
        {
            return Err(IdentifierRefusal::InvalidPayload);
        }
    } else {
        let blocking_status = expected_basis
            .first()
            .and_then(|s| source_statuses.get(s).copied());
        if comp_sources.as_slice() != expected_basis
            || blocking_status != Some(comp_status)
            || comp.get("identifier_ref").is_some()
            || !comp
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(is_nonempty_512)
        {
            return Err(IdentifierRefusal::InvalidPayload);
        }
    }

    let cont = obj
        .get("continuity")
        .and_then(Value::as_object)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(cont, &["boot_id"], &[]) || !check_boot_id_fact(&cont["boot_id"]) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_collector_obj(&obj["collector"], false) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    Ok(())
}

/// Validate a `host-declaration:v0` evidence payload against its closed schema and pinned revision.
pub fn validate_host_declaration_payload(
    payload: &Value,
) -> Result<HostDeclarationProperties, IdentifierRefusal> {
    let obj = payload
        .as_object()
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        obj,
        &[
            "profile",
            "declared_at",
            "namespace",
            "identifier_ref",
            "derivation",
            "declared_properties",
            "collector",
            "subject_note",
        ],
        &[],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_profile_pin(
        &obj["profile"],
        HOST_DECLARATION_PROFILE_ID,
        HOST_DECLARATION_PROFILE_REVISION,
    ) {
        return Err(IdentifierRefusal::MethodMismatch);
    }
    if !check_profile_pin(
        &obj["derivation"],
        HOST_DECLARATION_DERIVATION_ID,
        HOST_DECLARATION_PROFILE_REVISION,
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if obj
        .get("declared_at")
        .and_then(Value::as_str)
        .and_then(parse_strict_utc_unix)
        .is_none()
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let ns = obj
        .get("namespace")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    validate_namespace(ns)?;
    if !obj
        .get("identifier_ref")
        .and_then(Value::as_str)
        .is_some_and(is_local_id)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_collector_obj(&obj["collector"], true) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !obj
        .get("subject_note")
        .and_then(Value::as_str)
        .is_some_and(is_nonempty_512)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let raw_props = serde_json::to_vec(&obj["declared_properties"])
        .map_err(|_| IdentifierRefusal::InvalidPayload)?;
    parse_host_declaration_properties(&raw_props)
}

/// Validate a `process-declaration:v0` evidence payload against its closed schema and pinned revision.
pub fn validate_process_declaration_payload(
    payload: &Value,
) -> Result<ProcessDeclarationProperties, IdentifierRefusal> {
    let obj = payload
        .as_object()
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        obj,
        &[
            "profile",
            "declared_at",
            "namespace",
            "identifier_ref",
            "derivation",
            "declared_properties",
            "collector",
            "subject_note",
        ],
        &[],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_profile_pin(
        &obj["profile"],
        PROCESS_DECLARATION_PROFILE_ID,
        PROCESS_DECLARATION_PROFILE_REVISION,
    ) {
        return Err(IdentifierRefusal::MethodMismatch);
    }
    if !check_profile_pin(
        &obj["derivation"],
        PROCESS_DECLARATION_DERIVATION_ID,
        PROCESS_DECLARATION_PROFILE_REVISION,
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if obj
        .get("declared_at")
        .and_then(Value::as_str)
        .and_then(parse_strict_utc_unix)
        .is_none()
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let ns = obj
        .get("namespace")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    validate_namespace(ns)?;
    if !obj
        .get("identifier_ref")
        .and_then(Value::as_str)
        .is_some_and(is_local_id)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_collector_obj(&obj["collector"], true) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !obj
        .get("subject_note")
        .and_then(Value::as_str)
        .is_some_and(is_nonempty_512)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let raw_props = serde_json::to_vec(&obj["declared_properties"])
        .map_err(|_| IdentifierRefusal::InvalidPayload)?;
    parse_process_declaration_properties(&raw_props)
}

/// Validate a `process-identifier:v0` evidence payload against its closed schema,
/// pinned revision, and process incarnation semantic admission rules.
///
/// When `identifier_ref` is present, returns the recomputed expected
/// [`ObservedProcessIdentifier`] so report admission can verify identifier binding.
pub fn validate_process_identifier_payload(
    payload: &Value,
) -> Result<Option<ObservedProcessIdentifier>, IdentifierRefusal> {
    let obj = payload
        .as_object()
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        obj,
        &[
            "profile",
            "observed_at",
            "namespace",
            "host_scope",
            "observer",
            "process",
            "collector",
        ],
        &["identifier_ref"],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_profile_pin(
        &obj["profile"],
        PROCESS_IDENTIFIER_PROFILE_ID,
        PROCESS_IDENTIFIER_PROFILE_REVISION,
    ) {
        return Err(IdentifierRefusal::MethodMismatch);
    }
    if obj
        .get("observed_at")
        .and_then(Value::as_str)
        .and_then(parse_strict_utc_unix)
        .is_none()
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let ns = obj
        .get("namespace")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    validate_namespace(ns)?;
    let has_ident_ref = match obj.get("identifier_ref") {
        Some(v) => {
            if !v.as_str().is_some_and(is_local_id) {
                return Err(IdentifierRefusal::InvalidPayload);
            }
            true
        }
        None => false,
    };

    let hs = obj
        .get("host_scope")
        .and_then(Value::as_object)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        hs,
        &[
            "namespace",
            "value",
            "derivation",
            "stability",
            "clone_behavior",
        ],
        &["identifier_ref"],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if let Some(ir) = hs.get("identifier_ref") {
        if !ir.as_str().is_some_and(is_local_id) {
            return Err(IdentifierRefusal::InvalidPayload);
        }
    }
    let hs_ns = hs
        .get("namespace")
        .and_then(Value::as_str)
        .filter(|s| is_nonempty_512(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let hs_val = hs
        .get("value")
        .and_then(Value::as_str)
        .filter(|s| is_nonempty_512(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let hs_deriv_obj = hs
        .get("derivation")
        .and_then(Value::as_object)
        .filter(|m| m.len() == 2)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let hs_deriv_id = hs_deriv_obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| is_nonempty_512(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let hs_deriv_rev = hs_deriv_obj
        .get("revision")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_digest(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let hs_stab = hs
        .get("stability")
        .and_then(Value::as_str)
        .filter(|s| STABILITIES.contains(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let hs_clone = hs
        .get("clone_behavior")
        .and_then(Value::as_str)
        .filter(|s| CLONE_BEHAVIORS.contains(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;

    let obs = obj
        .get("observer")
        .and_then(Value::as_object)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        obs,
        &["platform_family", "architecture", "time_namespace"],
        &[],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let platform = obs
        .get("platform_family")
        .and_then(Value::as_str)
        .filter(|p| matches!(*p, "linux" | "macos" | "windows"))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !obs
        .get("architecture")
        .and_then(Value::as_str)
        .is_some_and(is_valid_arch)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_namespace_fact(&obs["time_namespace"]) {
        return Err(IdentifierRefusal::InvalidPayload);
    }

    let proc_obj = obj
        .get("process")
        .and_then(Value::as_object)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(
        proc_obj,
        &[
            "subject_ref",
            "boot_id",
            "pid_numbering_namespace",
            "pid",
            "start_identity",
        ],
        &[],
    ) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !proc_obj
        .get("subject_ref")
        .and_then(Value::as_str)
        .is_some_and(is_local_id)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_boot_id_fact(&proc_obj["boot_id"])
        || !check_namespace_fact(&proc_obj["pid_numbering_namespace"])
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let pid_str = proc_obj
        .get("pid")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !is_valid_pid_string(pid_str) {
        return Err(IdentifierRefusal::InvalidPid);
    }

    let si = proc_obj
        .get("start_identity")
        .and_then(Value::as_object)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if !check_closed_keys(si, &["status", "profile"], &["value", "reason"]) {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    let si_status = si
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| FACT_STATUSES.contains(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let si_prof_obj = si
        .get("profile")
        .and_then(Value::as_object)
        .filter(|m| m.len() == 2)
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let si_prof_id = si_prof_obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| is_nonempty_512(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    let si_prof_rev = si_prof_obj
        .get("revision")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_digest(s))
        .ok_or(IdentifierRefusal::InvalidPayload)?;
    if si_status == "observed" {
        if si.get("reason").is_some()
            || !si
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(|s| (1..=256).contains(&s.chars().count()))
        {
            return Err(IdentifierRefusal::InvalidPayload);
        }
    } else if si.get("value").is_some()
        || !si
            .get("reason")
            .and_then(Value::as_str)
            .is_some_and(is_nonempty_512)
    {
        return Err(IdentifierRefusal::InvalidPayload);
    }
    if !check_collector_obj(&obj["collector"], false) {
        return Err(IdentifierRefusal::InvalidPayload);
    }

    if !has_ident_ref {
        return Ok(None);
    }

    // Semantic admission for claimed process incarnation identifier.
    let boot_status = proc_obj["boot_id"]["status"].as_str().unwrap_or("");
    let boot_val = proc_obj["boot_id"]
        .get("value")
        .and_then(Value::as_str)
        .map(str::to_string);
    let pid_ns_status = proc_obj["pid_numbering_namespace"]["status"]
        .as_str()
        .unwrap_or("");
    let pid_ns_val = proc_obj["pid_numbering_namespace"]
        .get("value")
        .and_then(Value::as_str)
        .map(str::to_string);
    let time_ns_status = obs["time_namespace"]["status"].as_str().unwrap_or("");
    let time_ns_val = obs["time_namespace"]
        .get("value")
        .and_then(Value::as_str)
        .map(str::to_string);

    // Validate the already-projected start_identity.value without rewriting its syntax.
    // On Linux, received payloads MUST carry "<clock_domain>;ticks=<u64>" (never bare ticks).
    let raw_start_ticks = if si_status == "observed" {
        let si_val = si.get("value").and_then(Value::as_str).unwrap_or("");
        match platform {
            "linux" => {
                if !si_val.contains(";ticks=") {
                    if is_valid_u64_decimal(si_val) {
                        return Err(IdentifierRefusal::UnprojectedTimeNamespace);
                    }
                    return Err(IdentifierRefusal::ClockDomainMismatch);
                }
                Some(si_val.to_string())
            }
            "macos" => Some(si_val.to_string()),
            _ => Some(si_val.to_string()),
        }
    } else {
        None
    };

    let input = ProcessIdentifierInput {
        platform_family: platform.to_string(),
        namespace: ns.to_string(),
        derivation_id: PROCESS_IDENTIFIER_DERIVATION_ID.to_string(),
        host_scope: HostScopeDescriptor {
            namespace: hs_ns.to_string(),
            value: hs_val.to_string(),
            derivation: ProfileRef::new(hs_deriv_id, hs_deriv_rev),
            stability: hs_stab.to_string(),
            clone_behavior: hs_clone.to_string(),
        },
        boot_id_status: boot_status.to_string(),
        boot_id: boot_val,
        pid_numbering_namespace_status: pid_ns_status.to_string(),
        pid_numbering_namespace: pid_ns_val,
        pid: pid_str.to_string(),
        observer_time_namespace_status: time_ns_status.to_string(),
        observer_time_namespace_value: time_ns_val,
        start_identity_status: si_status.to_string(),
        start_identity_profile: ProfileRef::new(si_prof_id, si_prof_rev),
        raw_start_ticks,
    };
    let derived = derive_process_identifier(&input)?;
    Ok(Some(derived))
}

fn is_valid_pid_string(s: &str) -> bool {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.parse::<u32>()
        .is_ok_and(|p| (1..=2_147_483_647).contains(&p))
}

/// Validate observation-only, report shape, necessary conditions, pinned profile
/// revisions, payload schemas, descriptor/digest/identifier bindings, and full
/// identifier reconciliation for a bundle of supporting payloads in one report.
///
/// Only identifiers backed by validated payloads in `payloads` are admitted for
/// their `(subject_ref, namespace)` scope; unvalidated descriptors in the report
/// never exempt unbacked identifier claims.
pub fn validate_identifier_report_bundle_admission(
    report: &Value,
    payloads: &[(&Value, &str)],
) -> Result<(), IdentifierRefusal> {
    if payloads.is_empty() {
        return Err(IdentifierRefusal::MethodMismatch);
    }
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

    validate_report_shape(report).map_err(|_| IdentifierRefusal::InvalidPayload)?;
    necessary_conditions(report, None).map_err(|_| IdentifierRefusal::InvalidPayload)?;

    let evidence = obj
        .get("evidence")
        .and_then(Value::as_array)
        .ok_or(IdentifierRefusal::MethodMismatch)?;
    if evidence.is_empty() {
        return Err(IdentifierRefusal::MethodMismatch);
    }

    let mut seen_ev_ids = std::collections::BTreeSet::new();
    let mut host_validated: BTreeMap<(String, String), std::collections::BTreeSet<String>> =
        BTreeMap::new();
    let mut proc_validated: BTreeMap<(String, String), std::collections::BTreeSet<String>> =
        BTreeMap::new();

    for &(payload, expected_profile_id) in payloads {
        let (expected_method, expected_revision) = match expected_profile_id {
            HOST_IDENTIFIER_PROFILE_ID => ("os-observation", HOST_IDENTIFIER_PROFILE_REVISION),
            PROCESS_IDENTIFIER_PROFILE_ID => {
                ("os-observation", PROCESS_IDENTIFIER_PROFILE_REVISION)
            }
            HOST_DECLARATION_PROFILE_ID => ("declaration", HOST_DECLARATION_PROFILE_REVISION),
            PROCESS_DECLARATION_PROFILE_ID => ("declaration", PROCESS_DECLARATION_PROFILE_REVISION),
            _ => return Err(IdentifierRefusal::MethodMismatch),
        };

        let payload_digest = canonical_sha256_value(payload)
            .map_err(|_| IdentifierRefusal::CanonicalizationFailed)?;
        let expected_prof = serde_json::json!({
            "id": expected_profile_id,
            "revision": expected_revision,
        });

        let matched: Vec<&Map<String, Value>> = evidence
            .iter()
            .filter_map(Value::as_object)
            .filter(|rec_obj| {
                rec_obj.get("digest").and_then(Value::as_str) == Some(payload_digest.as_str())
            })
            .collect();
        if matched.is_empty() {
            let has_matching_profile = evidence.iter().filter_map(Value::as_object).any(|r| {
                r.get("method").and_then(Value::as_str) == Some(expected_method)
                    && r.get("format_profile") == Some(&expected_prof)
            });
            return Err(if has_matching_profile {
                IdentifierRefusal::DigestMismatch
            } else {
                IdentifierRefusal::MethodMismatch
            });
        }
        if matched.len() > 1 {
            return Err(IdentifierRefusal::DigestMismatch);
        }
        let ev = matched[0];
        let ev_id = ev
            .get("id")
            .and_then(Value::as_str)
            .ok_or(IdentifierRefusal::InvalidPayload)?;
        if !seen_ev_ids.insert(ev_id) {
            return Err(IdentifierRefusal::DigestMismatch);
        }
        if ev.get("method").and_then(Value::as_str) != Some(expected_method)
            || ev.get("format_profile") != Some(&expected_prof)
        {
            return Err(IdentifierRefusal::MethodMismatch);
        }

        match expected_profile_id {
            HOST_IDENTIFIER_PROFILE_ID => {
                validate_host_identifier_payload(payload)?;
                let (subj, ns, refs) = verify_host_identifier_bindings(report, ev, payload)?;
                host_validated.entry((subj, ns)).or_default().extend(refs);
            }
            HOST_DECLARATION_PROFILE_ID => {
                let props = validate_host_declaration_payload(payload)?;
                let ns = payload["namespace"].as_str().unwrap_or("");
                let (derived, _) = derive_host_declaration(ns, &props)?;
                verify_declared_identifier_binding(
                    report,
                    ev,
                    payload,
                    &derived.value,
                    &derived.derivation,
                    true,
                )?;
            }
            PROCESS_IDENTIFIER_PROFILE_ID => {
                let expected_proc_ident = validate_process_identifier_payload(payload)?;
                let (subj, ns, claimed) = verify_process_identifier_bindings(
                    report,
                    ev,
                    payload,
                    expected_proc_ident.as_ref(),
                )?;
                let entry = proc_validated.entry((subj, ns)).or_default();
                if let Some(id) = claimed {
                    entry.insert(id);
                }
            }
            PROCESS_DECLARATION_PROFILE_ID => {
                let props = validate_process_declaration_payload(payload)?;
                let ns = payload["namespace"].as_str().unwrap_or("");
                let (derived, _) = derive_process_declaration(ns, &props)?;
                verify_declared_identifier_binding(
                    report,
                    ev,
                    payload,
                    &derived.value,
                    &derived.derivation,
                    false,
                )?;
            }
            _ => return Err(IdentifierRefusal::MethodMismatch),
        }
    }

    // Reconcile report.identifiers strictly against validated bundle payloads only.
    if let Some(idents) = report.get("identifiers").and_then(Value::as_array) {
        for item in idents {
            let Some(m) = item.as_object() else {
                continue;
            };
            let id = m.get("id").and_then(Value::as_str).unwrap_or("");
            let subj = m.get("subject_ref").and_then(Value::as_str).unwrap_or("");
            let ns = m.get("namespace").and_then(Value::as_str).unwrap_or("");
            let deriv_id = m
                .get("derivation")
                .and_then(Value::as_object)
                .and_then(|d| d.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("");

            if is_host_identifier_derivation(deriv_id) {
                if let Some(allowed) = host_validated.get(&(subj.to_string(), ns.to_string())) {
                    if !allowed.contains(id) {
                        return Err(IdentifierRefusal::IdentifierBindingMismatch);
                    }
                }
            }
            if deriv_id == PROCESS_IDENTIFIER_DERIVATION_ID {
                if let Some(allowed) = proc_validated.get(&(subj.to_string(), ns.to_string())) {
                    if !allowed.contains(id) {
                        return Err(IdentifierRefusal::IdentifierBindingMismatch);
                    }
                }
            }
        }
    }

    Ok(())
}

/// Validate observation-only, report shape, pinned revision, payload schema,
/// descriptor/digest/identifier binding, and semantic admission for a single
/// payload in one of the four identifier profiles.
pub fn validate_identifier_report_admission(
    report: &Value,
    payload: &Value,
    expected_profile_id: &str,
) -> Result<(), IdentifierRefusal> {
    validate_identifier_report_bundle_admission(report, &[(payload, expected_profile_id)])
}

fn is_valid_process_host_scope(platform: &str, hs: &HostScopeDescriptor) -> bool {
    if validate_namespace(&hs.namespace).is_err()
        || !is_nonempty_512(&hs.value)
        || hs.value.contains('\0')
        || !is_nonempty_512(&hs.derivation.id)
        || hs.derivation.id.contains('\0')
        || !is_sha256_digest(&hs.derivation.revision)
        || !is_established_stability(&hs.stability)
        || !CLONE_BEHAVIORS.contains(&hs.clone_behavior.as_str())
    {
        return false;
    }
    if hs.derivation.id == HOST_DECLARATION_DERIVATION_ID
        || hs.derivation.id == PROCESS_DECLARATION_DERIVATION_ID
        || hs.derivation.id == PROCESS_IDENTIFIER_DERIVATION_ID
    {
        return false;
    }
    if hs.derivation.id == HOST_COMPOSITE_DERIVATION_ID {
        if !is_sha256_digest(&hs.value) {
            return false;
        }
        return match platform {
            "linux" => hs.stability == "installation" && hs.clone_behavior == "copyable",
            "macos" => hs.stability == "device" && hs.clone_behavior == "unknown",
            _ => false,
        };
    }
    for src in [
        HostSource::MachineId,
        HostSource::DmiProductUuid,
        HostSource::IoPlatformUuid,
        HostSource::ContainerId,
        HostSource::SmbiosUuid,
        HostSource::MachineGuid,
    ] {
        if hs.derivation.id == src.derivation_id() {
            if !is_sha256_digest(&hs.value)
                || matches!(
                    src,
                    HostSource::ContainerId | HostSource::SmbiosUuid | HostSource::MachineGuid
                )
                || !source_allowed_on_platform(platform, src)
            {
                return false;
            }
            return hs.stability == src.stability() && hs.clone_behavior == src.clone_behavior();
        }
    }
    if hs
        .derivation
        .id
        .starts_with("urn:3leaps:identity-evidence:")
    {
        return false;
    }
    true
}

fn source_allowed_on_platform(platform: &str, src: HostSource) -> bool {
    match platform {
        "linux" => matches!(
            src,
            HostSource::MachineId | HostSource::DmiProductUuid | HostSource::ContainerId
        ),
        "macos" => matches!(src, HostSource::IoPlatformUuid),
        "windows" => matches!(src, HostSource::SmbiosUuid | HostSource::MachineGuid),
        _ => false,
    }
}

fn is_host_identifier_derivation(id: &str) -> bool {
    id == HOST_COMPOSITE_DERIVATION_ID
        || [
            HostSource::MachineId,
            HostSource::DmiProductUuid,
            HostSource::IoPlatformUuid,
            HostSource::ContainerId,
            HostSource::SmbiosUuid,
            HostSource::MachineGuid,
        ]
        .iter()
        .any(|s| s.derivation_id() == id)
}

fn find_report_identifier<'a>(report: &'a Value, id: &str) -> Option<&'a Map<String, Value>> {
    report
        .get("identifiers")?
        .as_array()?
        .iter()
        .filter_map(Value::as_object)
        .find(|m| m.get("id").and_then(Value::as_str) == Some(id))
}

fn verify_declared_identifier_binding(
    report: &Value,
    ev: &Map<String, Value>,
    payload: &Value,
    expected_value: &str,
    expected_derivation: &ProfileRef,
    is_host_declaration: bool,
) -> Result<(), IdentifierRefusal> {
    if ev.get("collected_at") != payload.get("declared_at") {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }
    let ev_subj = ev
        .get("subject_ref")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
    let subj_kind = report
        .get("subjects")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|s| s.get("id").and_then(Value::as_str) == Some(ev_subj))
        })
        .and_then(|s| s.get("kind"))
        .and_then(Value::as_str);
    let kind_ok = if is_host_declaration {
        subj_kind.is_some_and(|k| HOST_SUBJECT_KINDS.contains(&k))
    } else {
        subj_kind == Some("process")
    };
    if !kind_ok {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }
    let ident_ref = payload
        .get("identifier_ref")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
    if let Some(ev_iref) = ev.get("identifier_ref").and_then(Value::as_str) {
        if ev_iref != ident_ref {
            return Err(IdentifierRefusal::IdentifierBindingMismatch);
        }
    }
    let ident = find_report_identifier(report, ident_ref)
        .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
    let expected_deriv_val = serde_json::json!({
        "id": expected_derivation.id,
        "revision": expected_derivation.revision,
    });
    if ident.get("subject_ref").and_then(Value::as_str) != Some(ev_subj)
        || ident.get("namespace") != payload.get("namespace")
        || ident.get("value").and_then(Value::as_str) != Some(expected_value)
        || ident.get("derivation") != Some(&expected_deriv_val)
        || ident.get("stability").and_then(Value::as_str) != Some("unknown")
        || ident.get("clone_behavior").and_then(Value::as_str) != Some("copyable")
    {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }
    Ok(())
}

fn verify_host_identifier_bindings(
    report: &Value,
    ev: &Map<String, Value>,
    payload: &Value,
) -> Result<(String, String, std::collections::BTreeSet<String>), IdentifierRefusal> {
    if ev.get("collected_at") != payload.get("observed_at") {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }
    let ev_subj = ev
        .get("subject_ref")
        .and_then(Value::as_str)
        .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
    let subjects: BTreeMap<&str, &Value> = report
        .get("subjects")
        .and_then(Value::as_array)
        .ok_or(IdentifierRefusal::InvalidPayload)?
        .iter()
        .filter_map(|s| Some((s.get("id")?.as_str()?, s)))
        .collect();
    if subjects
        .get(ev_subj)
        .and_then(|s| s.get("kind"))
        .and_then(Value::as_str)
        != payload.get("host_subject_kind").and_then(Value::as_str)
    {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }

    let ns = payload.get("namespace");
    let mut validated_refs = std::collections::BTreeSet::new();
    if let Some(sources) = payload.get("sources").and_then(Value::as_array) {
        for sp in sources {
            if sp.get("status").and_then(Value::as_str) == Some("observed") {
                let src = sp
                    .get("source")
                    .and_then(Value::as_str)
                    .and_then(HostSource::from_slug)
                    .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
                let iref = sp
                    .get("identifier_ref")
                    .and_then(Value::as_str)
                    .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
                let ident = find_report_identifier(report, iref)
                    .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
                let expected_deriv = serde_json::json!({
                    "id": src.derivation_id(),
                    "revision": HOST_IDENTIFIER_PROFILE_REVISION,
                });
                if ident.get("subject_ref").and_then(Value::as_str) != Some(ev_subj)
                    || ident.get("namespace") != ns
                    || ident.get("derivation") != Some(&expected_deriv)
                    || ident.get("stability").and_then(Value::as_str) != Some(src.stability())
                    || ident.get("clone_behavior").and_then(Value::as_str)
                        != Some(src.clone_behavior())
                    || !ident
                        .get("value")
                        .and_then(Value::as_str)
                        .is_some_and(is_sha256_digest)
                {
                    return Err(IdentifierRefusal::IdentifierBindingMismatch);
                }
                validated_refs.insert(iref);
            }
        }
    }
    let comp = &payload["composite"];
    if comp.get("status").and_then(Value::as_str) == Some("observed") {
        let iref = comp
            .get("identifier_ref")
            .and_then(Value::as_str)
            .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
        let ident = find_report_identifier(report, iref)
            .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
        let expected_deriv = serde_json::json!({
            "id": HOST_COMPOSITE_DERIVATION_ID,
            "revision": HOST_IDENTIFIER_PROFILE_REVISION,
        });
        let comp_srcs: Vec<HostSource> = comp["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().and_then(HostSource::from_slug))
            .collect();
        let expected_stability = comp_srcs
            .iter()
            .map(|s| s.stability())
            .min_by_key(|s| stability_rank(s))
            .unwrap_or("unknown");
        let expected_clone = comp_srcs
            .iter()
            .map(|s| s.clone_behavior())
            .max_by_key(|c| clone_behavior_rank(c))
            .unwrap_or("unknown");
        if ident.get("subject_ref").and_then(Value::as_str) != Some(ev_subj)
            || ident.get("namespace") != ns
            || ident.get("derivation") != Some(&expected_deriv)
            || ident.get("stability").and_then(Value::as_str) != Some(expected_stability)
            || ident.get("clone_behavior").and_then(Value::as_str) != Some(expected_clone)
            || !ident
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(is_sha256_digest)
        {
            return Err(IdentifierRefusal::IdentifierBindingMismatch);
        }
        validated_refs.insert(iref);
    }

    // Descriptor identifier_ref (if present) must reference one of this payload's
    // validated observed source or composite identifiers.
    if let Some(ev_iref) = ev.get("identifier_ref").and_then(Value::as_str) {
        if !validated_refs.contains(ev_iref) {
            return Err(IdentifierRefusal::IdentifierBindingMismatch);
        }
    }

    let ns_str = ns.and_then(Value::as_str).unwrap_or("").to_string();
    Ok((
        ev_subj.to_string(),
        ns_str,
        validated_refs.into_iter().map(str::to_string).collect(),
    ))
}

fn verify_process_identifier_bindings(
    report: &Value,
    ev: &Map<String, Value>,
    payload: &Value,
    expected_proc_ident: Option<&ObservedProcessIdentifier>,
) -> Result<(String, String, Option<String>), IdentifierRefusal> {
    if ev.get("collected_at") != payload.get("observed_at") {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }
    let subjects: BTreeMap<&str, &Value> = report
        .get("subjects")
        .and_then(Value::as_array)
        .ok_or(IdentifierRefusal::InvalidPayload)?
        .iter()
        .filter_map(|s| Some((s.get("id")?.as_str()?, s)))
        .collect();

    let proc_subj = payload["process"]["subject_ref"].as_str().unwrap_or("");
    if ev.get("subject_ref").and_then(Value::as_str) != Some(proc_subj) {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }
    if subjects
        .get(proc_subj)
        .and_then(|s| s.get("kind"))
        .and_then(Value::as_str)
        != Some("process")
    {
        return Err(IdentifierRefusal::IdentifierBindingMismatch);
    }

    if let Some(hs_iref) = payload["host_scope"]
        .get("identifier_ref")
        .and_then(Value::as_str)
    {
        let hs_ident = find_report_identifier(report, hs_iref)
            .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
        let subj_kind = hs_ident
            .get("subject_ref")
            .and_then(Value::as_str)
            .and_then(|sr| subjects.get(sr))
            .and_then(|s| s.get("kind"))
            .and_then(Value::as_str);
        if !subj_kind.is_some_and(|k| HOST_SUBJECT_KINDS.contains(&k)) {
            return Err(IdentifierRefusal::IdentifierBindingMismatch);
        }
        for k in [
            "namespace",
            "value",
            "derivation",
            "stability",
            "clone_behavior",
        ] {
            if hs_ident.get(k) != payload["host_scope"].get(k) {
                return Err(IdentifierRefusal::IdentifierBindingMismatch);
            }
        }
    }

    let proc_ns = payload
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let claimed_ref = if let (Some(iref), Some(expected)) = (
        payload.get("identifier_ref").and_then(Value::as_str),
        expected_proc_ident,
    ) {
        if let Some(ev_iref) = ev.get("identifier_ref").and_then(Value::as_str) {
            if ev_iref != iref {
                return Err(IdentifierRefusal::IdentifierBindingMismatch);
            }
        }
        let ident = find_report_identifier(report, iref)
            .ok_or(IdentifierRefusal::IdentifierBindingMismatch)?;
        let expected_deriv = serde_json::json!({
            "id": expected.derivation.id,
            "revision": expected.derivation.revision,
        });
        if ident.get("namespace").and_then(Value::as_str) != Some(expected.namespace.as_str())
            || ident.get("value").and_then(Value::as_str) != Some(expected.value.as_str())
            || ident.get("derivation") != Some(&expected_deriv)
            || ident.get("stability").and_then(Value::as_str) != Some("process")
            || ident.get("clone_behavior").and_then(Value::as_str) != Some("unknown")
            || ident.get("subject_ref").and_then(Value::as_str) != Some(proc_subj)
        {
            return Err(IdentifierRefusal::IdentifierBindingMismatch);
        }
        Some(iref.to_string())
    } else {
        // Probe-only path: refuse if descriptor claims a process identifier.
        if ev.get("identifier_ref").is_some() {
            return Err(IdentifierRefusal::IdentifierBindingMismatch);
        }
        None
    };

    Ok((proc_subj.to_string(), proc_ns, claimed_ref))
}

/// Producer metadata for an observation-only `identity-evidence/v0` report
/// (`report.schema.json`: `{name, revision}` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportProducer {
    pub name: String,
    pub revision: String,
}

/// Build an observation-only `identity-evidence/v0` report JSON object
/// conforming to `report.schema.json` (always `assessments: []`, no `evaluator`).
pub fn build_observation_only_report_envelope(
    report_id: &str,
    created_at: &str,
    producer: &ReportProducer,
    subjects: Vec<Value>,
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
        "created_at".to_string(),
        Value::String(created_at.to_string()),
    );
    map.insert(
        "producer".to_string(),
        serde_json::json!({
            "name": producer.name,
            "revision": producer.revision,
        }),
    );
    map.insert("subjects".to_string(), Value::Array(subjects));
    map.insert("identifiers".to_string(), Value::Array(identifiers));
    map.insert("evidence".to_string(), Value::Array(evidence));
    map.insert("assessments".to_string(), Value::Array(Vec::new()));
    map.insert("capabilities".to_string(), Value::Array(Vec::new()));
    map.insert("keys".to_string(), Value::Array(Vec::new()));
    map.insert("claims".to_string(), Value::Array(Vec::new()));
    map.insert("input_reports".to_string(), Value::Array(Vec::new()));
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
    if s.is_empty()
        || s.chars().count() > MAX_DECLARED_STRING_SCALARS
        || s.contains('\0')
        || s.trim() != s
    {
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

fn is_observed_host_side(side: &HostCompareSide) -> bool {
    if side.method != "os-observation" {
        return false;
    }
    if let Some(ref fp) = side.format_profile {
        if !fp.is_empty() && fp != HOST_IDENTIFIER_PROFILE_ID {
            return false;
        }
    }
    true
}

fn sorted_sources(sources: &[String]) -> Vec<&str> {
    let mut v: Vec<&str> = sources.iter().map(String::as_str).collect();
    v.sort_unstable();
    v
}
