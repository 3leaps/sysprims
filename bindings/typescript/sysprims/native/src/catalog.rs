// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON projection of the process catalog for the Python and TypeScript
//! bindings. bindings/python/src/catalog.rs and
//! bindings/typescript/sysprims/native/src/catalog.rs must stay byte-identical
//! (checked by scripts/check-binding-catalog-copies.sh).
//!
//! The tables come from `sysprims_signal::catalog`, generated from the pinned
//! crucible `process-catalog/v0` export. Record keys are the contract's
//! snake_case spellings. Lookup failures carry the contract error code
//! (`unknown_signal`, ...). `unknown_profile` and `unknown_observed_kind` are
//! not contract codes; they are shared by the Go catalog package and both
//! bindings for open-string arguments.
//!
//! Check order (shared with the Go catalog package): the caller validates
//! argument shape, type and range first; then the platform
//! (`unknown_platform`), then the profile (`unknown_profile`), then the
//! observed kind (`unknown_observed_kind`), then the lookup itself.

use serde_json::{json, Value};
use sysprims_signal::catalog::{
    self as cat, CatalogError, ExitProfile, MappedCode, ObservedTermination, Platform, Signal,
    UnixSupport, WindowsMapping,
};

/// Longest slice of caller input echoed back in an error message, in chars.
const MAX_ECHO_CHARS: usize = 64;

/// A catalog lookup failure: a stable code plus a human message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LookupError {
    pub code: &'static str,
    pub message: String,
}

impl From<CatalogError> for LookupError {
    fn from(err: CatalogError) -> Self {
        LookupError {
            code: err.code(),
            message: err.to_string(),
        }
    }
}

type LookupResult = Result<Value, LookupError>;

/// Debug-quoted caller input, truncated to `MAX_ECHO_CHARS` chars.
fn echo(value: &str) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(MAX_ECHO_CHARS).collect();
    if chars.next().is_some() {
        format!("{head:?}\u{2026}")
    } else {
        format!("{head:?}")
    }
}

fn platform(value: &str) -> Result<Platform, LookupError> {
    Platform::parse(value).map_err(|err| LookupError {
        code: err.code(),
        message: format!(
            "unknown platform {} (expected linux, darwin, freebsd or windows)",
            echo(value)
        ),
    })
}

fn profile(value: &str) -> Result<ExitProfile, LookupError> {
    ExitProfile::parse(value).ok_or_else(|| LookupError {
        code: "unknown_profile",
        message: format!(
            "unknown exit profile {} (expected fulmen or bsd-sysexits)",
            echo(value)
        ),
    })
}

fn observed(kind: &str, value: i32) -> Result<ObservedTermination, LookupError> {
    match kind {
        "exited" => Ok(ObservedTermination::Exited(value)),
        "signaled" => Ok(ObservedTermination::Signaled(value)),
        other => Err(LookupError {
            code: "unknown_observed_kind",
            message: format!(
                "unknown observed kind {} (expected exited or signaled)",
                echo(other)
            ),
        }),
    }
}

const fn unix_support(support: UnixSupport) -> &'static str {
    match support {
        UnixSupport::Native => "native",
        UnixSupport::Unsupported => "unsupported",
    }
}

fn windows_mapping(mapping: Option<WindowsMapping>) -> Value {
    match mapping {
        None => Value::Null,
        Some(WindowsMapping::ConsoleEvent {
            convention,
            event,
            event_code,
        }) => json!({
            "kind": "console_event",
            "convention": convention,
            "event": event,
            "event_code": event_code,
        }),
        Some(WindowsMapping::TerminateProcess { api }) => json!({
            "kind": "terminate_process",
            "api": api,
        }),
    }
}

/// The full record for one signal.
pub(crate) fn signal_record(sig: &Signal) -> Value {
    let shell = sig.shell_presentation_exit_codes;
    let support = sig.platform_support;
    json!({
        "id": sig.id,
        "name": sig.name,
        "aliases": sig.aliases,
        "description": sig.description,
        "sendable": sig.capabilities.sendable,
        "catchable": sig.capabilities.catchable,
        "numbers": {
            "linux": sig.number(Platform::Linux),
            "darwin": sig.number(Platform::Darwin),
            "freebsd": sig.number(Platform::FreeBsd),
        },
        "platform_support": {
            "linux": unix_support(support.linux),
            "darwin": unix_support(support.darwin),
            "freebsd": unix_support(support.freebsd),
            "windows": support.windows.as_str(),
        },
        "windows_mapping": windows_mapping(sig.windows_mapping),
        "shell_presentation_exit_codes": {
            "linux": shell.linux,
            "darwin": shell.darwin,
            "freebsd": shell.freebsd,
        },
        "double_tap_defaults": sig.double_tap_defaults.map(|d| json!({
            "window_seconds": d.window_seconds,
            "exit_code": d.exit_code,
            "overridable": d.overridable,
        })),
    })
}

/// Provenance of the generated tables.
pub(crate) fn source() -> Value {
    let s = cat::SOURCE;
    json!({
        "repository": s.repository,
        "ref": s.git_ref,
        "commit": s.commit,
        "contract": s.contract,
        "contract_version": s.contract_version,
        "manifest_digest": s.manifest_digest,
    })
}

/// Every signal record, in contract (id) order.
pub(crate) fn signals() -> Value {
    Value::Array(cat::signals().iter().map(signal_record).collect())
}

/// The `128 + N` shell presentation convention (without per-signal rows).
pub(crate) fn shell_presentation() -> Value {
    let sp = cat::shell_presentation();
    json!({
        "offset": sp.offset,
        "lossy": sp.lossy,
        "semantics": sp.semantics,
        "description": sp.description,
    })
}

/// Resolve a user-supplied signal name, alias or id.
pub(crate) fn resolve_signal(query: &str) -> LookupResult {
    Ok(signal_record(cat::resolve_signal_name(query)?))
}

/// Resolve a native signal number on an explicit platform.
pub(crate) fn resolve_signal_number(platform_name: &str, number: i32) -> LookupResult {
    let p = platform(platform_name)?;
    Ok(signal_record(cat::resolve_signal_number(p, number)?))
}

fn exit_code_record(row: &cat::ExitCode) -> Value {
    json!({
        "code": row.code,
        "name": row.name,
        "category": row.category,
        "aliases": row.aliases,
        "description": row.description,
        "signal_id": row.signal_id,
    })
}

/// The Fulmen exit-code row for a numeric code.
pub(crate) fn exit_code(code: i32) -> LookupResult {
    Ok(exit_code_record(cat::exit_code(code)?))
}

/// The Fulmen exit-code row for an exact name or alias.
pub(crate) fn exit_code_by_name(name: &str) -> LookupResult {
    Ok(exit_code_record(cat::exit_code_by_name(name)?))
}

fn mapped(m: Option<&MappedCode>) -> Value {
    match m {
        None => Value::Null,
        Some(m) => json!({
            "code": m.code,
            "name": m.name,
            "quality": m.quality.as_str(),
            "invertible": m.invertible,
        }),
    }
}

/// BSD `sysexits` to Fulmen; `null` when unmapped.
pub(crate) fn map_bsd_to_fulmen(code: i32) -> Value {
    mapped(cat::map_bsd_to_fulmen(code))
}

/// Fulmen to BSD `sysexits`; `null` when unmapped.
pub(crate) fn map_fulmen_to_bsd(code: i32) -> Value {
    mapped(cat::map_fulmen_to_bsd(code))
}

/// Compare what one numeric code means in two profiles.
pub(crate) fn compare_profile_code(code: i32, left: &str, right: &str) -> LookupResult {
    let left = profile(left)?;
    let right = profile(right)?;
    let c = cat::compare_profile_code(code, left, right);
    Ok(json!({
        "equivalent": c.equivalent,
        "left_name": c.left_name,
        "right_name": c.right_name,
    }))
}

/// The `128 + N` presentation code for a signal on a Unix platform.
pub(crate) fn shell_signal_exit_code(signal_id: &str, platform_name: &str) -> LookupResult {
    let p = platform(platform_name)?;
    Ok(Value::from(cat::shell_signal_exit_code(signal_id, p)?))
}

/// Interpret an observed termination without over-claiming.
pub(crate) fn interpret_observed_exit(kind: &str, value: i32, platform_name: &str) -> LookupResult {
    let p = platform(platform_name)?;
    let r = cat::interpret_observed_exit(observed(kind, value)?, p);
    Ok(json!({
        "proves_signal_termination": r.proves_signal_termination,
        "candidate_shell_presentation_signal": r.candidate_shell_presentation_signal.map(|s| s.id),
        "terminating_signal": r.terminating_signal.map(|s| s.id),
    }))
}
