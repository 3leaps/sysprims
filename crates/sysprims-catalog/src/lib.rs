//! Process reference data for sysprims: signals and exit codes.
//!
//! The tables are generated from the pinned 3leaps crucible
//! `contract: process-catalog/v0` export (see [`SOURCE`]) and compiled in as
//! `'static` data. There is no runtime parser, no I/O, no threads, no handler
//! installation and no process control. Sending and receiving signals live in
//! `sysprims-signal`.
//!
//! Three exit concepts stay separate:
//! - **Observed termination**: exited with a code, or terminated by a signal.
//! - **Shell presentation** (`128 + N`): a lossy projection. An exit code of
//!   143 does not prove SIGTERM termination ([`interpret_observed_exit`]).
//! - **Application exit profiles**: Fulmen and BSD `sysexits.h`. A shared
//!   number does not imply a shared meaning ([`compare_profile_code`]).
//!
//! Signal numbers are resolved for an explicit [`Platform`]; `SIGUSR1` is 10 on
//! Linux and 30 on Darwin and FreeBSD.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;

mod types;
pub use types::*;

#[rustfmt::skip]
#[allow(missing_docs)]
#[path = "generated/signals.rs"]
mod signals_data;

#[rustfmt::skip]
#[path = "generated/exit_codes.rs"]
mod exit_codes_data;

pub use signals_data::{darwin, freebsd, linux, SIGNALS_CATALOG_VERSION};

/// Fulmen exit-code profile constants (`EXIT_SUCCESS`, `EXIT_SIGNAL_TERM`, ...).
pub mod exit_codes {
    pub use crate::exit_codes_data::*;
}

/// Provenance of the generated tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogSource {
    /// Source repository.
    pub repository: &'static str,
    /// Release tag.
    pub git_ref: &'static str,
    /// Full commit.
    pub commit: &'static str,
    /// Contract identifier.
    pub contract: &'static str,
    /// Contract version.
    pub contract_version: &'static str,
    /// `sha256:` digest of the export `MANIFEST.json`.
    pub manifest_digest: &'static str,
}

/// The pinned export these tables were generated from.
pub const SOURCE: CatalogSource = signals_data::SOURCE;

// --------------------------------------------------------------------------
// Signals
// --------------------------------------------------------------------------

/// All signals, sorted by `id` ascending (contract order).
pub fn signals() -> &'static [Signal] {
    signals_data::SIGNALS
}

/// Windows console control events named by the catalog, by code ascending.
pub fn windows_console_events() -> &'static [WindowsConsoleEvent] {
    signals_data::WINDOWS_CONSOLE_EVENTS
}

/// The signal with this exact `id` (`term`).
pub fn signal_by_id(id: &str) -> Option<&'static Signal> {
    signals().iter().find(|s| s.id == id)
}

/// The signal with this exact canonical name (`SIGTERM`).
pub fn signal_by_name(name: &str) -> Option<&'static Signal> {
    signals().iter().find(|s| s.name == name)
}

/// Resolve a user-supplied signal name.
///
/// Leading and trailing ASCII whitespace is ignored and matching is ASCII
/// case-insensitive. Accepts the canonical name (`SIGTERM`), an alias
/// (`TERM`) or the id (`term`).
pub fn resolve_signal_name(query: &str) -> Result<&'static Signal, CatalogError> {
    let q = query.trim_matches(|c: char| c.is_ascii_whitespace());
    if q.is_empty() {
        return Err(CatalogError::UnknownSignal);
    }
    signals()
        .iter()
        .find(|s| {
            s.name.eq_ignore_ascii_case(q)
                || s.id.eq_ignore_ascii_case(q)
                || s.aliases.iter().any(|a| a.eq_ignore_ascii_case(q))
        })
        .ok_or(CatalogError::UnknownSignal)
}

/// Resolve a native signal number on an explicit platform.
///
/// Windows has no POSIX numbers and returns
/// [`CatalogError::UnsupportedPlatformNumbering`].
pub fn resolve_signal_number(
    platform: Platform,
    number: i32,
) -> Result<&'static Signal, CatalogError> {
    if platform == Platform::Windows {
        return Err(CatalogError::UnsupportedPlatformNumbering);
    }
    signals()
        .iter()
        .find(|s| s.number(platform) == Some(number))
        .ok_or(CatalogError::UnknownSignalNumber)
}

/// Canonical names of signals matching a glob pattern, in contract order.
///
/// `*` matches any run and `?` one byte. Matching is ASCII case-insensitive
/// against the name, the id and each alias. Surrounding ASCII whitespace is
/// ignored; an empty pattern matches nothing.
pub fn match_signal_names(pattern: &str) -> Vec<&'static str> {
    let p = pattern.trim_matches(|c: char| c.is_ascii_whitespace());
    if p.is_empty() {
        return Vec::new();
    }
    signals()
        .iter()
        .filter(|s| {
            glob_match_ascii_ci(p, s.name)
                || glob_match_ascii_ci(p, s.id)
                || s.aliases.iter().any(|a| glob_match_ascii_ci(p, a))
        })
        .map(|s| s.name)
        .collect()
}

/// ASCII case-insensitive glob with `*` and `?`. Linear backtracking over a
/// single star position: O(len(pattern) * len(text)).
fn glob_match_ascii_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

// --------------------------------------------------------------------------
// Exit codes
// --------------------------------------------------------------------------

/// Fulmen exit-code profile rows, by code ascending.
pub fn exit_code_table() -> &'static [ExitCode] {
    exit_codes_data::EXIT_CODES
}

/// Exit-code categories, by range ascending.
pub fn exit_categories() -> &'static [ExitCategory] {
    exit_codes_data::EXIT_CATEGORIES
}

/// The shell presentation convention.
pub fn shell_presentation() -> &'static ShellPresentation {
    &exit_codes_data::SHELL_PRESENTATION
}

/// The BSD `sysexits.h` profile.
pub fn bsd_sysexits() -> &'static BsdSysexits {
    &exit_codes_data::BSD_SYSEXITS
}

/// The Fulmen profile row for a numeric code.
pub fn exit_code(code: i32) -> Result<&'static ExitCode, CatalogError> {
    exit_code_table()
        .iter()
        .find(|e| e.code == code)
        .ok_or(CatalogError::UnknownExitCode)
}

/// The Fulmen profile row for an exact name or alias (`EXIT_SIGINT`).
pub fn exit_code_by_name(name: &str) -> Result<&'static ExitCode, CatalogError> {
    exit_code_table()
        .iter()
        .find(|e| e.name == name || e.aliases.contains(&name))
        .ok_or(CatalogError::UnknownExitCode)
}

/// Map a BSD `sysexits` code to Fulmen. `None` means unmapped, either
/// explicitly or because the code has no mapping row. Mappings are
/// directional; check [`MappedCode::invertible`] before reversing one.
pub fn map_bsd_to_fulmen(bsd_code: i32) -> Option<&'static MappedCode> {
    bsd_sysexits()
        .bsd_to_fulmen
        .iter()
        .find(|m| m.bsd_code == bsd_code)
        .and_then(|m| m.target.as_ref())
}

/// Map a Fulmen code to BSD `sysexits`. `None` means unmapped.
pub fn map_fulmen_to_bsd(fulmen_code: i32) -> Option<&'static MappedCode> {
    bsd_sysexits()
        .fulmen_to_bsd
        .iter()
        .find(|m| m.fulmen_code == fulmen_code)
        .and_then(|m| m.target.as_ref())
}

/// An application exit-code profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitProfile {
    /// The Fulmen profile.
    Fulmen,
    /// BSD `sysexits.h`.
    BsdSysexits,
}

impl ExitProfile {
    /// Parse the contract spelling (`fulmen`, `bsd-sysexits`).
    pub fn parse(value: &str) -> Option<ExitProfile> {
        match value {
            "fulmen" => Some(ExitProfile::Fulmen),
            "bsd-sysexits" => Some(ExitProfile::BsdSysexits),
            _ => None,
        }
    }

    fn name_of(self, code: i32) -> Option<&'static str> {
        match self {
            ExitProfile::Fulmen => exit_code(code).ok().map(|e| e.name),
            ExitProfile::BsdSysexits => bsd_sysexits()
                .codes
                .iter()
                .find(|b| b.code == code)
                .map(|b| b.name),
        }
    }
}

/// The result of comparing one numeric code across two profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileComparison {
    /// Whether the two names mean the same thing.
    pub equivalent: bool,
    /// Name in the left profile, if assigned.
    pub left_name: Option<&'static str>,
    /// Name in the right profile, if assigned.
    pub right_name: Option<&'static str>,
}

/// Compare what a numeric code means in two profiles.
///
/// A shared number is never treated as a shared meaning. Across Fulmen and
/// BSD, `equivalent` is true only for an exact, invertible mapping to the
/// same number. A listed numeric coincidence is not equivalent.
pub fn compare_profile_code(code: i32, left: ExitProfile, right: ExitProfile) -> ProfileComparison {
    let left_name = left.name_of(code);
    let right_name = right.name_of(code);
    let equivalent = match (left, right) {
        _ if left_name.is_none() || right_name.is_none() => false,
        (a, b) if a == b => true,
        _ => {
            let coincidence = bsd_sysexits()
                .numeric_coincidences
                .iter()
                .find(|n| n.code == code);
            match coincidence {
                Some(n) => n.equivalent,
                None => map_fulmen_to_bsd(code).is_some_and(|m| {
                    m.code == code && m.quality == MappingQuality::Exact && m.invertible
                }),
            }
        }
    };
    ProfileComparison {
        equivalent,
        left_name,
        right_name,
    }
}

/// The `128 + N` shell presentation code for a signal on a Unix platform.
///
/// This is a presentation convention, not an observation. Windows returns
/// [`CatalogError::UnsupportedPlatformNumbering`].
pub fn shell_signal_exit_code(signal_id: &str, platform: Platform) -> Result<i32, CatalogError> {
    let sig = signal_by_id(signal_id).ok_or(CatalogError::UnknownSignal)?;
    sig.shell_presentation_exit_codes
        .get(platform)
        .ok_or(CatalogError::UnsupportedPlatformNumbering)
}

/// How a process ended, as observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservedTermination {
    /// The process exited with this code.
    Exited(i32),
    /// The process was terminated by this native signal number.
    Signaled(i32),
}

/// What an observed termination does and does not establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitInterpretation {
    /// True only when the observation itself is a signal termination.
    pub proves_signal_termination: bool,
    /// The signal whose `128 + N` presentation equals an observed exit code.
    /// A candidate under the shell convention, not proof of cause.
    pub candidate_shell_presentation_signal: Option<&'static Signal>,
    /// The signal that terminated the process, for `Signaled` observations.
    pub terminating_signal: Option<&'static Signal>,
}

/// Interpret an observed termination on a platform without over-claiming.
///
/// An exit code in the `128 + N` range yields only a *candidate* signal under
/// the shell convention; `proves_signal_termination` stays false.
pub fn interpret_observed_exit(
    observed: ObservedTermination,
    platform: Platform,
) -> ExitInterpretation {
    match observed {
        ObservedTermination::Exited(code) => ExitInterpretation {
            proves_signal_termination: false,
            candidate_shell_presentation_signal: signals()
                .iter()
                .find(|s| s.shell_presentation_exit_codes.get(platform) == Some(code)),
            terminating_signal: None,
        },
        ObservedTermination::Signaled(number) => ExitInterpretation {
            proves_signal_termination: true,
            candidate_shell_presentation_signal: None,
            terminating_signal: resolve_signal_number(platform, number).ok(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_handles_stars_and_case() {
        assert!(glob_match_ascii_ci("sig?i*", "SIGKILL"));
        assert!(glob_match_ascii_ci("*", ""));
        assert!(glob_match_ascii_ci("**term**", "SIGTERM"));
        assert!(!glob_match_ascii_ci("sig?", "SIGTERM"));
        assert!(!glob_match_ascii_ci("", "x"));
    }

    #[test]
    fn source_pin_is_recorded() {
        assert_eq!(SOURCE.contract, "contract:process-catalog/v0");
        assert!(SOURCE.manifest_digest.starts_with("sha256:"));
        assert_eq!(SOURCE.commit.len(), 40);
    }

    #[test]
    fn current_platform_numbers_match_libc_style_expectations() {
        let usr1 = signal_by_id("usr1").unwrap();
        assert_eq!(usr1.number(Platform::Linux), Some(10));
        assert_eq!(usr1.number(Platform::Darwin), Some(30));
        assert_eq!(usr1.number(Platform::Windows), None);
    }
}
