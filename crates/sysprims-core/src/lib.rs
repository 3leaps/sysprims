//! sysprims-core: Core types, errors, and platform abstractions
//!
//! This crate provides the foundational types used across all sysprims modules:
//! - Error types per ADR-0008
//! - Schema ID constants for JSON output contracts
//! - The process exit-code profile constants ([`exit_codes`], from `sysprims-catalog`)
//! - Platform detection utilities
//!
//! ## Error Handling
//!
//! sysprims uses a single canonical error type [`SysprimsError`] that maps
//! cleanly to FFI error codes. See ADR-0008 for the full strategy.
//!
//! ## Schema Integration
//!
//! JSON outputs include `schema_id` fields referencing schemas hosted at
//! `schemas.3leaps.dev/sysprims/`. See the [`schema`] module for constants.
//!
//! ## Process Catalog
//!
//! Exit-code constants come from the workspace `sysprims-catalog` crate,
//! generated from the pinned crucible `process-catalog/v0` export. Access them
//! via [`exit_codes`]; the full catalog (signals, profiles, mappings) is
//! re-exported as [`catalog`]. Native signal constants live in
//! `sysprims-signal`.

use std::env::consts::OS;

pub mod error;
pub mod guard_signals;
pub mod schema;
pub mod time;

// Re-export canonical error type at crate root
pub use error::{SysprimsError, SysprimsResult};

// Workspace process catalog. Module re-exports (not glob) keep the origin
// obvious.
pub use sysprims_catalog as catalog;
pub use sysprims_catalog::exit_codes;

// ============================================================================
// Platform Detection
// ============================================================================

/// Get the current platform identifier.
///
/// Returns one of: "linux", "macos", "windows", "freebsd", etc.
///
/// This is a pure function with no side effects.
#[inline]
pub fn get_platform() -> &'static str {
    OS
}

/// Check if running on a Unix-like platform.
#[inline]
#[cfg(unix)]
pub const fn is_unix() -> bool {
    true
}

#[inline]
#[cfg(not(unix))]
pub const fn is_unix() -> bool {
    false
}

/// Check if running on Windows.
#[inline]
#[cfg(windows)]
pub const fn is_windows() -> bool {
    true
}

#[inline]
#[cfg(not(windows))]
pub const fn is_windows() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_platform() {
        let platform = get_platform();
        assert!(!platform.is_empty());
        // Platform should be one of the known values
        assert!(
            ["linux", "macos", "windows", "freebsd"].contains(&platform),
            "Unexpected platform: {}",
            platform
        );
    }

    #[test]
    fn test_platform_detection_consistency() {
        // On Unix, is_unix should be true
        #[cfg(unix)]
        {
            assert!(is_unix());
            assert!(!is_windows());
        }

        // On Windows, is_windows should be true
        #[cfg(windows)]
        {
            assert!(is_windows());
            assert!(!is_unix());
        }
    }

    #[test]
    fn test_catalog_reexports() {
        assert_eq!(catalog::signal_by_id("term").unwrap().name, "SIGTERM");
        assert_eq!(exit_codes::EXIT_SUCCESS, 0);
        assert_eq!(exit_codes::EXIT_SIGNAL_TERM, 143);
    }
}
