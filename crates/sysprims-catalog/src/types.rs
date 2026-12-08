//! Static record types for the generated process catalog.
//!
//! Every field is `'static` data compiled into the crate. Nothing here installs
//! handlers, starts threads, performs I/O, or controls processes.

use core::fmt;

/// A target platform for catalog lookups.
///
/// Signal numbers are resolved against an explicit platform. There is no
/// universal POSIX integer table. The Linux table covers the amd64/arm64 ABI
/// only. Windows has no POSIX signal numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    /// Linux (amd64/arm64 signal ABI).
    Linux,
    /// macOS / Darwin.
    Darwin,
    /// FreeBSD.
    FreeBsd,
    /// Windows (console events and process termination; no signal numbers).
    Windows,
}

impl Platform {
    /// All platforms, in contract order.
    pub const ALL: [Platform; 4] = [
        Platform::Linux,
        Platform::Darwin,
        Platform::FreeBsd,
        Platform::Windows,
    ];

    /// The contract spelling (`linux`, `darwin`, `freebsd`, `windows`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::Darwin => "darwin",
            Platform::FreeBsd => "freebsd",
            Platform::Windows => "windows",
        }
    }

    /// Parse the exact contract spelling. Anything else is
    /// [`CatalogError::UnknownPlatform`].
    pub fn parse(value: &str) -> Result<Platform, CatalogError> {
        match value {
            "linux" => Ok(Platform::Linux),
            "darwin" => Ok(Platform::Darwin),
            "freebsd" => Ok(Platform::FreeBsd),
            "windows" => Ok(Platform::Windows),
            _ => Err(CatalogError::UnknownPlatform),
        }
    }

    /// The platform this crate was compiled for, when the catalog covers it.
    ///
    /// Returns `None` on targets outside the catalog, and on Linux
    /// architectures whose signal table differs from the amd64/arm64 ABI.
    pub const fn current() -> Option<Platform> {
        if cfg!(target_vendor = "apple") {
            Some(Platform::Darwin)
        } else if cfg!(target_os = "freebsd") {
            Some(Platform::FreeBsd)
        } else if cfg!(windows) {
            Some(Platform::Windows)
        } else if cfg!(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        )) {
            Some(Platform::Linux)
        } else {
            None
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One value per Unix platform in the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnixTriple<T> {
    /// Linux (amd64/arm64).
    pub linux: T,
    /// macOS / Darwin.
    pub darwin: T,
    /// FreeBSD.
    pub freebsd: T,
}

impl<T: Copy> UnixTriple<T> {
    /// The value for `platform`, or `None` for Windows.
    pub const fn get(&self, platform: Platform) -> Option<T> {
        match platform {
            Platform::Linux => Some(self.linux),
            Platform::Darwin => Some(self.darwin),
            Platform::FreeBsd => Some(self.freebsd),
            Platform::Windows => None,
        }
    }
}

/// Whether a Unix platform supports a signal natively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnixSupport {
    /// The signal exists natively on this platform.
    Native,
    /// The signal is not supported on this platform.
    Unsupported,
}

/// Windows support for a signal.
///
/// There is no native variant: Windows has no POSIX signals. `Mapped` means
/// mapped under a named convention (see [`WindowsMapping`]), not native
/// runtime support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsSupport {
    /// Mapped under a named convention.
    Mapped,
    /// No Windows mapping.
    Unsupported,
}

impl WindowsSupport {
    /// The contract spelling (`mapped` / `unsupported`).
    pub const fn as_str(self) -> &'static str {
        match self {
            WindowsSupport::Mapped => "mapped",
            WindowsSupport::Unsupported => "unsupported",
        }
    }
}

/// Per-platform support for a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlatformSupport {
    /// Linux support.
    pub linux: UnixSupport,
    /// Darwin support.
    pub darwin: UnixSupport,
    /// FreeBSD support.
    pub freebsd: UnixSupport,
    /// Windows support.
    pub windows: WindowsSupport,
}

/// Delivery capabilities. Catalog membership is not permission to register a
/// handler: a non-catchable signal (SIGKILL) cannot be received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignalCapabilities {
    /// The signal can be sent to a process.
    pub sendable: bool,
    /// A process can catch the signal.
    pub catchable: bool,
}

/// A Windows mapping for a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsMapping {
    /// A console control event under a named convention (`fulmen-v1`).
    /// Language runtimes disagree on most pairings; only
    /// `SIGINT -> CTRL_C_EVENT` agrees across runtimes.
    ConsoleEvent {
        /// Convention name.
        convention: &'static str,
        /// Event name (for example `CTRL_C_EVENT`).
        event: &'static str,
        /// Event code.
        event_code: u32,
    },
    /// The process-termination mechanism (sending only; not catchable).
    TerminateProcess {
        /// API name (`TerminateProcess`).
        api: &'static str,
    },
}

impl WindowsMapping {
    /// The contract `kind` spelling.
    pub const fn kind(&self) -> &'static str {
        match self {
            WindowsMapping::ConsoleEvent { .. } => "console_event",
            WindowsMapping::TerminateProcess { .. } => "terminate_process",
        }
    }
}

/// Overridable double-tap defaults for a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DoubleTapDefaults {
    /// Window for the second signal, in seconds.
    pub window_seconds: u32,
    /// Exit code used on a forced exit.
    pub exit_code: i32,
    /// Always `true`: applications may override these defaults.
    pub overridable: bool,
}

/// A signal record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signal {
    /// Permanent lowercase identifier (`term`).
    pub id: &'static str,
    /// Canonical POSIX name (`SIGTERM`).
    pub name: &'static str,
    /// Deliberate aliases, sorted (`TERM`).
    pub aliases: &'static [&'static str],
    /// Human description.
    pub description: &'static str,
    /// Delivery capabilities.
    pub capabilities: SignalCapabilities,
    /// Native numbers per Unix platform.
    pub platform_numbers: UnixTriple<i32>,
    /// Support per platform.
    pub platform_support: PlatformSupport,
    /// Windows mapping, if any.
    pub windows_mapping: Option<WindowsMapping>,
    /// `128 + N` shell presentation per Unix platform (lossy projection).
    pub shell_presentation_exit_codes: UnixTriple<i32>,
    /// Double-tap defaults, if the signal has them.
    pub double_tap_defaults: Option<DoubleTapDefaults>,
}

impl Signal {
    /// The native signal number on `platform`.
    ///
    /// Returns `None` on Windows (no POSIX numbers) and where the platform
    /// does not support the signal.
    pub const fn number(&self, platform: Platform) -> Option<i32> {
        let support = match platform {
            Platform::Linux => self.platform_support.linux,
            Platform::Darwin => self.platform_support.darwin,
            Platform::FreeBsd => self.platform_support.freebsd,
            Platform::Windows => return None,
        };
        match support {
            UnixSupport::Native => self.platform_numbers.get(platform),
            UnixSupport::Unsupported => None,
        }
    }
}

/// A Windows console control event named by the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WindowsConsoleEvent {
    /// Event name.
    pub name: &'static str,
    /// Event code.
    pub code: u32,
}

/// An exit-code category with its inclusive code range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExitCategory {
    /// Category identifier.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Description.
    pub description: &'static str,
    /// Inclusive lower bound.
    pub min: i32,
    /// Inclusive upper bound.
    pub max: i32,
}

/// A Fulmen exit-code profile row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExitCode {
    /// Numeric code.
    pub code: i32,
    /// Permanent name (`EXIT_SIGNAL_TERM`).
    pub name: &'static str,
    /// Category identifier.
    pub category: &'static str,
    /// Deliberate aliases, sorted.
    pub aliases: &'static [&'static str],
    /// Description.
    pub description: &'static str,
    /// Signal reference for signal-derived codes.
    pub signal_id: Option<&'static str>,
    /// The code sits outside its category range by explicit exception.
    pub range_exception: bool,
}

/// A signal's shell presentation codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShellProjection {
    /// Signal identifier.
    pub signal_id: &'static str,
    /// Signal name.
    pub signal_name: &'static str,
    /// Matching exit-code profile name.
    pub exit_code_name: &'static str,
    /// `128 + N` per Unix platform.
    pub codes: UnixTriple<i32>,
}

/// The `128 + N` shell presentation convention. It is a lossy projection: an
/// observed exit code of 143 does not prove SIGTERM termination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShellPresentation {
    /// Offset (128).
    pub offset: i32,
    /// Always `true`.
    pub lossy: bool,
    /// `presentation_projection_only`.
    pub semantics: &'static str,
    /// Description.
    pub description: &'static str,
    /// One projection per signal, by signal id ascending.
    pub signal_projections: &'static [ShellProjection],
}

/// Mapping quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappingQuality {
    /// Same meaning.
    Exact,
    /// Closest available meaning.
    Partial,
}

impl MappingQuality {
    /// The contract spelling (`exact` / `partial`).
    pub const fn as_str(self) -> &'static str {
        match self {
            MappingQuality::Exact => "exact",
            MappingQuality::Partial => "partial",
        }
    }
}

/// The target of a directional profile mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MappedCode {
    /// Target code.
    pub code: i32,
    /// Target name.
    pub name: &'static str,
    /// Mapping quality.
    pub quality: MappingQuality,
    /// Whether the reverse direction maps back to the source.
    pub invertible: bool,
}

/// A note recording how a legacy implementation differed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompatibilityNote {
    /// Implementation name.
    pub implementation: &'static str,
    /// What it did.
    pub legacy_behavior: &'static str,
    /// How the catalog resolved it.
    pub disposition: &'static str,
}

/// A BSD `sysexits.h` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BsdCode {
    /// Numeric code.
    pub code: i32,
    /// Name (`EX_USAGE`).
    pub name: &'static str,
    /// Description.
    pub description: &'static str,
}

/// A BSD-to-Fulmen mapping row. `target == None` means explicitly unmapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BsdToFulmen {
    /// Source BSD code.
    pub bsd_code: i32,
    /// Source BSD name.
    pub bsd_name: &'static str,
    /// Fulmen target, or `None` when unmapped.
    pub target: Option<MappedCode>,
    /// Notes.
    pub notes: &'static str,
    /// Legacy divergences.
    pub compatibility_notes: &'static [CompatibilityNote],
}

/// A Fulmen-to-BSD mapping row. `target == None` means explicitly unmapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FulmenToBsd {
    /// Source Fulmen code.
    pub fulmen_code: i32,
    /// Source Fulmen name.
    pub fulmen_name: &'static str,
    /// BSD target, or `None` when unmapped.
    pub target: Option<MappedCode>,
    /// Notes.
    pub notes: &'static str,
    /// Legacy divergences.
    pub compatibility_notes: &'static [CompatibilityNote],
}

/// A code where both profiles assign a name. A shared number does not imply
/// a shared meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NumericCoincidence {
    /// Shared numeric code.
    pub code: i32,
    /// Fulmen name.
    pub fulmen_name: &'static str,
    /// BSD name.
    pub bsd_name: &'static str,
    /// Whether the two names mean the same thing.
    pub equivalent: bool,
    /// Notes.
    pub notes: &'static str,
}

/// The BSD `sysexits.h` profile and its directional mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BsdSysexits {
    /// `bsd-sysexits`.
    pub profile_id: &'static str,
    /// Description.
    pub description: &'static str,
    /// BSD codes, ascending.
    pub codes: &'static [BsdCode],
    /// BSD-to-Fulmen rows, by BSD code ascending.
    pub bsd_to_fulmen: &'static [BsdToFulmen],
    /// Fulmen-to-BSD rows, by Fulmen code ascending.
    pub fulmen_to_bsd: &'static [FulmenToBsd],
    /// Shared-number rows, ascending.
    pub numeric_coincidences: &'static [NumericCoincidence],
}

/// Catalog lookup errors. [`CatalogError::code`] returns the contract error
/// spelling used by the conformance vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogError {
    /// No signal matches the name.
    UnknownSignal,
    /// No signal has this number on the platform.
    UnknownSignalNumber,
    /// The platform has no POSIX signal numbers (Windows).
    UnsupportedPlatformNumbering,
    /// The platform spelling is not in the catalog.
    UnknownPlatform,
    /// No exit code matches.
    UnknownExitCode,
}

impl CatalogError {
    /// The contract error spelling (`unknown_signal`, ...).
    pub const fn code(self) -> &'static str {
        match self {
            CatalogError::UnknownSignal => "unknown_signal",
            CatalogError::UnknownSignalNumber => "unknown_signal_number",
            CatalogError::UnsupportedPlatformNumbering => "unsupported_platform_numbering",
            CatalogError::UnknownPlatform => "unknown_platform",
            CatalogError::UnknownExitCode => "unknown_exit_code",
        }
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CatalogError::UnknownSignal => "unknown signal",
            CatalogError::UnknownSignalNumber => "unknown signal number for platform",
            CatalogError::UnsupportedPlatformNumbering => "platform has no POSIX signal numbers",
            CatalogError::UnknownPlatform => "unknown platform",
            CatalogError::UnknownExitCode => "unknown exit code",
        })
    }
}

impl core::error::Error for CatalogError {}
