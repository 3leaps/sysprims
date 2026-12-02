//! Windows command-line quoting, batch-file escaping (CVE-2024-24576), and
//! UTF-16 environment-block construction for creation-owned spawns.
//!
//! Kept platform-independent so unit tests execute on all hosts (macOS, Linux,
//! and Windows) without requiring a Windows runtime.

use std::collections::BTreeMap;

use sysprims_core::{SysprimsError, SysprimsResult};

/// Returns `true` if `path_utf16` has a `.bat` or `.cmd` extension after
/// stripping trailing ASCII spaces and dots (matching Windows path
/// normalization).
pub(crate) fn is_batch_file_utf16(path_utf16: &[u16]) -> bool {
    let mut end = path_utf16.len();
    while end > 0 && (path_utf16[end - 1] == b' ' as u16 || path_utf16[end - 1] == b'.' as u16) {
        end -= 1;
    }
    let trimmed = &path_utf16[..end];
    if trimmed.len() < 4 {
        return false;
    }
    let ext = &trimmed[trimmed.len() - 4..];
    ext[0] == b'.' as u16
        && ((eq_ascii_ci(ext[1], b'b') && eq_ascii_ci(ext[2], b'a') && eq_ascii_ci(ext[3], b't'))
            || (eq_ascii_ci(ext[1], b'c')
                && eq_ascii_ci(ext[2], b'm')
                && eq_ascii_ci(ext[3], b'd')))
}

#[inline]
fn eq_ascii_ci(unit: u16, lower_ascii: u8) -> bool {
    unit == lower_ascii as u16 || unit == (lower_ascii - b'a' + b'A') as u16
}

/// Append a single argument using standard Windows MSVCRT quoting rules
/// (matching Rust `std::process::Command`).
fn append_msvcrt_arg(out: &mut Vec<u16>, arg: &[u16], force_quote: bool) {
    let needs_quote = force_quote
        || arg.is_empty()
        || arg
            .iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);

    if !needs_quote {
        out.extend_from_slice(arg);
        return;
    }

    out.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &c in arg {
        if c == b'\\' as u16 {
            backslashes += 1;
        } else if c == b'"' as u16 {
            // Double all pending backslashes, then escape the quote.
            for _ in 0..(backslashes * 2 + 1) {
                out.push(b'\\' as u16);
            }
            out.push(b'"' as u16);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(b'\\' as u16);
            }
            backslashes = 0;
            out.push(c);
        }
    }
    // Double any trailing backslashes before the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push(b'\\' as u16);
    }
    out.push(b'"' as u16);
}

/// Build a NUL-terminated UTF-16 Windows command line for a regular executable
/// (matching Rust `std::process::Command`).
pub(crate) fn build_command_line_utf16(
    program: &[u16],
    args: &[Vec<u16>],
) -> SysprimsResult<Vec<u16>> {
    if program.is_empty() {
        return Err(SysprimsError::invalid_argument("program must not be empty"));
    }
    if program.contains(&0) {
        return Err(SysprimsError::invalid_argument(
            "program must not contain interior NUL",
        ));
    }
    let mut cmd = Vec::new();
    // Quote argv[0] when needed (never escapes quotes inside argv[0] differently
    // from MSVCRT; reject interior quotes in program path if invalid on Windows).
    append_msvcrt_arg(&mut cmd, program, false);
    for arg in args {
        if arg.contains(&0) {
            return Err(SysprimsError::invalid_argument(
                "argument must not contain interior NUL",
            ));
        }
        cmd.push(b' ' as u16);
        append_msvcrt_arg(&mut cmd, arg, false);
    }
    cmd.push(0);
    Ok(cmd)
}

/// Build a NUL-terminated UTF-16 `cmd.exe` command line for `.bat`/`.cmd`
/// scripts with CVE-2024-24576 escaping.
///
/// - Rejects script paths containing `%`, `"`, `\r`, `\n`, `\0`, or `cmd.exe`
///   metacharacters (`&`, `|`, `<`, `>`, `(`, `)`, `^`, `!`).
/// - Rejects arguments containing `\r`, `\n`, or `\0`.
/// - Wraps every argument in balanced double quotes, escaping literal `"` as
///   `""` (maintaining even quote parity across arguments) and `%` as
///   `%%cd:~,%` (preventing `%VAR%` environment expansion under `/e:ON /v:OFF`).
pub(crate) fn build_bat_command_line_utf16(
    cmd_exe: &[u16],
    script: &[u16],
    args: &[Vec<u16>],
) -> SysprimsResult<Vec<u16>> {
    if script.is_empty() || script.contains(&0) {
        return Err(SysprimsError::invalid_argument(
            "batch script path must be non-empty and contain no NUL",
        ));
    }
    if script.iter().any(|&c| {
        c == b'\r' as u16
            || c == b'\n' as u16
            || c == b'"' as u16
            || c == b'%' as u16
            || is_cmd_meta(c)
    }) {
        return Err(SysprimsError::invalid_argument(
            "batch script path contains characters that cannot be safely passed to cmd.exe",
        ));
    }

    let mut cmd = Vec::new();
    append_msvcrt_arg(&mut cmd, cmd_exe, false);
    // /e:ON /v:OFF /d /c matches Rust std's CVE-2024-24576 batch invocation.
    for unit in " /e:ON /v:OFF /d /c \"".encode_utf16() {
        cmd.push(unit);
    }
    // Script path is validated free of quotes and cmd metacharacters.
    cmd.push(b'"' as u16);
    cmd.extend_from_slice(script);
    cmd.push(b'"' as u16);

    for arg in args {
        if arg.contains(&0) {
            return Err(SysprimsError::invalid_argument(
                "argument must not contain interior NUL",
            ));
        }
        if arg.iter().any(|&c| c == b'\r' as u16 || c == b'\n' as u16) {
            return Err(SysprimsError::invalid_argument(
                "batch script argument contains newline or carriage return (rejected for cmd.exe safety)",
            ));
        }
        cmd.push(b' ' as u16);
        // Every argument is enclosed in balanced double quotes.
        // - Backslash runs before `"` or the closing `"` are doubled so
        //   downstream MSVCRT executables invoked via `%*` preserve trailing
        //   backslashes and embedded quotes.
        // - Literal `"` is doubled (`""`) so cmd.exe quote parity stays even
        //   across all arguments.
        // - `%` is replaced with `%%cd:~,%` so cmd.exe /e:ON /v:OFF cannot
        //   expand `%VAR%` environment variables.
        cmd.push(b'"' as u16);
        let mut backslashes = 0usize;
        for &c in arg {
            if c == b'\\' as u16 {
                backslashes += 1;
            } else if c == b'"' as u16 {
                for _ in 0..(backslashes * 2) {
                    cmd.push(b'\\' as u16);
                }
                backslashes = 0;
                cmd.push(b'"' as u16);
                cmd.push(b'"' as u16);
            } else if c == b'%' as u16 {
                for _ in 0..backslashes {
                    cmd.push(b'\\' as u16);
                }
                backslashes = 0;
                for unit in "%%cd:~,%".encode_utf16() {
                    cmd.push(unit);
                }
            } else {
                for _ in 0..backslashes {
                    cmd.push(b'\\' as u16);
                }
                backslashes = 0;
                cmd.push(c);
            }
        }
        for _ in 0..(backslashes * 2) {
            cmd.push(b'\\' as u16);
        }
        cmd.push(b'"' as u16);
    }

    cmd.push(b'"' as u16);
    cmd.push(0);
    Ok(cmd)
}

#[inline]
fn is_cmd_meta(c: u16) -> bool {
    matches!(
        c as u8,
        b'(' | b')' | b'%' | b'!' | b'^' | b'"' | b'<' | b'>' | b'&' | b'|'
    ) && c <= 0x7f
}

/// Case-insensitive UTF-16 key for Windows environment variable merging & sorting.
///
/// Uses Unicode uppercase folding (decoding valid UTF-16 scalar values via
/// `char::decode_utf16` and preserving unpaired surrogates verbatim) so
/// non-ASCII variable names (e.g. `ÄUTH_TOKEN` / `äuth_token`) merge and sort
/// case-insensitively.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct WinEnvKey(Vec<u16>);

impl WinEnvKey {
    fn from_utf16(units: &[u16]) -> Self {
        let mut folded = Vec::with_capacity(units.len());
        let mut buf = [0u16; 2];
        for decoded in char::decode_utf16(units.iter().copied()) {
            match decoded {
                Ok(ch) => {
                    for upper in ch.to_uppercase() {
                        folded.extend_from_slice(upper.encode_utf16(&mut buf));
                    }
                }
                Err(unpaired) => folded.push(unpaired.unpaired_surrogate()),
            }
        }
        Self(folded)
    }
}

/// Build a sorted, double-NUL-terminated UTF-16 Windows environment block.
///
/// Overrides merge case-insensitively on top of `base` (preserving the
/// override's key casing). Rejects empty keys, keys containing `=`, or any NUL.
pub(crate) fn build_env_block_utf16(
    base: Vec<(Vec<u16>, Vec<u16>)>,
    overrides: &[(Vec<u16>, Vec<u16>)],
) -> SysprimsResult<Vec<u16>> {
    let mut merged: BTreeMap<WinEnvKey, (Vec<u16>, Vec<u16>)> = BTreeMap::new();
    for (k, v) in base {
        if k.is_empty() || k.contains(&0) || v.contains(&0) {
            continue;
        }
        // Windows special per-drive variables start with '=' (e.g. "=C:");
        // preserve them from parent env if present.
        merged.insert(WinEnvKey::from_utf16(&k), (k, v));
    }
    for (k, v) in overrides {
        if k.is_empty() {
            return Err(SysprimsError::invalid_argument(
                "environment variable name must not be empty",
            ));
        }
        if k.contains(&(b'=' as u16)) {
            return Err(SysprimsError::invalid_argument(
                "environment variable name must not contain '='",
            ));
        }
        if k.contains(&0) || v.contains(&0) {
            return Err(SysprimsError::invalid_argument(
                "environment variable name and value must not contain NUL",
            ));
        }
        merged.insert(WinEnvKey::from_utf16(k), (k.clone(), v.clone()));
    }

    let mut block = Vec::new();
    for (_, (k, v)) in merged {
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16s(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn from_u16z(units: &[u16]) -> String {
        assert_eq!(units.last(), Some(&0));
        String::from_utf16(&units[..units.len() - 1]).expect("valid utf-16")
    }

    #[test]
    fn detects_bat_and_cmd_with_trailing_dots_and_spaces() {
        assert!(is_batch_file_utf16(&u16s("script.bat")));
        assert!(is_batch_file_utf16(&u16s("C:\\dir\\RUN.CMD")));
        assert!(is_batch_file_utf16(&u16s("script.bat. .")));
        assert!(!is_batch_file_utf16(&u16s("cmd.exe")));
        assert!(!is_batch_file_utf16(&u16s("bat")));
    }

    #[test]
    fn msvcrt_command_line_quotes_spaces_backslashes_and_quotes() {
        let cmd = build_command_line_utf16(
            &u16s("C:\\Program Files\\app.exe"),
            &[
                u16s("plain"),
                u16s("two words"),
                u16s(""),
                u16s("a\\b\\"),
                u16s("say \"hi\""),
                u16s("trail\\"),
            ],
        )
        .unwrap();
        assert_eq!(
            from_u16z(&cmd),
            "\"C:\\Program Files\\app.exe\" plain \"two words\" \"\" a\\b\\ \"say \\\"hi\\\"\" trail\\"
        );

        let spaced_trail =
            build_command_line_utf16(&u16s("cmd.exe"), &[u16s("/C"), u16s("dir C:\\a b\\")])
                .unwrap();
        assert_eq!(from_u16z(&spaced_trail), "cmd.exe /C \"dir C:\\a b\\\\\"");
    }

    #[test]
    fn bat_command_line_rejects_newlines_expandable_paths_and_neutralizes_injection() {
        // Rejects newlines in arguments
        let err = build_bat_command_line_utf16(
            &u16s("C:\\Windows\\System32\\cmd.exe"),
            &u16s("C:\\work\\run.cmd"),
            &[u16s("bad\narg")],
        )
        .unwrap_err();
        assert!(matches!(err, SysprimsError::InvalidArgument { .. }));

        // Rejects expandable or metacharacter script paths
        for bad_script in ["C:\\work\\%TEMP%\\run.cmd", "C:\\work\\a&b.cmd"] {
            let err = build_bat_command_line_utf16(
                &u16s("C:\\Windows\\System32\\cmd.exe"),
                &u16s(bad_script),
                &[],
            )
            .unwrap_err();
            assert!(matches!(err, SysprimsError::InvalidArgument { .. }));
        }

        // Neutralizes %SECRET% expansion, cross-argument quote breakout, and
        // doubles backslashes before internal/closing quotes.
        let cmd = build_bat_command_line_utf16(
            &u16s("C:\\Windows\\System32\\cmd.exe"),
            &u16s("C:\\work\\run.cmd"),
            &[
                u16s("\""),
                u16s("& echo INJECTED & rem "),
                u16s("%SECRET%"),
                u16s("C:\\work\\"),
                u16s("a\\\"b"),
            ],
        )
        .unwrap();
        let rendered = from_u16z(&cmd);
        assert_eq!(
            rendered,
            "C:\\Windows\\System32\\cmd.exe /e:ON /v:OFF /d /c \"\"C:\\work\\run.cmd\" \"\"\"\" \"& echo INJECTED & rem \" \"%%cd:~,%SECRET%%cd:~,%\" \"C:\\work\\\\\" \"a\\\\\"\"b\"\""
        );
    }

    #[test]
    fn env_block_merges_case_insensitively_and_rejects_invalid_names() {
        let block = build_env_block_utf16(
            vec![
                (u16s("PATH"), u16s("C:\\old")),
                (u16s("KEEP"), u16s("1")),
                (u16s("ÄUTH_TOKEN"), u16s("secret")),
            ],
            &[
                (u16s("path"), u16s("C:\\new")),
                (u16s("AAA"), u16s("2")),
                (u16s("äuth_token"), u16s("redacted")),
            ],
        )
        .unwrap();
        // Double NUL terminated
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
        let entries: Vec<String> = block[..block.len() - 2]
            .split(|&c| c == 0)
            .map(|s| String::from_utf16(s).unwrap())
            .collect();
        assert_eq!(
            entries,
            vec!["AAA=2", "KEEP=1", "path=C:\\new", "äuth_token=redacted"]
        );

        assert!(build_env_block_utf16(vec![], &[(u16s("A=B"), u16s("1"))]).is_err());
        assert!(build_env_block_utf16(vec![], &[(u16s(""), u16s("1"))]).is_err());
    }
}
