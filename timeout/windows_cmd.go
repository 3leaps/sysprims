// SPDX-License-Identifier: MIT OR Apache-2.0

// Windows command-line quoting, batch-file escaping (CVE-2024-24576), and
// UTF-16 environment-block construction for creation-owned spawns.
//
// Kept platform-independent so unit tests execute on all hosts (macOS, Linux,
// and Windows) without requiring a Windows runtime.

package timeout

import (
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/3leaps/sysprims/syserror"
)

func encodeUTF16(s string) []uint16 {
	return utf16.Encode([]rune(s))
}

func eqASCIICI(unit uint16, lowerASCII byte) bool {
	return unit == uint16(lowerASCII) || unit == uint16(lowerASCII-'a'+'A')
}

// isBatchFileUTF16 returns true if pathUTF16 has a .bat or .cmd extension
// after stripping trailing ASCII spaces and dots (matching Windows path
// normalization).
func isBatchFileUTF16(pathUTF16 []uint16) bool {
	end := len(pathUTF16)
	for end > 0 && (pathUTF16[end-1] == ' ' || pathUTF16[end-1] == '.') {
		end--
	}
	trimmed := pathUTF16[:end]
	if len(trimmed) < 4 {
		return false
	}
	ext := trimmed[len(trimmed)-4:]
	return ext[0] == '.' &&
		((eqASCIICI(ext[1], 'b') && eqASCIICI(ext[2], 'a') && eqASCIICI(ext[3], 't')) ||
			(eqASCIICI(ext[1], 'c') && eqASCIICI(ext[2], 'm') && eqASCIICI(ext[3], 'd')))
}

func appendMSVCRTArg(out *[]uint16, arg []uint16, forceQuote bool) {
	needsQuote := forceQuote || len(arg) == 0
	if !needsQuote {
		for _, c := range arg {
			if c == ' ' || c == '\t' || c == '"' {
				needsQuote = true
				break
			}
		}
	}
	if !needsQuote {
		*out = append(*out, arg...)
		return
	}

	*out = append(*out, '"')
	backslashes := 0
	for _, c := range arg {
		switch c {
		case '\\':
			backslashes++
		case '"':
			for i := 0; i < backslashes*2+1; i++ {
				*out = append(*out, '\\')
			}
			*out = append(*out, '"')
			backslashes = 0
		default:
			for i := 0; i < backslashes; i++ {
				*out = append(*out, '\\')
			}
			backslashes = 0
			*out = append(*out, c)
		}
	}
	for i := 0; i < backslashes*2; i++ {
		*out = append(*out, '\\')
	}
	*out = append(*out, '"')
}

// buildWindowsCommandLineUTF16 builds a NUL-terminated UTF-16 Windows command
// line for a regular executable using standard MSVCRT quoting rules.
func buildWindowsCommandLineUTF16(program []uint16, args [][]uint16) ([]uint16, error) {
	if len(program) == 0 {
		return nil, syserror.InvalidArgument("program must not be empty")
	}
	if slices.Contains(program, 0) {
		return nil, syserror.InvalidArgument("program must not contain interior NUL")
	}
	var cmd []uint16
	appendMSVCRTArg(&cmd, program, false)
	for _, arg := range args {
		if slices.Contains(arg, 0) {
			return nil, syserror.InvalidArgument("argument must not contain interior NUL")
		}
		cmd = append(cmd, ' ')
		appendMSVCRTArg(&cmd, arg, false)
	}
	cmd = append(cmd, 0)
	return cmd, nil
}

func isCmdMetaUTF16(c uint16) bool {
	if c > 0x7f {
		return false
	}
	switch byte(c) {
	case '(', ')', '%', '!', '^', '"', '<', '>', '&', '|':
		return true
	default:
		return false
	}
}

// buildWindowsBatCommandLineUTF16 builds a NUL-terminated UTF-16 cmd.exe
// command line for .bat/.cmd scripts with CVE-2024-24576 escaping.
func buildWindowsBatCommandLineUTF16(cmdExe, script []uint16, args [][]uint16) ([]uint16, error) {
	if len(script) == 0 || slices.Contains(script, 0) {
		return nil, syserror.InvalidArgument("batch script path must be non-empty and contain no NUL")
	}
	for _, c := range script {
		if c == '\r' || c == '\n' || c == '"' || c == '%' || isCmdMetaUTF16(c) {
			return nil, syserror.InvalidArgument("batch script path contains characters that cannot be safely passed to cmd.exe")
		}
	}

	var cmd []uint16
	appendMSVCRTArg(&cmd, cmdExe, false)
	cmd = append(cmd, encodeUTF16(` /e:ON /v:OFF /d /c "`)...)
	cmd = append(cmd, '"')
	cmd = append(cmd, script...)
	cmd = append(cmd, '"')

	percentEscape := encodeUTF16("%%cd:~,%")
	for _, arg := range args {
		if slices.Contains(arg, 0) {
			return nil, syserror.InvalidArgument("argument must not contain interior NUL")
		}
		for _, c := range arg {
			if c == '\r' || c == '\n' {
				return nil, syserror.InvalidArgument("batch script argument contains newline or carriage return (rejected for cmd.exe safety)")
			}
		}
		cmd = append(cmd, ' ', '"')
		backslashes := 0
		for _, c := range arg {
			switch c {
			case '\\':
				backslashes++
			case '"':
				for i := 0; i < backslashes*2; i++ {
					cmd = append(cmd, '\\')
				}
				backslashes = 0
				cmd = append(cmd, '"', '"')
			case '%':
				for i := 0; i < backslashes; i++ {
					cmd = append(cmd, '\\')
				}
				backslashes = 0
				cmd = append(cmd, percentEscape...)
			default:
				for i := 0; i < backslashes; i++ {
					cmd = append(cmd, '\\')
				}
				backslashes = 0
				cmd = append(cmd, c)
			}
		}
		for i := 0; i < backslashes*2; i++ {
			cmd = append(cmd, '\\')
		}
		cmd = append(cmd, '"')
	}

	cmd = append(cmd, '"', 0)
	return cmd, nil
}

type winEnvEntry struct {
	folded []uint16
	key    []uint16
	val    []uint16
}

func foldWinEnvKeyUTF16(key string) []uint16 {
	return utf16.Encode([]rune(strings.ToUpper(key)))
}

func compareUTF16(a, b []uint16) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// buildWindowsEnvBlockUTF16 builds a sorted, double-NUL-terminated UTF-16
// Windows environment block and returns the canonical effective PATH value from
// that exact same merged environment. Overrides merge case-insensitively (using
// Unicode uppercase folding) on top of base, preserving the override's key
// casing.
func buildWindowsEnvBlockUTF16(base [][2]string, overrides map[string]string) ([]uint16, string, error) {
	type mergedEntry struct {
		entry  winEnvEntry
		rawVal string
	}
	merged := make(map[string]mergedEntry, len(base)+len(overrides))

	for _, kv := range base {
		k, v := kv[0], kv[1]
		if k == "" || indexByteZero(k) || indexByteZero(v) {
			continue
		}
		foldedStr := strings.ToUpper(k)
		merged[foldedStr] = mergedEntry{
			entry: winEnvEntry{
				folded: foldWinEnvKeyUTF16(k),
				key:    encodeUTF16(k),
				val:    encodeUTF16(v),
			},
			rawVal: v,
		}
	}

	// Deterministic iteration over overrides for identical folded keys.
	overrideKeys := make([]string, 0, len(overrides))
	for k := range overrides {
		overrideKeys = append(overrideKeys, k)
	}
	sort.Strings(overrideKeys)

	for _, k := range overrideKeys {
		v := overrides[k]
		if k == "" {
			return nil, "", syserror.InvalidArgument("environment variable name must not be empty")
		}
		if strings.ContainsRune(k, '=') {
			return nil, "", syserror.InvalidArgument("environment variable name must not contain '='")
		}
		if indexByteZero(k) || indexByteZero(v) {
			return nil, "", syserror.InvalidArgument("environment variable name and value must not contain NUL")
		}
		foldedStr := strings.ToUpper(k)
		merged[foldedStr] = mergedEntry{
			entry: winEnvEntry{
				folded: foldWinEnvKeyUTF16(k),
				key:    encodeUTF16(k),
				val:    encodeUTF16(v),
			},
			rawVal: v,
		}
	}

	effectivePath := ""
	if pathEntry, ok := merged["PATH"]; ok {
		effectivePath = pathEntry.rawVal
	}

	entries := make([]winEnvEntry, 0, len(merged))
	for _, m := range merged {
		entries = append(entries, m.entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		return compareUTF16(entries[i].folded, entries[j].folded) < 0
	})

	var block []uint16
	for _, e := range entries {
		block = append(block, e.key...)
		block = append(block, '=')
		block = append(block, e.val...)
		block = append(block, 0)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	block = append(block, 0)
	return block, effectivePath, nil
}
