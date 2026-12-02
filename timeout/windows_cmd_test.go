// SPDX-License-Identifier: MIT OR Apache-2.0

package timeout

import (
	"slices"
	"testing"
	"unicode/utf16"

	"github.com/3leaps/sysprims/syserror"
)

func decodeUTF16Z(t *testing.T, units []uint16) string {
	t.Helper()
	if len(units) == 0 || units[len(units)-1] != 0 {
		t.Fatalf("expected NUL-terminated UTF-16 slice, got %v", units)
	}
	return string(utf16.Decode(units[:len(units)-1]))
}

func TestWindowsIsBatchFileUTF16(t *testing.T) {
	if !isBatchFileUTF16(encodeUTF16("script.bat")) {
		t.Fatal("expected script.bat to be detected as batch file")
	}
	if !isBatchFileUTF16(encodeUTF16(`C:\dir\RUN.CMD`)) {
		t.Fatal("expected RUN.CMD to be detected as batch file")
	}
	if !isBatchFileUTF16(encodeUTF16("script.bat. .")) {
		t.Fatal("expected trailing dots/spaces to normalize to .bat")
	}
	if isBatchFileUTF16(encodeUTF16("cmd.exe")) {
		t.Fatal("cmd.exe must not be detected as batch file")
	}
	if isBatchFileUTF16(encodeUTF16("bat")) {
		t.Fatal("bare 'bat' must not be detected as batch file")
	}
}

func TestWindowsMSVCRTCommandLine(t *testing.T) {
	cmd, err := buildWindowsCommandLineUTF16(
		encodeUTF16(`C:\Program Files\app.exe`),
		[][]uint16{
			encodeUTF16("plain"),
			encodeUTF16("two words"),
			encodeUTF16(""),
			encodeUTF16(`a\b\`),
			encodeUTF16(`say "hi"`),
			encodeUTF16(`trail\`),
		},
	)
	if err != nil {
		t.Fatalf("buildWindowsCommandLineUTF16 failed: %v", err)
	}
	want := `"C:\Program Files\app.exe" plain "two words" "" a\b\ "say \"hi\"" trail\`
	if got := decodeUTF16Z(t, cmd); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}

	spacedTrail, err := buildWindowsCommandLineUTF16(
		encodeUTF16("cmd.exe"),
		[][]uint16{encodeUTF16("/C"), encodeUTF16(`dir C:\a b\`)},
	)
	if err != nil {
		t.Fatalf("spacedTrail failed: %v", err)
	}
	if got := decodeUTF16Z(t, spacedTrail); got != `cmd.exe /C "dir C:\a b\\"` {
		t.Fatalf("got %q", got)
	}
}

func TestWindowsBatCommandLineCVE202424576(t *testing.T) {
	if _, err := buildWindowsBatCommandLineUTF16(
		encodeUTF16(`C:\Windows\System32\cmd.exe`),
		encodeUTF16(`C:\work\run.cmd`),
		[][]uint16{encodeUTF16("bad\narg")},
	); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for newline arg, got %v", err)
	}

	for _, badScript := range []string{`C:\work\%TEMP%\run.cmd`, `C:\work\a&b.cmd`} {
		if _, err := buildWindowsBatCommandLineUTF16(
			encodeUTF16(`C:\Windows\System32\cmd.exe`),
			encodeUTF16(badScript),
			nil,
		); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for script %q, got %v", badScript, err)
		}
	}

	cmd, err := buildWindowsBatCommandLineUTF16(
		encodeUTF16(`C:\Windows\System32\cmd.exe`),
		encodeUTF16(`C:\work\run.cmd`),
		[][]uint16{
			encodeUTF16(`"`),
			encodeUTF16(`& echo INJECTED & rem `),
			encodeUTF16(`%SECRET%`),
			encodeUTF16(`C:\work\`),
			encodeUTF16(`a\"b`),
		},
	)
	if err != nil {
		t.Fatalf("buildWindowsBatCommandLineUTF16 failed: %v", err)
	}
	want := `C:\Windows\System32\cmd.exe /e:ON /v:OFF /d /c ""C:\work\run.cmd" """" "& echo INJECTED & rem " "%%cd:~,%SECRET%%cd:~,%" "C:\work\\" "a\\""b""`
	if got := decodeUTF16Z(t, cmd); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestWindowsEnvBlockUTF16(t *testing.T) {
	block, effectivePath, err := buildWindowsEnvBlockUTF16(
		[][2]string{
			{"PATH", `C:\old`},
			{"KEEP", "1"},
			{"ÄUTH_TOKEN", "secret"},
		},
		map[string]string{
			"path":       `C:\new`,
			"AAA":        "2",
			"äuth_token": "redacted",
		},
	)
	if err != nil {
		t.Fatalf("buildWindowsEnvBlockUTF16 failed: %v", err)
	}
	if effectivePath != `C:\new` {
		t.Fatalf("effectivePath = %q, want %q", effectivePath, `C:\new`)
	}
	if len(block) < 2 || block[len(block)-1] != 0 || block[len(block)-2] != 0 {
		t.Fatalf("expected double-NUL-terminated env block")
	}

	var entries []string
	start := 0
	for i, c := range block[:len(block)-1] {
		if c == 0 {
			entries = append(entries, string(utf16.Decode(block[start:i])))
			start = i + 1
		}
	}
	want := []string{"AAA=2", "KEEP=1", `path=C:\new`, "äuth_token=redacted"}
	if !slices.Equal(entries, want) {
		t.Fatalf("entries = %v, want %v", entries, want)
	}

	// Conflicting PATH spellings must deterministically agree with the emitted env block.
	for i := 0; i < 50; i++ {
		_, gotPath, pErr := buildWindowsEnvBlockUTF16(
			[][2]string{{"PATH", `C:\base`}},
			map[string]string{
				"PATH": `C:\untrusted`,
				"path": `C:\trusted`,
			},
		)
		if pErr != nil {
			t.Fatalf("iter %d failed: %v", i, pErr)
		}
		if gotPath != `C:\trusted` {
			t.Fatalf("iter %d effectivePath = %q, want %q", i, gotPath, `C:\trusted`)
		}
	}

	if _, _, err := buildWindowsEnvBlockUTF16(nil, map[string]string{"A=B": "1"}); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for '=' in key, got %v", err)
	}
	if _, _, err := buildWindowsEnvBlockUTF16(nil, map[string]string{"": "1"}); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty key, got %v", err)
	}
}
