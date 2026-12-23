// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package timeout

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"
	"testing"
)

func TestLinuxGroupSnapshotSkipsENOENTAndESRCHAndFailsClosedOnOtherErrors(t *testing.T) {
	fakeProc := t.TempDir()
	for _, entry := range []string{"17", "23", "29", "31", "33", "35", "self"} {
		if err := os.MkdirAll(filepath.Join(fakeProc, entry), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", entry, err)
		}
	}

	// Unrelated host processes exit with ENOENT (23), ESRCH after open (29), or
	// released -1/-1 pgrp/sid during release_task with state X (33) or stale R (35),
	// while group member 17 is live and 31 is a zombie in the same group.
	members, ok := linuxGroupSnapshotWith(fakeProc, 17, 17, func(statPath string) ([]byte, error) {
		pidDir := filepath.Base(filepath.Dir(statPath))
		switch pidDir {
		case "17":
			return []byte("17 (worker) S 1 17 17 0 0\n"), nil
		case "23":
			return nil, &os.PathError{Op: "open", Path: statPath, Err: syscall.ENOENT}
		case "29":
			return nil, &os.PathError{Op: "read", Path: statPath, Err: syscall.ESRCH}
		case "31":
			return []byte("31 (zombie) Z 17 17 17 0 0\n"), nil
		case "33":
			return []byte("33 (true) X 0 -1 -1 0 -1 4227084 41\n"), nil
		case "35":
			return []byte("35 (true) R 0 -1 -1 0 -1 4227084 41\n"), nil
		default:
			t.Fatalf("unexpected stat read for %s", pidDir)
			return nil, nil
		}
	})
	if !ok {
		t.Fatal("expected snapshot to succeed when vanished processes return ENOENT/ESRCH")
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	if !reflect.DeepEqual(members, []uint32{17}) {
		t.Fatalf("members = %v, want [17]", members)
	}

	// When the last group member also exits with ESRCH between open and read,
	// stabilizeCompletion must report "empty" rather than "unknown".
	completion := stabilizeCompletion(ObservationLinuxProcfsProcessGroup, func() ([]uint32, bool) {
		return linuxGroupSnapshotWith(fakeProc, 17, 17, func(statPath string) ([]byte, error) {
			pidDir := filepath.Base(filepath.Dir(statPath))
			switch pidDir {
			case "17", "29":
				return nil, &os.PathError{Op: "read", Path: statPath, Err: syscall.ESRCH}
			case "23":
				return nil, os.ErrNotExist
			case "31":
				return []byte("31 (zombie) Z 17 17 17 0 0\n"), nil
			case "33":
				return []byte("33 (true) X 0 -1 -1 0 -1 4227084 41\n"), nil
			case "35":
				return []byte("35 (true) R 0 -1 -1 0 -1 4227084 41\n"), nil
			default:
				t.Fatalf("unexpected stat read for %s", pidDir)
				return nil, nil
			}
		})
	})
	if completion.Status != "empty" {
		t.Fatalf("completion = %+v, want status=empty", completion)
	}

	// Permission and I/O errors still fail closed into unknown completion.
	for _, injected := range []error{
		&os.PathError{Op: "open", Path: "stat", Err: syscall.EACCES},
		&os.PathError{Op: "read", Path: "stat", Err: syscall.EIO},
	} {
		if got, ok := linuxGroupSnapshotWith(fakeProc, 17, 17, func(string) ([]byte, error) {
			return nil, injected
		}); ok || got != nil {
			t.Fatalf("expected fail-closed (nil, false) for %v, got (%v, %v)", injected, got, ok)
		}
	}
}
