// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package procobserve

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func mapUnixOpenErr(err error) fileReadOutcome {
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, os.ErrNotExist):
		return fileReadOutcome{kind: "not-present"}
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, os.ErrPermission):
		return fileReadOutcome{kind: "inaccessible"}
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EISDIR), errors.Is(err, unix.ENXIO):
		return fileReadOutcome{kind: "symlink-or-non-regular"}
	default:
		return fileReadOutcome{kind: "error", err: "open-failed"}
	}
}

func readOpenRegularFD(fd int, name string, maxBytes int) fileReadOutcome {
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fileReadOutcome{kind: "error", err: "fstat-failed"}
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return fileReadOutcome{kind: "symlink-or-non-regular"}
	}

	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes+1)))
	if err != nil {
		return fileReadOutcome{kind: "error", err: "read-failed"}
	}
	if len(data) > maxBytes {
		return fileReadOutcome{kind: "oversize"}
	}
	return fileReadOutcome{kind: "ok", bytes: data}
}

func readBoundedRegularFileStrictAncestors(root string, dirs []string, filename string, maxBytes int) fileReadOutcome {
	curFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for _, comp := range dirs {
		nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return mapUnixOpenErr(err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return fileReadOutcome{kind: "error", err: "fstat-failed"}
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return fileReadOutcome{kind: "symlink-or-non-regular"}
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}

	fd, err := unix.Openat(curFD, filename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	return readOpenRegularFD(fd, filename, maxBytes)
}

func readBoundedRegularFileConfinedDir(root, relDir, filename string, maxBytes int) fileReadOutcome {
	canonRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	canonRoot = filepath.Clean(canonRoot)

	targetDir := filepath.Join(root, relDir)
	canonDir, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	canonDir = filepath.Clean(canonDir)

	if canonDir != canonRoot && !strings.HasPrefix(canonDir, canonRoot+string(filepath.Separator)) && canonRoot != string(filepath.Separator) {
		return fileReadOutcome{kind: "symlink-or-non-regular"}
	}

	dirFD, err := unix.Open(canonDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	defer func() { _ = unix.Close(dirFD) }()

	fd, err := unix.Openat(dirFD, filename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	return readOpenRegularFD(fd, filename, maxBytes)
}
