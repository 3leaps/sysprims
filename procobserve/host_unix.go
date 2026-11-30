// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package procobserve

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func readBoundedRegularFile(path string, maxBytes int) fileReadOutcome {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
			return fileReadOutcome{kind: "not-present"}
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
			return fileReadOutcome{kind: "inaccessible"}
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EISDIR), errors.Is(err, unix.ENXIO):
			return fileReadOutcome{kind: "symlink-or-non-regular"}
		default:
			return fileReadOutcome{kind: "error", err: "open-failed"}
		}
	}
	f := os.NewFile(uintptr(fd), path)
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
