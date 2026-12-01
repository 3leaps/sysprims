// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package procobserve

import (
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf8"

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
	if strings.IndexByte(root, 0) >= 0 {
		return fileReadOutcome{kind: "error", err: "invalid-path"}
	}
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
		nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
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
	const maxSymlinkHops = 8

	if strings.IndexByte(root, 0) >= 0 {
		return fileReadOutcome{kind: "error", err: "invalid-path"}
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	stack := []int{rootFD}
	defer func() {
		for _, fd := range stack {
			_ = unix.Close(fd)
		}
	}()

	var queue []string
	for _, s := range strings.Split(relDir, "/") {
		if s != "" {
			queue = append(queue, s)
		}
	}
	hops := 0

	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			if len(stack) <= 1 {
				return fileReadOutcome{kind: "symlink-or-non-regular"}
			}
			_ = unix.Close(stack[len(stack)-1])
			stack = stack[:len(stack)-1]
			continue
		}

		curFD := stack[len(stack)-1]
		nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				hops++
				if hops > maxSymlinkHops {
					return fileReadOutcome{kind: "symlink-or-non-regular"}
				}
				buf := make([]byte, 4096)
				n, rErr := unix.Readlinkat(curFD, comp, buf)
				if rErr != nil || n <= 0 || n >= len(buf) || !utf8.Valid(buf[:n]) {
					return fileReadOutcome{kind: "symlink-or-non-regular"}
				}
				target := string(buf[:n])
				if strings.IndexByte(target, 0) >= 0 {
					return fileReadOutcome{kind: "symlink-or-non-regular"}
				}
				if strings.HasPrefix(target, "/") {
					for i := 1; i < len(stack); i++ {
						_ = unix.Close(stack[i])
					}
					stack = stack[:1]
				}
				var prefix []string
				for _, s := range strings.Split(target, "/") {
					if s != "" {
						prefix = append(prefix, s)
					}
				}
				queue = append(prefix, queue...)
				continue
			}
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
		stack = append(stack, nextFD)
	}

	dirFD := stack[len(stack)-1]
	fd, err := unix.Openat(dirFD, filename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixOpenErr(err)
	}
	return readOpenRegularFD(fd, filename, maxBytes)
}
