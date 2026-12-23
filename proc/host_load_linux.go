// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package proc

import (
	"errors"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	maxHostLoadProcTextBytes  = 256 * 1024
	maxHostLoadSmallTextBytes = 64 * 1024
)

func mapLinuxHostSourceErr(err error) *rawHostSourceError {
	var errno unix.Errno
	var errnoInt int32
	if errors.As(err, &errno) {
		errnoInt = int32(errno) // #nosec G115 -- POSIX errno fits int32
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return &rawHostSourceError{kind: rawErrPermissionDenied, errno: errnoInt}
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ESRCH) {
		return &rawHostSourceError{kind: rawErrNotFound, errno: errnoInt}
	}
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) {
		return &rawHostSourceError{kind: rawErrUnsupported, errno: errnoInt}
	}
	return &rawHostSourceError{kind: rawErrOther, errno: errnoInt}
}

func readBoundedLinuxHostText(path string, maxBytes int) rawTextResult {
	var fd int
	var err error
	for {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err == nil {
			break
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return rawTextResult{err: mapLinuxHostSourceErr(err)}
	}
	defer func() { _ = unix.Close(fd) }()

	buf := make([]byte, 0, 4096)
	chunk := make([]byte, 4096)
	for {
		n, rErr := unix.Read(fd, chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if len(buf) > maxBytes {
				return rawTextResult{err: &rawHostSourceError{kind: rawErrOther, errno: int32(unix.EFBIG)}}
			}
		}
		if rErr != nil {
			if errors.Is(rErr, unix.EINTR) {
				continue
			}
			return rawTextResult{err: mapLinuxHostSourceErr(rErr)}
		}
		if n == 0 {
			break
		}
	}
	if !utf8.Valid(buf) {
		return rawTextResult{err: &rawHostSourceError{kind: rawErrOther, errno: int32(unix.EINVAL)}}
	}
	return rawTextResult{text: string(buf)}
}

func collectLiveHostLoad(timestamp string) (*HostLoadSnapshot, error) {
	return assembleLinuxHostLoad(
		timestamp,
		readBoundedLinuxHostText("/sys/devices/system/cpu/online", maxHostLoadSmallTextBytes),
		readBoundedLinuxHostText("/proc/loadavg", maxHostLoadSmallTextBytes),
		readBoundedLinuxHostText("/proc/meminfo", maxHostLoadProcTextBytes),
		readBoundedLinuxHostText("/proc/pressure/cpu", maxHostLoadSmallTextBytes),
		readBoundedLinuxHostText("/proc/pressure/memory", maxHostLoadSmallTextBytes),
		readBoundedLinuxHostText("/proc/pressure/io", maxHostLoadSmallTextBytes),
		readBoundedLinuxHostText("/proc/self/cgroup", maxHostLoadSmallTextBytes),
		readBoundedLinuxHostText("/proc/self/mountinfo", maxHostLoadProcTextBytes),
		func(cgFile string) rawTextResult {
			return readBoundedLinuxHostText(cgFile, maxHostLoadSmallTextBytes)
		},
		func() rawTextResult {
			return readBoundedLinuxHostText("/proc/self/cgroup", maxHostLoadSmallTextBytes)
		},
	)
}
