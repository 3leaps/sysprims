// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package proc

import (
	"errors"

	"golang.org/x/sys/unix"
)

func mapDarwinHostSourceErr(err error) *rawHostSourceError {
	var errno unix.Errno
	var errnoInt int32
	if errors.As(err, &errno) {
		errnoInt = int32(errno) // #nosec G115 -- POSIX errno fits int32
	}
	switch {
	case errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES):
		return &rawHostSourceError{kind: rawErrPermissionDenied, errno: errnoInt}
	case errors.Is(err, unix.ENOENT):
		return &rawHostSourceError{kind: rawErrNotFound, errno: errnoInt}
	case errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP):
		return &rawHostSourceError{kind: rawErrUnsupported, errno: errnoInt}
	default:
		return &rawHostSourceError{kind: rawErrOther, errno: errnoInt}
	}
}

func sysctlI32Darwin(name string) rawI32Result {
	v, err := unix.SysctlUint32(name)
	if err != nil {
		return rawI32Result{err: mapDarwinHostSourceErr(err)}
	}
	return rawI32Result{val: int32(v)} // #nosec G115 -- Darwin int32 sysctl representation
}

func sysctlU64Darwin(name string) rawU64Result {
	v, err := unix.SysctlUint64(name)
	if err != nil {
		return rawU64Result{err: mapDarwinHostSourceErr(err)}
	}
	return rawU64Result{val: v}
}

func sysctlRawDarwin(name string) rawBytesResult {
	b, err := unix.SysctlRaw(name)
	if err != nil {
		return rawBytesResult{err: mapDarwinHostSourceErr(err)}
	}
	return rawBytesResult{data: b}
}

func collectLiveHostLoad(timestamp string) (*HostLoadSnapshot, error) {
	return assembleMacOSHostLoad(
		timestamp,
		sysctlI32Darwin("hw.logicalcpu"),
		sysctlRawDarwin("vm.loadavg"),
		sysctlU64Darwin("hw.memsize"),
		sysctlI32Darwin("kern.memorystatus_vm_pressure_level"),
	)
}
