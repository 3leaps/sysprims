// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package proc

import (
	"errors"
	"math"
	"unsafe"

	"golang.org/x/sys/windows"
)

const winAllProcessorGroups uintptr = 0xFFFF

var (
	modkernel32HostLoad          = windows.NewLazySystemDLL("kernel32.dll")
	procGetActiveProcessorCount  = modkernel32HostLoad.NewProc("GetActiveProcessorCount")
	procGlobalMemoryStatusExLoad = modkernel32HostLoad.NewProc("GlobalMemoryStatusEx")
)

type winMemoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func mapWindowsHostSourceErr(err error) *rawHostSourceError {
	var errno windows.Errno
	var errnoInt int32
	if errors.As(err, &errno) {
		if uint64(errno) > math.MaxInt32 {
			errnoInt = math.MaxInt32
		} else {
			errnoInt = int32(errno) // #nosec G115 -- checked <= MaxInt32
		}
		if errno == windows.ERROR_ACCESS_DENIED {
			return &rawHostSourceError{kind: rawErrPermissionDenied, errno: errnoInt}
		}
	}
	return &rawHostSourceError{kind: rawErrOther, errno: errnoInt}
}

func collectLiveHostLoad(timestamp string) (*HostLoadSnapshot, error) {
	var cpuRes rawU32Result
	r1, _, e1 := procGetActiveProcessorCount.Call(winAllProcessorGroups)
	if r1 > 0 && r1 <= math.MaxUint32 {
		cpuRes = rawU32Result{val: uint32(r1)} // #nosec G115 -- checked <= MaxUint32
	} else {
		cpuRes = rawU32Result{err: mapWindowsHostSourceErr(e1)}
	}

	var memRes rawWinMemResult
	var st winMemoryStatusEx
	st.Length = uint32(unsafe.Sizeof(st))                                        // #nosec G115 -- fixed 64-byte MEMORYSTATUSEX struct
	r2, _, e2 := procGlobalMemoryStatusExLoad.Call(uintptr(unsafe.Pointer(&st))) // #nosec G103 -- passing stack struct pointer to Win32 GlobalMemoryStatusEx
	if r2 != 0 {
		memRes = rawWinMemResult{
			val: rawWindowsMemoryStatus{
				memoryLoad: st.MemoryLoad,
				totalPhys:  st.TotalPhys,
				availPhys:  st.AvailPhys,
			},
		}
	} else {
		memRes = rawWinMemResult{err: mapWindowsHostSourceErr(e2)}
	}

	return assembleWindowsHostLoad(timestamp, cpuRes, memRes)
}
