// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package signal

import (
	"os"
	"syscall"
)

// managerOSSignal maps a catchable catalog id to the os/signal value received
// for it (contract section 3.3, Go on Unix: every catchable catalog id). The
// catalog numbers equal the native ABI (signals_abi_unix.go). An id that is
// not listed here, including one added to the catalog later, is refused with
// ErrUnsupportedSignal at Start rather than silently ignored.
func managerOSSignal(id string) (os.Signal, bool) {
	switch id {
	case "hup":
		return syscall.SIGHUP, true
	case "int":
		return syscall.SIGINT, true
	case "quit":
		return syscall.SIGQUIT, true
	case "usr1":
		return syscall.SIGUSR1, true
	case "usr2":
		return syscall.SIGUSR2, true
	case "pipe":
		return syscall.SIGPIPE, true
	case "alrm":
		return syscall.SIGALRM, true
	case "term":
		return syscall.SIGTERM, true
	default:
		return nil, false
	}
}
