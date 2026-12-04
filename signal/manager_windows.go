// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package signal

import (
	"os"
	"syscall"
)

// managerOSSignal maps a catalog id to the os/signal value received for it
// on Windows. The mapping is coarse and declared (contract section 3.3):
//
//   - int is os.Interrupt, which os/signal delivers for both Ctrl+C and
//     Ctrl+Break.
//   - term is syscall.SIGTERM, which os/signal delivers for the close, logoff
//     and shutdown console events.
//
// Every other id, including quit, is refused with ErrUnsupportedSignal at
// Start: os/signal cannot tell Ctrl+Break apart from Ctrl+C.
//
// For the close, logoff and shutdown events Windows ends the process after
// its own deadline, which can come before any configured grace.
func managerOSSignal(id string) (os.Signal, bool) {
	switch id {
	case "int":
		return os.Interrupt, true
	case "term":
		return syscall.SIGTERM, true
	default:
		return nil, false
	}
}
