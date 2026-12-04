// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package signal

import "syscall"

// Compile-time check that the catalog numbers equal the native ABI. On a Unix
// target the catalog does not cover (for example linux/mips, NetBSD, Solaris)
// a mismatch overflows uint and the package does not compile, rather than
// sending the wrong signal.
const (
	_ = uint(SIGHUP - int(syscall.SIGHUP))
	_ = uint(int(syscall.SIGHUP) - SIGHUP)
	_ = uint(SIGINT - int(syscall.SIGINT))
	_ = uint(int(syscall.SIGINT) - SIGINT)
	_ = uint(SIGQUIT - int(syscall.SIGQUIT))
	_ = uint(int(syscall.SIGQUIT) - SIGQUIT)
	_ = uint(SIGKILL - int(syscall.SIGKILL))
	_ = uint(int(syscall.SIGKILL) - SIGKILL)
	_ = uint(SIGUSR1 - int(syscall.SIGUSR1))
	_ = uint(int(syscall.SIGUSR1) - SIGUSR1)
	_ = uint(SIGUSR2 - int(syscall.SIGUSR2))
	_ = uint(int(syscall.SIGUSR2) - SIGUSR2)
	_ = uint(SIGPIPE - int(syscall.SIGPIPE))
	_ = uint(int(syscall.SIGPIPE) - SIGPIPE)
	_ = uint(SIGALRM - int(syscall.SIGALRM))
	_ = uint(int(syscall.SIGALRM) - SIGALRM)
	_ = uint(SIGTERM - int(syscall.SIGTERM))
	_ = uint(int(syscall.SIGTERM) - SIGTERM)
)
