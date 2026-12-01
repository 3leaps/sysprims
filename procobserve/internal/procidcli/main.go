// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"flag"
	"fmt"
	"math"
	"os"
	"strconv"

	"github.com/3leaps/sysprims/procobserve"
)

func writeBytesLine(b []byte) error {
	if _, err := os.Stdout.Write(b); err != nil {
		return err
	}
	_, err := os.Stdout.WriteString("\n")
	return err
}

func intToSafePID(n int) (uint32, bool) {
	if n <= 0 || n > math.MaxInt32 {
		return 0, false
	}
	return uint32(n), true
}

func main() {
	pidStr := flag.String("pid", "", "target numeric PID (1..=2147483647)")
	parentFlag := flag.Bool("parent", false, "observe parent process PID")
	ns := flag.String("namespace", "local/process", "process identifier namespace")
	hostNS := flag.String("host-namespace", "local/host", "host scope namespace")
	format := flag.String("format", "report", "output format: report, payload, or uuid-v8")
	observedAt := flag.String("observed-at", "", "explicit UTC observation timestamp (YYYY-MM-DDTHH:MM:SSZ)")
	flag.Parse()

	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected positional argument: %s\n", flag.Arg(0))
		os.Exit(1)
	}

	explicitFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})
	if explicitFlags["namespace"] && *ns == "" {
		fmt.Fprintln(os.Stderr, "error: invalid namespace: empty")
		os.Exit(1)
	}
	if explicitFlags["host-namespace"] && *hostNS == "" {
		fmt.Fprintln(os.Stderr, "error: invalid host_namespace: empty")
		os.Exit(1)
	}
	if explicitFlags["observed-at"] && *observedAt == "" {
		fmt.Fprintln(os.Stderr, "error: invalid observed_at timestamp: empty")
		os.Exit(1)
	}

	hasPID := explicitFlags["pid"]
	if hasPID == *parentFlag {
		fmt.Fprintln(os.Stderr, "error: specify exactly one of --pid or --parent")
		os.Exit(2)
	}

	var targetPID uint32
	if *parentFlag {
		ppid := os.Getppid()
		u, ok := intToSafePID(ppid)
		if !ok {
			fmt.Fprintf(os.Stderr, "error: parent pid unavailable (%d)\n", ppid)
			os.Exit(1)
		}
		targetPID = u
	} else {
		v, err := strconv.ParseUint(*pidStr, 10, 32)
		if err != nil || v == 0 || v > math.MaxInt32 {
			fmt.Fprintf(os.Stderr, "error: invalid --pid %q\n", *pidStr)
			os.Exit(2)
		}
		targetPID = uint32(v)
	}

	opts := procobserve.DefaultProcessCollectionOptions()
	opts.Namespace = *ns
	opts.HostNamespace = *hostNS
	opts.ObservedAt = *observedAt

	collected, err := procobserve.CollectProcessIdentifier(targetPID, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	switch *format {
	case "report":
		b, err := collected.CanonicalReportBytes()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if err := writeBytesLine(b); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "payload":
		b, err := collected.CanonicalPayloadBytes()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if err := writeBytesLine(b); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "uuid-v8":
		u, err := collected.UUIDv8()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if _, err := fmt.Fprintln(os.Stdout, u); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported format %q\n", *format)
		os.Exit(2)
	}
}
