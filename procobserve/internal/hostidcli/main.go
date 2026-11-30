// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/3leaps/sysprims/procobserve"
)

func writeBytesLine(b []byte) error {
	if _, err := os.Stdout.Write(b); err != nil {
		return err
	}
	_, err := os.Stdout.WriteString("\n")
	return err
}

func main() {
	ns := flag.String("namespace", "local/host", "identifier namespace")
	format := flag.String("format", "report", "output format: report, payload, or uuid-v8")
	probeDMI := flag.Bool("probe-dmi", false, "opt-in elevated Linux DMI product_uuid probe")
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
	if explicitFlags["observed-at"] && *observedAt == "" {
		fmt.Fprintln(os.Stderr, "error: invalid observed_at timestamp: empty")
		os.Exit(1)
	}

	opts := procobserve.DefaultHostCollectionOptions()
	opts.Namespace = *ns
	opts.ProbeDMIProductUUID = *probeDMI
	opts.ObservedAt = *observedAt

	collected, err := procobserve.CollectHostIdentifier(opts)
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
		u, ok, err := collected.CompositeUUIDv8()
		if err != nil || !ok {
			fmt.Fprintf(os.Stderr, "error: composite host identifier unavailable\n")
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
