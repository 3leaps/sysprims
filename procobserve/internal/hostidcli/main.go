// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/3leaps/sysprims/procobserve"
)

func main() {
	ns := flag.String("namespace", "local/host", "identifier namespace")
	format := flag.String("format", "report", "output format: report, payload, or uuid-v8")
	probeDMI := flag.Bool("probe-dmi", false, "opt-in elevated Linux DMI product_uuid probe")
	observedAt := flag.String("observed-at", "", "explicit UTC observation timestamp (YYYY-MM-DDTHH:MM:SSZ)")
	flag.Parse()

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
		_, _ = os.Stdout.Write(b)
		_, _ = os.Stdout.WriteString("\n")
	case "payload":
		b, err := collected.CanonicalPayloadBytes()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(b)
		_, _ = os.Stdout.WriteString("\n")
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
