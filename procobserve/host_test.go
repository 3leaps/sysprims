// SPDX-License-Identifier: MIT OR Apache-2.0

package procobserve_test

import (
	"strings"
	"testing"

	"github.com/3leaps/sysprims/procobserve"
)

func TestDefaultHostProducerRevisionNonZero(t *testing.T) {
	rev := procobserve.DefaultHostProducerRevision()
	if !strings.HasPrefix(rev, "sha256:") || len(rev) != 7+64 {
		t.Fatalf("unexpected producer revision format: %q", rev)
	}
	if rev == "sha256:"+strings.Repeat("0", 64) {
		t.Fatal("producer revision must not be all-zeros")
	}
}
