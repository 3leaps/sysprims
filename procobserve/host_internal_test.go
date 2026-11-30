// SPDX-License-Identifier: MIT OR Apache-2.0

package procobserve

import "testing"

func TestParseIORegIOPlatformUUID(t *testing.T) {
	sample := `
+-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
  +-o Mac16,1  <class IOPlatformExpertDevice, id 0x100000110>
    {
      "IOPlatformUUID" = "550E8400-E29B-41D4-A716-446655440000"
    }
`
	got, err := parseIORegIOPlatformUUID(sample)
	if err != nil || got != "550E8400-E29B-41D4-A716-446655440000" {
		t.Fatalf("valid ioreg: got (%q, %v)", got, err)
	}
	if _, err := parseIORegIOPlatformUUID("no uuid"); err == nil {
		t.Fatal("expected error for missing IOPlatformUUID")
	}
	dup := "\"IOPlatformUUID\" = \"550E8400-E29B-41D4-A716-446655440000\"\n\"IOPlatformUUID\" = \"660E8400-E29B-41D4-A716-446655440000\"\n"
	if _, err := parseIORegIOPlatformUUID(dup); err == nil {
		t.Fatal("expected error for duplicate IOPlatformUUID")
	}
}
