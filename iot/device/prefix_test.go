package device

import "testing"

func TestMalformedPrefixMatchesNothing(t *testing.T) {
	for _, entry := range []string{"10.0.0.0/0.0.0.255", "10.0.0.0/0x18", "10.0.0.0/2 4", "10.0.0.0/ 8", "10.0.0.0/+8", "10.0.0.0/8abc", "10.0.0.0/"} {
		if ipMatchesEntry(entry, "10.0.0.1") {
			t.Errorf("%q matched", entry)
		}
	}
	if !ipMatchesEntry("10.0.0.0/8", "10.0.0.1") {
		t.Error("a well formed range must match")
	}
}
