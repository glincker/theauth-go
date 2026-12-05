package totp

import (
	"encoding/base32"
	"strconv"
	"testing"
	"time"
)

// The shared secret of RFC 4226 appendix D and the SHA-1 rows of RFC 6238 appendix B.
var rfcSecret = base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))

// HOTP(counter) is TOTP at time counter*30, so appendix D checks the verifier's code function.
func TestRFC4226AppendixDVectors(t *testing.T) {
	codes := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}
	for counter, code := range codes {
		step, ok := matchStep(code, rfcSecret, time.Unix(int64(counter)*totpPeriod, 0))
		if !ok || step != int64(counter) {
			t.Errorf("counter %d code %s: step %d ok %v", counter, code, step, ok)
		}
	}
}

// Appendix B lists 8 digit values. A 6 digit code is the same truncated value modulo 10^6,
// that is, its last six digits. The SHA-256 and SHA-512 rows do not apply: only SHA-1 is used.
func TestRFC6238AppendixBSHA1Vectors(t *testing.T) {
	for _, v := range []struct {
		unix  int64
		eight string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		t.Run(strconv.FormatInt(v.unix, 10), func(t *testing.T) {
			step, ok := matchStep(v.eight[2:], rfcSecret, time.Unix(v.unix, 0))
			if !ok || step != v.unix/totpPeriod {
				t.Fatalf("code %s: step %d ok %v", v.eight[2:], step, ok)
			}
			// Two periods away is outside the one step of allowed skew.
			if _, ok := matchStep(v.eight[2:], rfcSecret, time.Unix(v.unix+2*totpPeriod, 0)); ok {
				t.Fatal("accepted two periods late")
			}
		})
	}
}
