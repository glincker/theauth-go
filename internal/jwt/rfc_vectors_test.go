package jwt

import (
	"crypto"
	"testing"
)

// The unsecured JWS of RFC 7515 appendix A.5 and the HS256 header of appendix A.1: the
// verifier supports neither, whatever the key resolver answers.
func TestRFC7515UnsupportedAlgorithmsRejected(t *testing.T) {
	for name, token := range map[string]string{
		"A.5 alg none": "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.",
		"A.1 HS256": "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." +
			"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	} {
		resolve := func(string) (string, crypto.PublicKey, bool) { return "none", nil, true }
		if _, _, err := VerifySignature(token, resolve, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
