package dpop

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// Vectors copied from the RFC text: RFC 7515 appendices A.2 and A.3, RFC 8037 appendices
// A.2 to A.4, and RFC 9449 figures 2 and 13.
const (
	rfc7515RS256 = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9" +
		"pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Q" +
		"c_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARN" +
		"PvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6I" +
		"eYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
	rfc7515ES256 = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9" +
		"pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqP" +
		"P3-Kg6NU1Q"
	rfc7515RSAN = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4Ql" +
		"L-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUs" +
		"LA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoud" +
		"F8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
	rfc7515ECX = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
	rfc7515ECY = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"

	rfc8037X     = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	rfc8037Print = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
	rfc8037JWS   = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AI" +
		"bQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"

	rfc9449TokenProof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklD" +
		"UkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2" +
		"R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHB" +
		"zOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8ig" +
		"iMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg"
	rfc9449ResourceProof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklD" +
		"UkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2" +
		"R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM" +
		"6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8" +
		"ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1ple" +
		"mAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA"
	rfc9449AccessToken = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
	rfc9449JKT         = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
)

func rfcSplit(t *testing.T, jws string) (input, sig []byte) {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("%d segments", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(parts[0] + "." + parts[1]), sig
}

func TestRFCSignatureVectors(t *testing.T) {
	for _, c := range []struct {
		name, alg, jws string
		key            *JWK
	}{
		{"RFC 7515 A.2 RS256", AlgRS256, rfc7515RS256, &JWK{Kty: "RSA", N: rfc7515RSAN, E: "AQAB"}},
		{"RFC 7515 A.3 ES256", AlgES256, rfc7515ES256, &JWK{Kty: "EC", Crv: "P-256", X: rfc7515ECX, Y: rfc7515ECY}},
		{"RFC 8037 A.4 EdDSA", AlgEdDSA, rfc8037JWS, &JWK{Kty: "OKP", Crv: "Ed25519", X: rfc8037X}},
	} {
		t.Run(c.name, func(t *testing.T) {
			input, sig := rfcSplit(t, c.jws)
			if err := verifySignature(c.alg, c.key, input, sig); err != nil {
				t.Fatalf("verify: %v", err)
			}
			sig[0] ^= 1
			if err := verifySignature(c.alg, c.key, input, sig); err == nil {
				t.Fatal("a flipped signature bit was accepted")
			}
		})
	}
}

func TestRFC8037ThumbprintVector(t *testing.T) {
	got, err := Thumbprint(&JWK{Kty: "OKP", Crv: "Ed25519", X: rfc8037X})
	if err != nil || got != rfc8037Print {
		t.Fatalf("thumbprint = %q, %v; want %q", got, err, rfc8037Print)
	}
}

// The example proofs of RFC 9449 pass full verification at their own issue time.
func TestRFC9449ExampleProofs(t *testing.T) {
	for _, c := range []struct {
		name, proof, method, url, token string
		iat                             int64
	}{
		{"figure 2 token request", rfc9449TokenProof, "POST", "https://server.example.com/token", "", 1562262616},
		{"figure 13 resource request", rfc9449ResourceProof, "GET", "https://resource.example.org/protectedresource", rfc9449AccessToken, 1562262618},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := New(Config{})
			if err != nil {
				t.Fatal(err)
			}
			params := VerifyParams{Method: c.method, URL: c.url, AccessToken: c.token, Now: time.Unix(c.iat, 0)}
			p, err := s.VerifyAgainstConfirmation(c.proof, params, rfc9449JKT)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if p.Thumbprint != rfc9449JKT {
				t.Fatalf("thumbprint = %q", p.Thumbprint)
			}
		})
	}
}
