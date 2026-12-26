package as

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func rsaJWKSDoc(modulusBytes int) []byte {
	n := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\xff", modulusBytes)))
	doc, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "n": n, "e": "AQAB"}}})
	return doc
}

func TestClientJWKSBoundsRSAKeys(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes int
		want  int
	}{{"2048 bit", 256, 1}, {"8192 bit", 1024, 1}, {"1024 bit", 128, 0}, {"too large", 2048, 0}} {
		jar, err := parseJWKS(rsaJWKSDoc(tc.bytes))
		if err != nil || len(jar) != tc.want {
			t.Errorf("%s: request object keys = %d, %v; want %d", tc.name, len(jar), err, tc.want)
		}
		assertion, err := parseJWKSBytes(rsaJWKSDoc(tc.bytes))
		// This parser reports an error when no key is usable.
		if len(assertion) != tc.want || (err == nil) != (tc.want > 0) {
			t.Errorf("%s: client assertion keys = %d, %v; want %d", tc.name, len(assertion), err, tc.want)
		}
	}
}

func TestClientJWKSBoundsKeyCount(t *testing.T) {
	var one struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(rsaJWKSDoc(256), &one); err != nil {
		t.Fatal(err)
	}
	set := func(n int) []byte {
		keys := make([]json.RawMessage, n)
		for i := range keys {
			keys[i] = one.Keys[0]
		}
		doc, _ := json.Marshal(map[string]any{"keys": keys})
		return doc
	}
	for _, n := range []int{20, 21} {
		jar, jerr := parseJWKS(set(n))
		assertion, aerr := parseJWKSBytes(set(n))
		if n == 20 && (jerr != nil || aerr != nil || len(jar) != 20 || len(assertion) != 20) {
			t.Errorf("usable keys = %d, %d (%v, %v); want 20", len(jar), len(assertion), jerr, aerr)
		}
		if n == 21 && (jerr == nil || aerr == nil) {
			t.Errorf("21 keys parsed without error: %v, %v", jerr, aerr)
		}
	}
	if err := checkRegisteredJWKS(set(20)); err != nil {
		t.Errorf("20 keys refused: %v", err)
	}
	if checkRegisteredJWKS(set(21)) == nil {
		t.Error("21 keys accepted at registration")
	}
}
