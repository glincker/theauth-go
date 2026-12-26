package apple_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	appleprov "github.com/glincker/theauth-go/v2/provider/apple"
)

func TestUserInfoChecksIDTokenClaims(t *testing.T) {
	p := appleprov.New(appleprov.Config{BundleID: "com.example.app", PrivateKey: generateTestKey(t)})
	good := map[string]any{
		"iss": "https://appleid.apple.com", "aud": "com.example.app", "sub": "s1",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	cases := []struct {
		name, claim string
		value       any
		ok          bool
	}{
		{"valid", "sub", "s1", true},
		{"audience list", "aud", []string{"com.example.app"}, true},
		{"other issuer", "iss", "https://issuer.example.com", false},
		{"other audience", "aud", "com.example.other", false},
		{"expired", "exp", time.Now().Add(-time.Hour).Unix(), false},
		{"no expiry", "exp", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{}
			for k, v := range good {
				claims[k] = v
			}
			claims[tc.claim] = tc.value
			b, _ := json.Marshal(claims)
			tok := "e30." + base64.RawURLEncoding.EncodeToString(b) + ".c2ln"
			_, err := p.UserInfo(context.Background(), &theauth.ProviderToken{AccessToken: "a", RefreshToken: "apple_id_token:" + tok})
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}
