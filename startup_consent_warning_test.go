package theauth_test

import (
	"bytes"
	"crypto/rand"
	"log/slog"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestStartupWarnsSelfRegisteredClientsWithoutConsent(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	for _, tc := range []struct {
		name                  string
		anonymous, optOut, in bool
	}{
		{"anonymous registration", true, false, true},
		{"opted out", true, true, false},
		{"closed registration", false, false, false},
	} {
		var buf bytes.Buffer
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		a, err := theauth.New(theauth.Config{
			Storage: memory.New(), BaseURL: "https://auth.example.com", EncryptionKey: key,
			AuthorizationServer: &theauth.AuthorizationServerConfig{
				Issuer:                     "https://auth.example.com",
				Resources:                  []theauth.ProtectedResource{{Identifier: "https://api.example.com/mcp", Scopes: []string{"api.read"}}},
				AllowAnonymousRegistration: tc.anonymous,
				AllowUnconsentedClients:    tc.optOut,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		a.Close()
		if got := strings.Contains(buf.String(), "AllowUnconsentedClients"); got != tc.in {
			t.Errorf("%s: warned = %v, want %v", tc.name, got, tc.in)
		}
	}
}
