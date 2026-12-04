package as_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/kv"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

type markerFailCache struct{ kv.Cache }

const markerFailCause = "dial tcp 10.0.0.5:6379: connection refused"

func (c markerFailCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if strings.HasPrefix(key, "oauth:reauth:") {
		return errors.New(markerFailCause)
	}
	return c.Cache.Set(ctx, key, value, ttl)
}

func TestReauthMarkerStoreFailureStaysGeneric(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	a, err := theauth.New(theauth.Config{
		Storage: memory.New(), BaseURL: "https://auth.example.com", EncryptionKey: bytes.Repeat([]byte{7}, 32),
		Stores: kv.Stores{Cache: markerFailCache{kv.NewMemory()}},
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read"}}},
			DisableRotation: true, RegistrationTokens: []string{"initial-access-token"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	client := confidentialClient(t, a)

	q := url.Values{
		"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {"https://app.example.com/cb"},
		"scope": {"read"}, "state": {"m1"}, "resource": {"https://api.example.com"}, "prompt": {"login"},
		"code_challenge": {crypto.CodeChallenge("verifier-verifier-verifier-verifier-verifier")}, "code_challenge_method": {"S256"},
	}
	resp, err := http.Get(srv.URL + "/oauth/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(body, `"server_error"`) {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "10.0.0.5") || resp.Header.Get("Location") != "" {
		t.Fatalf("response exposes the failure: %s %s", body, resp.Header.Get("Location"))
	}
	if !strings.Contains(logs.String(), markerFailCause) {
		t.Fatalf("cause not logged: %s", logs.String())
	}
}
