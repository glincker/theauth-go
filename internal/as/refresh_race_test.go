package as_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// insertHookStore runs hook once, just before the next refresh token insert.
type insertHookStore struct {
	*memory.Store
	hook func()
}

func (s *insertHookStore) InsertRefreshToken(ctx context.Context, rt theauth.RefreshToken) error {
	if h := s.hook; h != nil {
		s.hook = nil
		h()
	}
	return s.Store.InsertRefreshToken(ctx, rt)
}

func TestConcurrentRefreshReuseLeavesNoLiveToken(t *testing.T) {
	store, clock := memory.New(), newFakeClock(time.Now())
	hooked := &insertHookStore{Store: store}
	user := theauth.User{ID: ulid.New(), Email: "dev@example.com"}
	if _, err := store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	raw, _ := crypto.NewToken()
	if _, err := store.CreateSession(context.Background(), theauth.Session{
		ID: ulid.New(), UserID: user.ID, TokenHash: crypto.HashToken(raw),
		AuthLevel: theauth.AuthLevelFull, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: hooked, BaseURL: "https://auth.example.com", EncryptionKey: make([]byte, 32),
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:              "https://auth.example.com",
			Resources:           []theauth.ProtectedResource{{Identifier: "https://files.example.com/mcp", Scopes: []string{"files.read"}}},
			DisableRotation:     true,
			RegistrationTokens:  []string{"static-token"},
			DeviceAuthorization: &theauth.DeviceAuthorizationConfig{},
			Clock:               clock,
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
	h := &deviceHarness{t: t, srv: srv, clock: clock, cookie: &http.Cookie{Name: "theauth_session", Value: raw}, store: store}
	h.clientID = h.register(`{"client_name":"cli","grant_types":["urn:ietf:params:oauth:grant-type:device_code","refresh_token"],"token_endpoint_auth_method":"none"}`)

	start := h.start()
	h.decide(start["user_code"].(string), "approve")
	h.clock.Advance(6 * time.Second)
	_, first := h.poll(start["device_code"].(string))
	old, ok := first["refresh_token"].(string)
	if !ok {
		t.Fatalf("no refresh token: %v", first)
	}

	refresh := func(tok string) (int, map[string]any) {
		return h.postForm("/oauth/token", url.Values{
			"grant_type": {"refresh_token"}, "client_id": {h.clientID}, "refresh_token": {tok},
		}, false)
	}
	var second map[string]any
	hooked.hook = func() { _, second = refresh(old) }
	_, winner := refresh(old)

	for _, body := range []map[string]any{winner, second} {
		if tok, ok := body["refresh_token"].(string); ok {
			if code, _ := refresh(tok); code == http.StatusOK {
				t.Fatal("a refresh token from a reused parent is still live")
			}
		}
	}
}
