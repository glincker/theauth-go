package apitokens_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// A session from a link may not approve a device, and a bad action decides nothing.
func TestDeviceApproveRefusals(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	a, err := theauth.New(theauth.Config{Storage: st, BaseURL: "http://localhost", EncryptionKey: make([]byte, 32),
		SessionLinks: &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: theauth.CredentialCheckerFunc(func(context.Context, string) error { return nil })},
		APITokens: &theauth.APITokensConfig{
			UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return []string{"read"}, nil },
			Device:        &theauth.DeviceConfig{Interval: time.Millisecond}, DeviceRequestsAnySignedInUser: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	u, err := st.CreateUser(ctx, theauth.User{ID: ulid.New(), Email: "bob@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	link, _, err := a.MintSessionLink(ctx, theauth.MintSessionLinkInput{UserID: u.ID, SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := a.ConsumeSessionLink(ctx, link, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := a.StartDeviceAuth(ctx, theauth.StartDeviceAuthInput{ClientName: "cli", Abilities: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := a.ListDeviceRequests(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %d, %v", len(pending), err)
	}
	code := `"user_code":"` + dev.UserCode + `"`
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{"/auth/device/approve", `{` + code + `}`, http.StatusForbidden},
		{"/auth/device/approve", `{` + code + `,"action":"approve"}`, http.StatusForbidden},
		{"/auth/device/requests/" + pending[0].ID.String() + "/approve", "", http.StatusForbidden},
		{"/auth/device/approve", `{` + code + `,"action":1}`, http.StatusBadRequest},
		{"/auth/device/approve", `{` + code + `,"action":"Deny"}`, http.StatusBadRequest},
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+c.path, strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://localhost")
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: tok})
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s: %d, want %d", c.path, c.body, resp.StatusCode, c.want)
		}
		time.Sleep(2 * time.Millisecond)
		if _, err := a.RedeemDeviceCode(ctx, dev.DeviceCode); !errors.Is(err, theauth.ErrDeviceAuthorizationPending) {
			t.Fatalf("%s %s: request no longer pending: %v", c.path, c.body, err)
		}
	}
}
