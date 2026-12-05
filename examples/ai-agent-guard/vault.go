package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/glincker/theauth-go/v2/tokenvault"
	"github.com/oklog/ulid/v2"
)

// vault lets an agent obtain a short lived provider access token for a user without ever
// holding the refresh token. A stub provider runs in process.
func vault(ctx context.Context, w io.Writer) error {
	provider := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("refresh_token") != "stub-refresh-token" {
			rw.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(rw).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"access_token": "stub-access-token-2", "expires_in": 3600, "scope": "calendar.read",
		})
	}))
	defer provider.Close()

	// A random key for the demo. In production load it from a KMS or secret manager.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	keys, err := tokenvault.NewKeyRing("demo", map[string][]byte{"demo": raw})
	if err != nil {
		return err
	}

	store := memory.New()
	user, agent := ulid.Make(), ulid.Make()
	// The user delegates the calendar scope for provider "acme" to the agent.
	if _, err := store.InsertDelegationGrant(ctx, theauth.DelegationGrant{
		ID: ulid.Make(), UserID: user, AgentID: agent, Resource: tokenvault.Resource("acme"),
		Scope: []string{"calendar.read"}, CreatedAt: time.Now(),
	}); err != nil {
		return err
	}
	v, err := tokenvault.New(tokenvault.Config{
		Store:       store,
		Keys:        keys,
		Delegations: tokenvault.GrantDelegations{Store: store},
		Audit:       tokenvault.AuditStorageSink{Store: store},
		Providers: map[string]tokenvault.Refresher{
			"acme": tokenvault.OAuthRefresher{
				TokenURL: provider.URL, ClientID: "demo", ClientSecret: "demo-secret", AllowInsecureHTTP: true,
			},
		},
	})
	if err != nil {
		return err
	}
	// The app stores the result of the provider's OAuth flow. This access token is already
	// expired, so the first use refreshes it.
	if _, err := v.Connect(ctx, tokenvault.ConnectInput{
		UserID: user.String(), Provider: "acme", AccountID: "user@example.com",
		AccessToken: "stub-access-token-1", RefreshToken: "stub-refresh-token",
		ExpiresAt: time.Now().Add(-time.Minute), Scopes: []string{"calendar.read"},
	}); err != nil {
		return err
	}

	ask := tokenvault.Request{AgentID: agent.String(), UserID: user.String(), Provider: "acme", Scopes: []string{"calendar.read"}}
	tok, err := v.AccessToken(ctx, ask)
	if err != nil {
		return err
	}
	ask.AgentID = ulid.Make().String()
	_, otherErr := v.AccessToken(ctx, ask)
	events, _, err := store.QueryAuditEvents(ctx, theauth.AuditQuery{})
	if err != nil {
		return err
	}
	// Printing the token value is redacted by its String method.
	_, err = fmt.Fprintf(w, "delegated agent got a token: %t (%s)\nother agent refused: %t\naudit events: %d\n",
		!tok.ExpiresAt.IsZero(), tok, otherErr != nil, len(events))
	return err
}
