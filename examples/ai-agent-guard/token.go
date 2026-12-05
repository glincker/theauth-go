package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/oklog/ulid/v2"
)

// agentToken mints an API token for an agent acting for a user. The route checks the
// token's ability against what the user still holds, on every request.
func agentToken(ctx context.Context, w io.Writer) error {
	held := []string{"logs:read", "deploy:create"}
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "http://localhost",
		SuppressSecureCookieWarning: true, SuppressTrustedProxiesWarning: true,
		APITokens: &theauth.APITokensConfig{
			UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return held, nil },
		},
	})
	if err != nil {
		return err
	}
	defer a.Close()

	owner, err := store.CreateUser(ctx, theauth.User{ID: ulid.Make(), Email: "dev@example.com", CreatedAt: time.Now()})
	if err != nil {
		return err
	}
	secret, _, err := a.MintAgentToken(ctx, theauth.MintAgentTokenInput{
		UserID: owner.ID, AgentName: "release-bot", Abilities: []string{"deploy:create"},
	})
	if err != nil {
		return err
	}

	srv := httptest.NewServer(a.RequireAbility("deploy:create")(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()
	call := func(label string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		_ = res.Body.Close()
		_, err = fmt.Fprintln(w, label, res.StatusCode)
		return err
	}
	if err := call("deploy while the owner may deploy:"); err != nil {
		return err
	}
	held = []string{"logs:read"}
	return call("deploy after the owner lost the ability:")
}
