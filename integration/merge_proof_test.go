package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
)

func TestHTTPMergeNeedsProofOfTheOtherAccount(t *testing.T) {
	ctx := context.Background()
	f := newMBFixture(t, func(c *theauth.Config) {
		c.AccountUX = true
		c.AgentIdentity = &theauth.AgentConfig{}
		c.AuthorizationServer = &theauth.AuthorizationServerConfig{
			Issuer:    "https://auth.example.com",
			Resources: []theauth.ProtectedResource{{Identifier: caResource, Scopes: []string{"files.read"}}},
		}
	})
	caller, callerTok, err := testutil.SignupWithPasswordForTest(f.a, ctx, "caller@example.com", mbPassword)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "theauth_session", Value: callerTok}
	// A browser sends the Origin of the configured BaseURL.
	merge := func(extra string) int {
		t.Helper()
		return f.do(http.MethodPost, "/account/identities/merge", `{"secondaryUserId":"`+f.userID.String()+`"`+extra+`}`, cookie)
	}
	session := func(userID theauth.ULID, age time.Duration) string {
		t.Helper()
		tok, err := testutil.NewRawTokenForTest()
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if _, err := f.store.CreateSession(ctx, theauth.Session{
			ID: newULIDForTest(), UserID: userID, TokenHash: testutil.HashTokenForTest(tok),
			AuthLevel: theauth.AuthLevelFull, CreatedAt: at, ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	proof := func(tok string) string { return `,"secondarySessionToken":"` + tok + `"` }

	for name, extra := range map[string]string{
		"no proof":            "",
		"own session":         proof(callerTok),
		"stale other session": proof(session(f.userID, time.Hour)),
	} {
		if got := merge(extra); got != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, got)
		}
	}
	if hash, err := f.store.UserPasswordHashByID(ctx, f.userID); err != nil || hash == "" {
		t.Fatalf("password moved by a refused merge (%v)", err)
	}

	fresh := proof(f.early.Value)
	cookie.Value = session(caller.ID, time.Hour)
	if got := merge(fresh); got != http.StatusForbidden {
		t.Errorf("stale caller session: status %d, want 403", got)
	}
	cookie.Value = callerTok
	if got := merge(fresh); got != http.StatusOK {
		t.Errorf("merge with proof: status %d, want 200", got)
	}
}
