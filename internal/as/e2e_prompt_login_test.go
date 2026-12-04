package as_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	internalas "github.com/glincker/theauth-go/v2/internal/as"
)

// OpenID Connect Core 3.1.2.1: prompt=login and max_age=0 demand a sign-in that happens after the
// request, and must be satisfiable once it has.
func TestAuthorizeDemandsFreshSignIn(t *testing.T) {
	tests := []struct {
		name  string
		extra url.Values
	}{
		{name: "prompt login", extra: url.Values{"prompt": {"login"}}},
		{name: "max_age zero", extra: url.Values{"max_age": {"0"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, srv, user, oldSess := newPARASHarness(t)
			client := confidentialClient(t, a)
			verifier, err := crypto.NewCodeVerifier()
			if err != nil {
				t.Fatal(err)
			}
			q := url.Values{
				"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {"https://app.example.com/cb"},
				"scope": {"read"}, "state": {"f1"}, "resource": {"https://api.example.com"},
				"code_challenge": {crypto.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
			}
			for k, v := range tc.extra {
				q[k] = v
			}
			get := func(path, sess string) *url.URL {
				req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.AddCookie(&http.Cookie{Name: "theauth_session", Value: sess})
				resp, body := doNoFollow(t, req)
				loc, err := url.Parse(resp.Header.Get("Location"))
				if err != nil || resp.StatusCode != http.StatusFound {
					t.Fatalf("status %d body %s", resp.StatusCode, body)
				}
				return loc
			}
			login := get("/oauth/authorize?"+q.Encode(), oldSess)
			if !strings.HasSuffix(login.Path, "/login") {
				t.Fatalf("existing session was accepted: %s", login)
			}
			next := login.Query().Get("next")
			if again := get(next, oldSess); !strings.HasSuffix(again.Path, "/login") {
				t.Fatalf("returning without signing in was accepted: %s", again)
			}
			forged := "/oauth/authorize?" + q.Encode() + "&theauth_reauth=1"
			if loc := get(forged, oldSess); !strings.HasSuffix(loc.Path, "/login") {
				t.Fatalf("forged marker was accepted: %s", loc)
			}
			fresh := newSession(t, a, user.ID)
			if cb := get(next, fresh); cb.Query().Get("code") == "" || cb.Query().Get("state") != "f1" {
				t.Fatalf("fresh sign-in did not complete: %s", cb)
			}
		})
	}
}

func newSession(t *testing.T, a *theauth.TheAuth, userID theauth.ULID) string {
	t.Helper()
	time.Sleep(5 * time.Millisecond)
	tok, err := a.IssueSessionByUserID(context.Background(), userID, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// The demand has to survive a trip through the host's consent page.
func TestPromptLoginSurvivesConsent(t *testing.T) {
	a, srv, user, _ := buildASHarness(t, &theauth.AuthorizationServerConfig{
		Issuer:          "https://auth.example.com",
		Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read"}}},
		DisableRotation: true, RegistrationTokens: []string{"initial-access-token"},
		ConsentHandler: func(context.Context, theauth.ConsentRequest) (theauth.ConsentDecision, error) {
			return theauth.ConsentDecision{Action: theauth.ConsentInteract, RedirectToConsentURL: "/consent"}, nil
		},
	})
	client := confidentialClient(t, a)
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {"https://app.example.com/cb"},
		"scope": {"read"}, "state": {"c1"}, "resource": {"https://api.example.com"}, "prompt": {"login"},
		"code_challenge": {crypto.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	get := func(path, sess string) *url.URL {
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: sess})
		resp, body := doNoFollow(t, req)
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || resp.StatusCode != http.StatusFound {
			t.Fatalf("status %d body %s", resp.StatusCode, body)
		}
		return loc
	}
	first := newSession(t, a, user.ID)
	next := get("/oauth/authorize?"+q.Encode(), first).Query().Get("next")
	fresh := newSession(t, a, user.ID)
	consent := get(next, fresh)
	if consent.Path != "/consent" {
		t.Fatalf("expected the consent page, got %s", consent)
	}
	sessions, err := a.ListSessions(context.Background(), user.ID, theauth.ULID{})
	if err != nil {
		t.Fatal(err)
	}
	latest := sessions[0]
	for _, s := range sessions {
		if s.CreatedAt.After(latest.CreatedAt) {
			latest = s
		}
	}
	ctx := internalas.WithAuthContext(context.Background(), internalas.AuthContext{AuthTime: latest.CreatedAt, SessionID: latest.ID.String(), AMR: []string{"pwd"}})
	done, err := a.CompleteConsent(ctx, consent.Query().Get("consent_ticket"), theauth.ConsentDecision{Action: theauth.ConsentApprove, GrantedScopes: []string{"read"}}, &user)
	if err != nil {
		t.Fatalf("CompleteConsent: %v", err)
	}
	cb, err := url.Parse(done.RedirectURL)
	if err != nil || cb.Query().Get("code") == "" {
		t.Fatalf("no code: %s", done.RedirectURL)
	}
}
