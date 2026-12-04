package as_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2/crypto"
)

// authorizeLocation follows no redirect. An empty sess sends the request anonymously.
func authorizeLocation(t *testing.T, base, path, sess string) (*url.URL, int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: sess})
	}
	resp, _ := doNoFollow(t, req)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc, resp.StatusCode
}

// A pushed request with prompt=login is stored again for each trip through the login page, and the
// demand has to hold across both without leaving a usable request_uri behind.
func TestPushedPromptLoginAcrossTwoLogins(t *testing.T) {
	a, srv, user, oldSess := newPARASHarness(t)
	client := confidentialClient(t, a)
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	pushed, status := postPAR(t, srv, client.ClientID, client.ClientSecret, url.Values{
		"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {"https://app.example.com/cb"},
		"scope": {"read"}, "state": {"p1"}, "resource": {"https://api.example.com"}, "prompt": {"login"},
		"code_challenge": {crypto.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	})
	original, _ := pushed["request_uri"].(string)
	if status != http.StatusCreated || original == "" {
		t.Fatalf("push: status %d body %v", status, pushed)
	}

	used := []string{original}
	loginTrip := func(step, path, sess string) string {
		t.Helper()
		loc, code := authorizeLocation(t, srv.URL, path, sess)
		if code != http.StatusFound || !strings.HasSuffix(loc.Path, "/login") || loc.Query().Get("code") != "" {
			t.Fatalf("%s: want a login redirect, got %d %s", step, code, loc)
		}
		next := loc.Query().Get("next")
		u, err := url.Parse(next)
		if err != nil {
			t.Fatal(err)
		}
		uri := u.Query().Get("request_uri")
		for _, prev := range used {
			if uri == "" || uri == prev {
				t.Fatalf("%s: want a new request_uri, got %q", step, uri)
			}
		}
		used = append(used, uri)
		return next
	}

	start := "/oauth/authorize?" + url.Values{"client_id": {client.ClientID}, "request_uri": {original}}.Encode()
	first := loginTrip("authorize", start, "")
	// The session predates the demand, so resuming with it must force another sign-in.
	second := loginTrip("resume without a new sign-in", first, oldSess)
	third := loginTrip("skipped re-login", second, oldSess)

	fresh := newSession(t, a, user.ID)
	cb, code := authorizeLocation(t, srv.URL, third, fresh)
	if code != http.StatusFound || cb.Query().Get("code") == "" || cb.Query().Get("state") != "p1" {
		t.Fatalf("fresh sign-in did not complete: %d %s", code, cb)
	}

	for i, uri := range used {
		replay := "/oauth/authorize?" + url.Values{"client_id": {client.ClientID}, "request_uri": {uri}}.Encode()
		if loc, code := authorizeLocation(t, srv.URL, replay, fresh); code != http.StatusBadRequest {
			t.Errorf("request_uri %d reused: %d %s", i, code, loc)
		}
	}
}
