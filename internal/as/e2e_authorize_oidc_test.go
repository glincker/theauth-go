package as_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2/crypto"
)

func noFollow() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func doNoFollow(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := noFollow().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

// OpenID Connect Core 3.1.2.1: the authorization endpoint must accept GET and POST.
func TestAuthorizeAcceptsFormPost(t *testing.T) {
	srv, client, sess := authzHTTPHarness(t, 0)
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {client.ClientID},
		"redirect_uri":          {"https://app.example.com/cb"},
		"scope":                 {"files.read"},
		"state":                 {"s p&1"},
		"resource":              {authCtxResource},
		"code_challenge":        {crypto.CodeChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/oauth/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// A cross-site form post carries no Lax session cookie, so the endpoint bounces to a GET.
	resp, body := doNoFollow(t, req)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST authorize: status %d body %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Host != "" || loc.Path != "/oauth/authorize" {
		t.Fatalf("redirect left the endpoint: %q", loc)
	}
	for k := range form {
		if loc.Query().Get(k) != form.Get(k) {
			t.Errorf("%s = %q, want %q", k, loc.Query().Get(k), form.Get(k))
		}
	}

	get, err := http.NewRequest(http.MethodGet, srv.URL+loc.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	get.AddCookie(&http.Cookie{Name: "theauth_session", Value: sess})
	resp, body = doNoFollow(t, get)
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if cb.Query().Get("code") == "" || cb.Query().Get("state") != "s p&1" {
		t.Fatalf("follow-up GET: status %d location %q body %s", resp.StatusCode, cb, body)
	}
}

// A pushed request must survive the trip through the login page: the request_uri is single use, so
// consuming it before the user has signed in strands the client.
func TestPushedRequestSurvivesLoginRedirect(t *testing.T) {
	a, srv, _, sess := newPARASHarness(t)
	client := confidentialClient(t, a)
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	pushed, status := postPAR(t, srv, client.ClientID, client.ClientSecret, url.Values{
		"response_type":         {"code"},
		"redirect_uri":          {"https://app.example.com/cb"},
		"scope":                 {"read"},
		"state":                 {"par1"},
		"resource":              {"https://api.example.com"},
		"code_challenge":        {crypto.CodeChallenge(verifier)},
		"code_challenge_method": {"S256"},
	})
	if status != http.StatusCreated {
		t.Fatalf("PAR: %d %v", status, pushed)
	}
	requestURI, _ := pushed["request_uri"].(string)

	anon, err := http.NewRequest(http.MethodGet, srv.URL+"/oauth/authorize?"+url.Values{"client_id": {client.ClientID}, "request_uri": {requestURI}}.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := doNoFollow(t, anon)
	login, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	next := login.Query().Get("next")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(next, "/oauth/authorize?") {
		t.Fatalf("anonymous authorize: status %d location %q body %s", resp.StatusCode, login, body)
	}

	back, err := http.NewRequest(http.MethodGet, srv.URL+next, nil)
	if err != nil {
		t.Fatal(err)
	}
	back.AddCookie(&http.Cookie{Name: "theauth_session", Value: sess})
	resp, body = doNoFollow(t, back)
	cb, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if cb.Query().Get("code") == "" || cb.Query().Get("state") != "par1" {
		t.Fatalf("authorize after login: status %d location %q body %s", resp.StatusCode, cb, body)
	}
}

// OpenID Connect Core 3.1.2.6: an unsupported request object is reported to the client, not dropped
// on an error page. An unregistered redirect_uri is still never followed.
func TestRequestObjectWithoutJARAnswersRequestNotSupported(t *testing.T) {
	srv, client, _ := authzHTTPHarness(t, 0)
	tests := []struct {
		name, redirectURI string
		wantRedirect      bool
	}{
		{name: "registered redirect_uri", redirectURI: "https://app.example.com/cb", wantRedirect: true},
		{name: "unregistered redirect_uri", redirectURI: "https://evil.example.com/cb"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{
				"client_id": {client.ClientID}, "redirect_uri": {tc.redirectURI}, "response_type": {"code"},
				"state": {"ro1"}, "request": {"eyJhbGciOiJub25lIn0.e30."},
			}
			req, err := http.NewRequest(http.MethodGet, srv.URL+"/oauth/authorize?"+q.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, body := doNoFollow(t, req)
			if !tc.wantRedirect {
				if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
					t.Fatalf("status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
				}
				return
			}
			loc, err := url.Parse(resp.Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			if loc.Host != "app.example.com" || loc.Query().Get("error") != "request_not_supported" || loc.Query().Get("state") != "ro1" {
				t.Fatalf("status %d location %q body %s", resp.StatusCode, loc, body)
			}
		})
	}
}
