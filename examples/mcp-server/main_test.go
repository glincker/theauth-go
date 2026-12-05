package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
)

const redirectURI = "http://127.0.0.1:8976/callback"

type client struct {
	t *testing.T
	c *http.Client
}

func (c client) do(method, target, contentType, body, bearer string) (*http.Response, []byte) {
	c.t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.c.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	return res, out
}

func (c client) json(method, target, contentType, body, bearer string, want int, v any) {
	c.t.Helper()
	res, out := c.do(method, target, contentType, body, bearer)
	if res.StatusCode != want {
		c.t.Fatalf("%s %s = %d %s, want %d", method, target, res.StatusCode, out, want)
	}
	if err := json.Unmarshal(out, v); err != nil {
		c.t.Fatalf("%s %s: %v in %s", method, target, err, out)
	}
}

func TestDiscoveryRegistrationPKCEAndProtectedCall(t *testing.T) {
	asSrv, rsSrv := httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)
	o := options{
		issuer:            "http://" + asSrv.Listener.Addr().String(),
		resource:          "http://" + rsSrv.Listener.Addr().String() + "/mcp",
		registrationToken: "test-registration-token",
		key:               bytes.Repeat([]byte{9}, 32),
	}
	authz, closeAuth, err := newAuthServer(o)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := newResourceServer(o)
	if err != nil {
		t.Fatal(err)
	}
	asSrv.Config.Handler, rsSrv.Config.Handler = authz, rs
	asSrv.Start()
	rsSrv.Start()
	t.Cleanup(func() { rsSrv.Close(); asSrv.Close(); closeAuth() })

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := client{t, &http.Client{Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}

	// 1. An anonymous call is challenged with a pointer to the metadata (RFC 9728).
	res, _ := c.do(http.MethodGet, o.resource, "", "", "")
	m := regexp.MustCompile(`resource_metadata="([^"]+)"`).FindStringSubmatch(res.Header.Get("WWW-Authenticate"))
	if res.StatusCode != http.StatusUnauthorized || m == nil {
		t.Fatalf("challenge = %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	var prm struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	c.json(http.MethodGet, m[1], "", "", "", http.StatusOK, &prm)
	if prm.Resource != o.resource || len(prm.Servers) != 1 {
		t.Fatalf("metadata = %+v", prm)
	}

	// 2. Authorization server metadata (RFC 8414).
	var meta struct {
		Authorize string `json:"authorization_endpoint"`
		Token     string `json:"token_endpoint"`
		Register  string `json:"registration_endpoint"`
	}
	c.json(http.MethodGet, prm.Servers[0]+"/.well-known/oauth-authorization-server", "", "", "", http.StatusOK, &meta)

	// 3. Dynamic client registration (RFC 7591) and a signed-in user.
	var reg struct {
		ClientID string `json:"client_id"`
	}
	c.json(http.MethodPost, meta.Register, "application/json",
		`{"client_name":"test","redirect_uris":["`+redirectURI+`"],"token_endpoint_auth_method":"none"}`,
		o.registrationToken, http.StatusCreated, &reg)
	if res, out := c.do(http.MethodPost, o.issuer+"/auth/email-password/signup", "application/json",
		`{"email":"dev@example.com","password":"twelve-chars-min"}`, ""); res.StatusCode != http.StatusCreated {
		t.Fatalf("signup = %d %s", res.StatusCode, out)
	}

	// 4. Authorization code with PKCE S256 (RFC 7636) bound to the resource (RFC 8707).
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {redirectURI}, "state": {"s1"},
		"scope": {scopeRead}, "resource": {o.resource},
		"code_challenge": {crypto.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	res, out := c.do(http.MethodGet, meta.Authorize+"?"+q.Encode(), "", "", "")
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("authorize = %d %q %s", res.StatusCode, res.Header.Get("Location"), out)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	c.json(http.MethodPost, meta.Token, "application/x-www-form-urlencoded", url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {reg.ClientID},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {o.resource},
	}.Encode(), "", http.StatusOK, &tok)

	// 5. The protected call.
	var who struct {
		Subject string   `json:"subject"`
		Scope   []string `json:"scope"`
	}
	c.json(http.MethodGet, o.resource, "", "", tok.AccessToken, http.StatusOK, &who)
	if who.Subject == "" || len(who.Scope) != 1 || who.Scope[0] != scopeRead {
		t.Fatalf("principal = %+v", who)
	}
}
