package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// fakeProvider stands in for a real identity provider; no network is used.
type fakeProvider struct{ challenge, verifier *string }

func (fakeProvider) Name() string { return "fake" }

func (p fakeProvider) AuthURL(state, challenge, redirectURI string, _ []string) string {
	*p.challenge = challenge
	return "https://idp.example/authorize?" + url.Values{"state": {state}, "redirect_uri": {redirectURI}}.Encode()
}

func (p fakeProvider) ExchangeCode(_ context.Context, _, verifier, _ string) (*theauth.ProviderToken, error) {
	*p.verifier = verifier
	return &theauth.ProviderToken{AccessToken: "fake-access", TokenType: "Bearer"}, nil
}

func (fakeProvider) UserInfo(context.Context, *theauth.ProviderToken) (*theauth.ProviderUser, error) {
	return &theauth.ProviderUser{ID: "42", Email: "dev@example.com", EmailVerified: true}, nil
}

func TestSocialSignIn(t *testing.T) {
	var challenge, verifier string
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	h, closeAuth, err := newHandler(base, bytes.Repeat([]byte{5}, 32), []theauth.Provider{fakeProvider{&challenge, &verifier}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	srv.Start()
	t.Cleanup(func() { srv.Close(); closeAuth() })

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(target string) (*http.Response, string) {
		t.Helper()
		res, err := c.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}

	res, body := get(base + "/auth/providers/fake/start")
	idp, err := url.Parse(res.Header.Get("Location"))
	if err != nil || idp.Host != "idp.example" || challenge == "" {
		t.Fatalf("start = %d %q %s", res.StatusCode, res.Header.Get("Location"), body)
	}
	back := base + "/auth/providers/fake/callback?" + url.Values{"code": {"c"}, "state": {idp.Query().Get("state")}}.Encode()
	res, body = get(back)
	if res.StatusCode != http.StatusFound || verifier == "" {
		t.Fatalf("callback = %d %s", res.StatusCode, body)
	}
	if res, body = get(base + "/me"); res.StatusCode != http.StatusOK || body != "hello, dev@example.com" {
		t.Fatalf("/me = %d %q", res.StatusCode, body)
	}
}

func TestOnlyConfiguredProviders(t *testing.T) {
	for _, p := range []string{"GITHUB", "GOOGLE", "MICROSOFT", "DISCORD"} {
		t.Setenv(p+"_CLIENT_ID", "")
		t.Setenv(p+"_CLIENT_SECRET", "")
	}
	t.Setenv("GITHUB_CLIENT_ID", "id")
	t.Setenv("GITHUB_CLIENT_SECRET", "secret")
	got := configuredProviders()
	if len(got) != 1 || got[0].Name() != "github" {
		t.Fatalf("providers = %d", len(got))
	}
}
