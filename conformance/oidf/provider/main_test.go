package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The suite takes minutes in Docker, so this keeps the provider's own login and code flow honest.
func TestProviderCodeFlow(t *testing.T) {
	for _, shim := range []bool{true, false} {
		t.Run(map[bool]string{true: "shim", false: "strict"}[shim], func(t *testing.T) {
			var handler http.Handler
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
			defer srv.Close()
			h, cfg, closeFn, err := build(context.Background(), options{issuer: srv.URL, suiteBase: "https://suite.test", alias: "a", pkceShim: shim})
			if err != nil {
				t.Fatal(err)
			}
			defer closeFn()
			handler = h
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				Client struct {
					ID     string `json:"client_id"`
					Secret string `json:"client_secret"`
				} `json:"client"`
				Browser []struct {
					Tasks []struct {
						Commands [][]any `json:"commands"`
					} `json:"tasks"`
				} `json:"browser"`
			}
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatal(err)
			}
			password, _ := parsed.Browser[0].Tasks[0].Commands[2][3].(string)

			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{
				Jar:           jar,
				Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			location := func(resp *http.Response, err error) *url.URL {
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				u, err := url.Parse(resp.Header.Get("Location"))
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			authorize := "/oauth/authorize?" + url.Values{
				"client_id": {parsed.Client.ID}, "redirect_uri": {"https://suite.test/test/a/a/callback"},
				"response_type": {"code"}, "scope": {"openid"}, "state": {"s"},
			}.Encode()
			resp, err := client.Get(srv.URL + authorize)
			if !shim {
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("request without PKCE: status %d", resp.StatusCode)
				}
				return
			}
			login := location(resp, err)
			if login.Path != loginPath {
				t.Fatalf("anonymous authorize went to %s", login)
			}
			back := location(client.PostForm(srv.URL+loginPath, url.Values{"email": {userEmail}, "password": {password}, "next": {login.Query().Get("next")}}))
			code := location(client.Get(srv.URL + back.String())).Query().Get("code")
			if code == "" {
				t.Fatalf("no code after sign in, next was %s", back)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://suite.test/test/a/a/callback"}}
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/oauth/token", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(parsed.Client.ID, parsed.Client.Secret)
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			var tok struct {
				IDToken string `json:"id_token"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.IDToken == "" {
				t.Fatalf("token: status %d err %v", resp.StatusCode, err)
			}
		})
	}
}

func TestLocalPathStaysOnOrigin(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/oauth/authorize?a=1", "/oauth/authorize?a=1"},
		{"https://evil.test/", "/"},
		{"//evil.test", "/"},
		{`/\evil.test`, "/"},
		{"", "/"},
	}
	for _, tc := range tests {
		if got := localPath(tc.in); got != tc.want {
			t.Errorf("localPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
