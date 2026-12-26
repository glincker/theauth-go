package as_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/go-chi/chi/v5"
)

func TestCIBAHonorsClientGrantAndScopes(t *testing.T) {
	a, _ := newCIBAASInstance(t, &testAuthDevice{})
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	h := &deviceHarness{t: t, srv: srv}
	register := func(body string) theauth.RegisteredClient {
		return registerClientBody(t, srv, "ciba-test-token", body)
	}
	ciba := register(`{"client_name":"c","grant_types":["urn:openid:params:grant-type:ciba"],"scope":"files.read"}`)
	plain := register(`{"client_name":"p","grant_types":["client_credentials"]}`)

	cases := []struct {
		name   string
		client theauth.RegisteredClient
		scope  string
		status int
		errStr string
	}{
		{"registered scope", ciba, "files.read", http.StatusOK, ""},
		{"scope not registered", ciba, "files.write", http.StatusBadRequest, "invalid_scope"},
		{"scope outside the catalog", ciba, "admin", http.StatusBadRequest, "invalid_scope"},
		{"grant not registered", plain, "files.read", http.StatusBadRequest, "unauthorized_client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := h.postForm("/oauth/bc-authorize", url.Values{
				"client_id": {tc.client.ClientID}, "client_secret": {tc.client.ClientSecret},
				"login_hint": {"u@example.com"}, "scope": {tc.scope},
			}, false)
			got, _ := body["error"].(string)
			if code != tc.status || got != tc.errStr {
				t.Fatalf("got %d %v, want %d %s", code, body, tc.status, tc.errStr)
			}
		})
	}
}

func TestDeviceStartHonorsRegisteredScopes(t *testing.T) {
	h := newDeviceHarness(t)
	id := h.register(`{"client_name":"ro","grant_types":["urn:ietf:params:oauth:grant-type:device_code"],"scope":"files.read","token_endpoint_auth_method":"none"}`)
	code, body := h.postForm("/oauth/device_authorization", url.Values{
		"client_id": {id}, "scope": {"files.write"}, "resource": {"https://files.example.com/mcp"},
	}, false)
	if code != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("got %d %v", code, body)
	}
}

func registerClientBody(t *testing.T, srv *httptest.Server, token, body string) theauth.RegisteredClient {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var rc theauth.RegisteredClient
	if resp.StatusCode != http.StatusCreated || json.NewDecoder(resp.Body).Decode(&rc) != nil {
		t.Fatalf("register: status %d", resp.StatusCode)
	}
	return rc
}
