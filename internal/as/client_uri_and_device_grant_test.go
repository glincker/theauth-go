package as_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
)

func TestScriptURIs(t *testing.T) {
	dec := &theauth.ConsentDecision{Action: theauth.ConsentDeny}
	e := newConsentEnv(t, dec, func(c *theauth.AuthorizationServerConfig) { c.AllowAnonymousRegistration = true })
	for _, req := range []theauth.ClientRegistrationRequest{
		{LogoURI: "javascript:alert(1)"}, {PolicyURI: "javascript:alert(1)"}, {TosURI: "data:text/html,x"},
	} {
		req.RedirectURIs = []string{consentCB}
		if _, err := e.a.RegisterClient(context.Background(), req, true); err == nil {
			t.Errorf("registered %+v", req)
		}
	}
	// A client stored before the check is filtered on the way to the handler.
	c, err := e.a.RegisterClient(context.Background(), theauth.ClientRegistrationRequest{RedirectURIs: []string{consentCB}}, true)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := e.store.OAuthClientByClientID(context.Background(), c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	stored.PolicyURI, stored.TosURI, stored.LogoURI = "javascript:alert(1)", "https://a.test/tos", "data:x,y"
	if _, err := e.store.UpdateOAuthClient(context.Background(), *stored); err != nil {
		t.Fatal(err)
	}
	_, err = e.a.StartAuthorize(context.Background(), theauth.AuthorizeRequest{ClientID: c.ClientID, RedirectURI: consentCB,
		ResponseType: "code", Scope: []string{"files.read"}, State: "s", CodeChallenge: crypto.CodeChallenge(e.verifier),
		CodeChallengeMethod: "S256", Resource: "https://files.example.com/mcp"}, &e.user)
	if err != nil || len(e.seen) != 1 {
		t.Fatal(err, len(e.seen))
	}
	got := e.seen[0].Client
	if got.PolicyURI != "" || got.LogoURI != "" || got.TosURI != "https://a.test/tos" {
		t.Fatalf("handler got %+v", got)
	}
}

func deviceRegisterAndStart(t *testing.T, h *deviceHarness) (clientID string, status int, body string) {
	t.Helper()
	c, err := h.auth.RegisterClient(context.Background(), theauth.ClientRegistrationRequest{ClientName: "Deploy CLI",
		GrantTypes: []string{theauth.GrantTypeDeviceCode}, TokenEndpointAuthMethod: "none"}, true)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.PostForm(h.srv.URL+"/oauth/device_authorization", url.Values{"client_id": {c.ClientID}, "scope": {"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return c.ClientID, resp.StatusCode, string(b)
}

func TestDeviceRefusesSelfRegisteredClients(t *testing.T) {
	h := newDeviceHarness(t, func(c *theauth.AuthorizationServerConfig) { c.AllowAnonymousRegistration = true })
	if _, status, body := deviceRegisterAndStart(t, h); status != http.StatusBadRequest || !strings.Contains(body, "unauthorized_client") {
		t.Fatalf("%d %s", status, body)
	}
}

func TestDeviceGrantCappedByConsentMaxGrantTTL(t *testing.T) {
	h := newDeviceHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.AllowAnonymousRegistration = true
		c.DeviceAuthorization.AllowSelfRegisteredClients = true
		c.ConsentMaxGrantTTL = 2 * time.Minute
	})
	clientID, status, body := deviceRegisterAndStart(t, h)
	if status != http.StatusOK {
		t.Fatal(status, body)
	}
	code, dc := between(body, `"user_code":"`, `"`), between(body, `"device_code":"`, `"`)
	req, _ := http.NewRequest("POST", h.srv.URL+"/oauth/device", strings.NewReader(`{"user_code":"`+code+`","action":"approve"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(h.cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	resp, err = http.PostForm(h.srv.URL+"/oauth/token", url.Values{"grant_type": {theauth.GrantTypeDeviceCode}, "device_code": {dc}, "client_id": {clientID}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	exp := between(string(b)+"}", `"expires_in":`, ",")
	n, err := time.ParseDuration(strings.TrimRight(exp, "}\n") + "s")
	if resp.StatusCode != http.StatusOK || err != nil || n > 2*time.Minute {
		t.Fatalf("%d %s %v", resp.StatusCode, b, err)
	}
}

func between(s, a, b string) string {
	_, s, _ = strings.Cut(s, a)
	s, _, _ = strings.Cut(s, b)
	return s
}
