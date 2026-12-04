package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	internalas "github.com/glincker/theauth-go/v2/internal/as"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// par_conformance_test.go pins the RFC 9126 requirements of /oauth/par and the authorize endpoint.

const parIssuer = "https://auth.example.com"

func parForm(clientID, verifier string) url.Values {
	return url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"https://app.example.com/cb"},
		"scope": {"read"}, "state": {"st"}, "code_challenge": {crypto.CodeChallenge(verifier)},
		"code_challenge_method": {"S256"}, "resource": {"https://api.example.com"},
	}
}

// parPost posts a form without an Authorization header.
func parPost(t *testing.T, srv *httptest.Server, form url.Values) (map[string]any, int) {
	t.Helper()
	resp, err := http.PostForm(srv.URL+"/oauth/par", form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	body := map[string]any{}
	_ = json.Unmarshal(raw, &body)
	return body, resp.StatusCode
}

func authorizeGet(t *testing.T, srv *httptest.Server, session string, q url.Values) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/oauth/authorize?"+q.Encode(), nil)
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: session})
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func newVerifier(t *testing.T) string {
	t.Helper()
	v, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// RFC 9126 section 2.1 step 1: the client is authenticated as at the token endpoint.
func TestPARAuthenticatesTheClient(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t)
	confidential := registerClientWithBody(t, srv, baseClientBody())
	public := registerClientWithBody(t, srv, `{"redirect_uris":["https://app.example.com/cb"],"token_endpoint_auth_method":"none"}`)
	v := newVerifier(t)

	if body, status := parPost(t, srv, parForm(confidential.ClientID, v)); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("no secret: %d %v", status, body)
	}
	if body, status := postPAR(t, srv, confidential.ClientID, "wrong", parForm(confidential.ClientID, v)); status != http.StatusUnauthorized {
		t.Fatalf("wrong secret: %d %v", status, body)
	}
	if body, status := parPost(t, srv, parForm("client-unknown", v)); status != http.StatusUnauthorized {
		t.Fatalf("unknown client: %d %v", status, body)
	}
	form := parForm(confidential.ClientID, v)
	form.Set("client_secret", confidential.ClientSecret)
	if body, status := parPost(t, srv, form); status != http.StatusCreated {
		t.Fatalf("client_secret_post: %d %v", status, body)
	}
	if body, status := parPost(t, srv, parForm(public.ClientID, v)); status != http.StatusCreated {
		t.Fatalf("public client: %d %v", status, body)
	}
	// The authenticated client and the pushed client_id must be the same one.
	if body, status := postPAR(t, srv, confidential.ClientID, confidential.ClientSecret, parForm(public.ClientID, v)); status == http.StatusCreated {
		t.Fatalf("pushed for another client: %d %v", status, body)
	}
}

// RFC 9126 section 2: the issuer, token endpoint and PAR endpoint are all valid assertion audiences.
func TestPARClientAssertionAudiences(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: parIssuer, EncryptionKey: make([]byte, 32),
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer: parIssuer, DisableRotation: true, PAR: &theauth.PARConfig{},
			Resources: []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read"}}},
			JWTBearer: &theauth.JWTBearerConfig{AllowPrivateJWKSNetworks: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	clientID := registerPKJWTClient(t, store, jwksServerForECKey(t, &priv.PublicKey))

	for aud, want := range map[string]int{
		parIssuer: http.StatusCreated, parIssuer + "/oauth/token": http.StatusCreated,
		parIssuer + "/oauth/par": http.StatusCreated, "https://other.example.com": http.StatusUnauthorized,
	} {
		form := parForm(clientID, newVerifier(t))
		form.Set("client_assertion_type", models.ClientAssertionTypeJWTBearer)
		form.Set("client_assertion", buildClientAssertion(t, priv, clientID, aud, ulid.New().String(), time.Now(), time.Now().Add(time.Minute)))
		if body, status := parPost(t, srv, form); status != want {
			t.Errorf("aud %s: %d %v, want %d", aud, status, body, want)
		}
	}
}

// RFC 9126 section 2.1 step 2: request_uri must not be pushed, inline or inside a request object.
func TestPARRefusesRequestURI(t *testing.T) {
	_, srv, _, _ := newPARJARASHarness(t)
	priv, jwks, _ := internalas.GenerateECKeyJWK()
	client := registerClientWithBody(t, srv, clientBodyWithJWKS(jwks))
	form := parForm(client.ClientID, newVerifier(t))
	form.Set("request_uri", "urn:ietf:params:oauth:request_uri:abc")
	if body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, form); status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("inline request_uri: %d %v", status, body)
	}
	now := time.Now()
	object := signJWT(t, priv, map[string]any{"alg": "ES256"}, map[string]any{
		"iss": client.ClientID, "aud": parIssuer, "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(),
		"client_id": client.ClientID, "response_type": "code", "redirect_uri": "https://app.example.com/cb",
		"scope": "read", "code_challenge": "x", "code_challenge_method": "S256", "resource": "https://api.example.com",
		"request_uri": "urn:ietf:params:oauth:request_uri:abc",
	})
	if body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, url.Values{"request": {object}, "client_id": {client.ClientID}}); status != http.StatusBadRequest {
		t.Fatalf("request_uri in request object: %d %v", status, body)
	}
}

// RFC 9126 section 3 step 3: a request object cannot name a client other than the authenticated one.
func TestPARRequestObjectForAnotherClient(t *testing.T) {
	_, srv, _, _ := newPARJARASHarness(t)
	priv, jwks, _ := internalas.GenerateECKeyJWK()
	attacker := registerClientWithBody(t, srv, clientBodyWithJWKS(jwks))
	victim := registerClientWithBody(t, srv, baseClientBody())
	object, err := internalas.BuildJARJWT(priv, attacker.ClientID, parIssuer, internalas.AuthorizeRequest{
		ClientID: victim.ClientID, RedirectURI: "https://app.example.com/cb", ResponseType: "code",
		Scope: []string{"read"}, CodeChallenge: "x", CodeChallengeMethod: "S256", Resource: "https://api.example.com",
	}, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	body, status := postPAR(t, srv, attacker.ClientID, attacker.ClientSecret, url.Values{"request": {object}, "client_id": {attacker.ClientID}})
	if status != http.StatusBadRequest {
		t.Fatalf("push for another client: %d %v", status, body)
	}
}

// RFC 9126 section 2.3: a server requiring request objects refuses a plain push.
func TestPARHonoursRequireJAR(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.JAR = &theauth.JARConfig{RequireJAR: true, AcceptedAlgorithms: []string{"ES256"}}
	})
	client := registerClientWithBody(t, srv, baseClientBody())
	body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, parForm(client.ClientID, newVerifier(t)))
	if status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("plain push with RequireJAR: %d %v", status, body)
	}
}

// RFC 9126 section 2.1 step 3: what authorize would refuse is refused at push time.
func TestPARValidatesLikeAuthorize(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) { c.RequireState = true }, withRAR("payment"))
	client := registerClientWithBody(t, srv, baseClientBody())
	form := parForm(client.ClientID, newVerifier(t))
	form.Del("state")
	if body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, form); status != http.StatusBadRequest {
		t.Errorf("missing required state: %d %v", status, body)
	}
	form = parForm(client.ClientID, newVerifier(t))
	form.Set("authorization_details", `[{"type":"unknown"}]`)
	if body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, form); status != http.StatusBadRequest || body["error"] != "invalid_authorization_details" {
		t.Errorf("bad authorization_details: %d %v", status, body)
	}
	form = parForm(client.ClientID, newVerifier(t))
	form.Set("scope", strings.Repeat("x", 1<<17))
	if _, status := postPAR(t, srv, client.ClientID, client.ClientSecret, form); status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized push: %d", status)
	}
}

// RFC 9126 section 2.2: expires_in is a positive integer.
func TestPARExpiresInIsPositive(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.PAR = &theauth.PARConfig{RequestURITTL: 200 * time.Millisecond}
	})
	client := registerClientWithBody(t, srv, baseClientBody())
	body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, parForm(client.ClientID, newVerifier(t)))
	if status != http.StatusCreated || body["expires_in"] != float64(1) {
		t.Fatalf("expires_in: %d %v", status, body)
	}
}

// The request_uri is bound to its client, so authorize needs the matching client_id.
func TestPARAuthorizeNeedsMatchingClientID(t *testing.T) {
	_, srv, _, session := newPARASHarness(t)
	client := registerClientWithBody(t, srv, baseClientBody())
	other := registerClientWithBody(t, srv, baseClientBody())
	push := func() string {
		body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, parForm(client.ClientID, newVerifier(t)))
		if status != http.StatusCreated {
			t.Fatalf("push: %d %v", status, body)
		}
		return body["request_uri"].(string)
	}
	if status, _ := authorizeGet(t, srv, session, url.Values{"request_uri": {push()}}); status != http.StatusBadRequest {
		t.Errorf("without client_id: %d", status)
	}
	if status, _ := authorizeGet(t, srv, session, url.Values{"request_uri": {push()}, "client_id": {other.ClientID}}); status != http.StatusBadRequest {
		t.Errorf("another client: %d", status)
	}
}

// RFC 9126 section 4: with PAR required, a request object sent straight to authorize is refused too.
func TestPARRequiredRefusesDirectRequestObject(t *testing.T) {
	_, srv, _, session := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.PAR = &theauth.PARConfig{RequirePAR: true}
		c.JAR = &theauth.JARConfig{AcceptedAlgorithms: []string{"ES256"}}
	})
	priv, jwks, _ := internalas.GenerateECKeyJWK()
	client := registerClientWithBody(t, srv, clientBodyWithJWKS(jwks))
	object, err := internalas.BuildJARJWT(priv, client.ClientID, parIssuer, internalas.AuthorizeRequest{
		ClientID: client.ClientID, RedirectURI: "https://app.example.com/cb", ResponseType: "code",
		Scope: []string{"read"}, CodeChallenge: "x", CodeChallengeMethod: "S256", Resource: "https://api.example.com",
	}, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := authorizeGet(t, srv, session, url.Values{"client_id": {client.ClientID}, "request": {object}}); status != http.StatusBadRequest {
		t.Fatalf("direct request object: %d", status)
	}
}

// RFC 9126 section 6: one client may be held to PAR while others are not.
func TestPARRequiredPerClient(t *testing.T) {
	a, srv, user, session := newPARASHarness(t)
	strict := registerClientWithBody(t, srv, `{"redirect_uris":["https://app.example.com/cb"],"require_pushed_authorization_requests":true}`)
	if !strict.RequirePushedAuthorizationRequests {
		t.Fatal("registration did not echo require_pushed_authorization_requests")
	}
	open := registerClientWithBody(t, srv, baseClientBody())
	v := newVerifier(t)
	if status, loc := authorizeGet(t, srv, session, parForm(strict.ClientID, v)); status != http.StatusBadRequest {
		t.Fatalf("inline request of a PAR only client: %d %s", status, loc)
	}
	if status, _ := authorizeGet(t, srv, session, parForm(open.ClientID, v)); status != http.StatusFound {
		t.Fatalf("inline request of another client: %d", status)
	}
	body, status := postPAR(t, srv, strict.ClientID, strict.ClientSecret, parForm(strict.ClientID, v))
	if status != http.StatusCreated {
		t.Fatalf("push: %d %v", status, body)
	}
	if code, status := authorizeWithRequestURI(t, srv, session, strict.ClientID, body["request_uri"].(string)); status != http.StatusFound || code == "" {
		t.Fatalf("pushed request: %d", status)
	}
	// The Go API holds the same line: a hand built request is not a pushed one.
	if _, err := a.StartAuthorize(context.Background(), theauth.AuthorizeRequest{
		ClientID: strict.ClientID, RedirectURI: "https://app.example.com/cb", ResponseType: "code", Scope: []string{"read"},
		CodeChallenge: crypto.CodeChallenge(v), CodeChallengeMethod: "S256", Resource: "https://api.example.com",
	}, &user); err == nil {
		t.Fatal("StartAuthorize accepted a request that was not pushed")
	}
}

func TestPARRequiredPerClientNeedsPAR(t *testing.T) {
	_, srv, _, _ := newJARASHarness(t)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth/register",
		strings.NewReader(`{"redirect_uris":["https://app.example.com/cb"],"require_pushed_authorization_requests":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer initial-access-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("registration without PAR: %d", resp.StatusCode)
	}
}

// A signed out user must be able to log in and come back to the pushed request, exactly once.
func TestPARSurvivesLoginRedirect(t *testing.T) {
	_, srv, _, session := newPARASHarness(t)
	client := registerClientWithBody(t, srv, baseClientBody())
	body, status := postPAR(t, srv, client.ClientID, client.ClientSecret, parForm(client.ClientID, newVerifier(t)))
	if status != http.StatusCreated {
		t.Fatalf("push: %d %v", status, body)
	}
	first := body["request_uri"].(string)
	status, loc := authorizeGet(t, srv, "", url.Values{"client_id": {client.ClientID}, "request_uri": {first}})
	if status != http.StatusFound {
		t.Fatalf("signed out authorize: %d", status)
	}
	login, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	next, err := url.Parse(login.Query().Get("next"))
	if err != nil {
		t.Fatal(err)
	}
	status, loc = authorizeGet(t, srv, session, next.Query())
	if status != http.StatusFound || !strings.Contains(loc, "code=") {
		t.Fatalf("return after login: %d %s", status, loc)
	}
	for _, uri := range []string{first, next.Query().Get("request_uri")} {
		if status, _ = authorizeGet(t, srv, session, url.Values{"client_id": {client.ClientID}, "request_uri": {uri}}); status != http.StatusBadRequest {
			t.Errorf("request_uri used twice: %d", status)
		}
	}
}

// The resumed handle does not outlive the login window counted from the push.
func TestPARLoginResumeIsBounded(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.PAR = &theauth.PARConfig{RequestURITTL: time.Second, LoginResumeTTL: 300 * time.Millisecond}
	})
	client := registerClientWithBody(t, srv, baseClientBody())
	body, _ := postPAR(t, srv, client.ClientID, client.ClientSecret, parForm(client.ClientID, newVerifier(t)))
	time.Sleep(400 * time.Millisecond)
	status, loc := authorizeGet(t, srv, "", url.Values{"client_id": {client.ClientID}, "request_uri": {body["request_uri"].(string)}})
	if status != http.StatusBadRequest {
		t.Fatalf("signed out after the window: %d %s", status, loc)
	}
}

func TestPARMetadataRequireFlag(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.PAR = &theauth.PARConfig{RequirePAR: true}
	})
	resp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	if doc["require_pushed_authorization_requests"] != true {
		t.Fatalf("metadata: %v", doc["require_pushed_authorization_requests"])
	}
}

// The per-IP limit answers before a push body is read, so a limited caller costs no parsing.
func TestPARRateLimitRunsBeforeTheBodyIsParsed(t *testing.T) {
	_, srv, _, _ := newPARASHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.RateLimits = &theauth.ASRateLimits{PerIPPerMinute: 1, PerClientPerMinute: -1}
	})
	big := url.Values{"scope": {strings.Repeat("x", 1<<17)}}
	if got := postRaw(t, srv, "/oauth/par", big, nil).StatusCode; got != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized push within budget: %d", got)
	}
	if got := postRaw(t, srv, "/oauth/par", big, nil).StatusCode; got != http.StatusTooManyRequests {
		t.Fatalf("oversized push over budget: %d, want 429", got)
	}
}
