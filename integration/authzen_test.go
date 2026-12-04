package integration

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/authzen"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/policy"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

const authzenResource = "https://pdp.example.com"

type authzenEnv struct {
	a     *theauth.TheAuth
	store *memory.Store
	user  theauth.User
	srv   *httptest.Server
}

func newAuthzenEnv(t *testing.T, failClosed bool) *authzenEnv {
	t.Helper()
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "http://localhost", SessionTTL: time.Hour, MagicLinkTTL: time.Minute,
		EncryptionKey: bytes.Repeat([]byte{7}, 32),
		Audit:         &theauth.AuditConfig{FlushInterval: 10 * time.Millisecond, FailClosed: failClosed},
		APITokens: &theauth.APITokensConfig{
			Prefix: "tk",
			UserAbilities: func(context.Context, *theauth.User) ([]string, error) {
				return []string{authzen.AbilityEvaluate, "read"}, nil
			},
		},
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: authzenResource, Scopes: []string{authzen.AbilityEvaluate}}},
			DisableRotation: true,
		},
		AgentIdentity: &theauth.AgentConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	u, err := store.CreateUser(context.Background(), theauth.User{ID: ulid.New(), Email: "pep@x.test", CreatedAt: time.Now(), UpdatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return &authzenEnv{a: a, store: store, user: u}
}

func (e *authzenEnv) mount(t *testing.T, authn authzen.AuthenticateFunc, perIP int, tune ...func(*authzen.MountConfig)) {
	t.Helper()
	doc, err := policy.Parse([]byte(`{"version":"1","statements":[{"effect":"allow","actions":["read"],"resources":["document:*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	cfg := authzen.MountConfig{
		Config: authzen.Config{
			PolicyDecisionPoint: authzenResource,
			Decider:             &authzen.PolicyDecider{Source: authzen.StaticPolicies(doc)},
			Authenticate:        authn,
		},
		RateLimitPerIP: perIP,
	}
	for _, fn := range tune {
		fn(&cfg)
	}
	_, err = authzen.Mount(r, e.a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewServer(r)
	t.Cleanup(e.srv.Close)
}

func (e *authzenEnv) mint(t *testing.T, abilities ...string) (string, theauth.APIToken) {
	t.Helper()
	raw, tok, err := e.a.MintAPIToken(context.Background(), theauth.MintAPITokenInput{OwnerID: e.user.ID, OwnerKind: theauth.OwnerKindUser, Name: "pep", Abilities: abilities})
	if err != nil {
		t.Fatal(err)
	}
	return raw, tok
}

func (e *authzenEnv) call(t *testing.T, bearer, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+authzen.PathEvaluation, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-ID", "rid-1")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(b)), resp.Header
}

const authzenBody = `{"subject":{"type":"user","id":"alice@example.com","properties":{"secret_prop":"zzz"}},` +
	`"action":{"name":"read"},"resource":{"type":"document","id":"1"},"context":{"secret_ctx":"yyy"}}`

func TestAuthZENWithAPITokens(t *testing.T) {
	e := newAuthzenEnv(t, false)
	e.mount(t, authzen.APITokenAuth(e.a, ""), 0)
	good, tok := e.mint(t, authzen.AbilityEvaluate)
	weak, _ := e.mint(t, "read")

	if code, _, h := e.call(t, "", authzenBody); code != 401 || h.Get("X-Request-ID") != "rid-1" {
		t.Fatalf("anonymous: %d %v", code, h)
	}
	if code, _, _ := e.call(t, weak, authzenBody); code != 403 {
		t.Fatalf("token without the ability: %d", code)
	}
	code, body, _ := e.call(t, good, authzenBody)
	if code != 200 || body != `{"decision":true,"context":{"decision_code":"allowed"}}` {
		t.Fatalf("allowed: %d %s", code, body)
	}
	if err := e.a.RevokeAPIToken(context.Background(), tok.ID); err != nil {
		t.Fatal(err)
	}
	if code, _, _ = e.call(t, good, authzenBody); code != 401 {
		t.Fatalf("revoked: %d", code)
	}

	var evs []theauth.AuditEvent
	for deadline := time.Now().Add(2 * time.Second); len(evs) == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		all, _, err := e.a.QueryAudit(context.Background(), theauth.AuditQuery{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range all {
			if ev.Action == authzen.AuditActionEvaluation {
				evs = append(evs, ev)
			}
		}
	}
	if len(evs) != 1 {
		t.Fatalf("audit events: %d", len(evs))
	}
	md := evs[0].Metadata
	if md["decision"] != true || md["caller_id"] != e.user.ID.String() || md["caller_kind"] != authzen.CallerAPIToken || md["action"] != "read" {
		t.Fatalf("metadata %v", md)
	}
	if md["subject_id"] != theauth.HashEmailForAudit("alice@example.com") {
		t.Fatalf("subject id must not be a plain email: %v", md["subject_id"])
	}
	for k, v := range md {
		s, _ := v.(string)
		if strings.Contains(k+s, "secret_") || strings.Contains(s, "yyy") || strings.Contains(s, "zzz") || strings.Contains(s, "alice@") {
			t.Fatalf("metadata leaks %s=%v", k, v)
		}
	}
}

func TestAuthZENWithAccessTokens(t *testing.T) {
	ctx := context.Background()
	e := newAuthzenEnv(t, false)
	reg, err := e.a.RegisterAgent(ctx, theauth.RegisterAgentInput{OwnerID: e.user.ID, Name: "gateway", Scope: []string{authzen.AbilityEvaluate}, Resource: authzenResource})
	if err != nil {
		t.Fatal(err)
	}
	authn, err := authzen.AccessTokenAuth(e.a, authzen.AccessTokenOptions{ClientID: reg.Secret.ClientID, ClientSecret: reg.Secret.Secret, Audience: authzenResource})
	if err != nil {
		t.Fatal(err)
	}
	e.mount(t, authn, 0)
	tok, err := e.a.ClientCredentialsToken(ctx, theauth.TokenRequest{
		GrantType: theauth.GrantTypeClientCredentials, ClientID: reg.Secret.ClientID,
		ClientSecret: reg.Secret.Secret, Resource: authzenResource, Scope: []string{authzen.AbilityEvaluate},
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, body, _ := e.call(t, tok.AccessToken, authzenBody); code != 200 {
		t.Fatalf("access token: %d %s", code, body)
	}
	if code, _, _ := e.call(t, "garbage", authzenBody); code != 401 {
		t.Fatalf("garbage: %d", code)
	}
	if err := e.a.RevokeAgent(ctx, reg.Agent.ID, "incident"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.call(t, tok.AccessToken, authzenBody); code == 200 {
		t.Fatal("revoked agent still gets decisions")
	}
}

func hasFinding(a *theauth.TheAuth, id string) bool {
	for _, f := range a.Doctor(context.Background()).Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestAuthZENRateLimitAndDoctor(t *testing.T) {
	e := newAuthzenEnv(t, false)
	e.mount(t, authzen.APITokenAuth(e.a, ""), 2)
	if hasFinding(e.a, theauth.DoctorAuthZENNoRateLimit) {
		t.Fatal("limited mount flagged")
	}
	var code int
	var h http.Header
	for range 3 {
		code, _, h = e.call(t, "", authzenBody)
	}
	if code != 429 || h.Get("X-Request-ID") != "rid-1" || h.Get("Retry-After") == "" {
		t.Fatalf("limit: %d %v", code, h)
	}

	open := newAuthzenEnv(t, false)
	open.mount(t, authzen.APITokenAuth(open.a, ""), -1, func(c *authzen.MountConfig) { c.EntryBudgetPerCaller = -1 })
	if !hasFinding(open.a, theauth.DoctorAuthZENNoAuthorize) {
		t.Fatal("mount without Authorize not flagged")
	}
	if !hasFinding(open.a, theauth.DoctorAuthZENNoRateLimit) {
		t.Fatal("unlimited mount not flagged")
	}
}

func TestAuthZENAuditFailClosed(t *testing.T) {
	e := newAuthzenEnv(t, true)
	e.mount(t, authzen.APITokenAuth(e.a, ""), 0)
	good, _ := e.mint(t, authzen.AbilityEvaluate)
	e.a.Close()
	if code, body, _ := e.call(t, good, authzenBody); code != 500 || strings.Contains(body, "true") {
		t.Fatalf("unrecorded decision released: %d %s", code, body)
	}
}
