package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	internalas "github.com/glincker/theauth-go/v2/internal/as"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestDisabledUserGetsNoNewTokens(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	a, err := theauth.New(theauth.Config{Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key, AccountState: true,
		AuthorizationServer: &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com", DisableRotation: true,
			Resources: []theauth.ProtectedResource{{Identifier: exchangeResource, Scopes: []string{"files.read"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	client := confidentialClient(t, a)
	tok, user := codeFlow(t, a, store, client, func(r *theauth.AuthorizeRequest) { r.Resource = exchangeResource })
	verifier, _ := crypto.NewCodeVerifier()
	res, err := a.StartAuthorize(ctx, theauth.AuthorizeRequest{ClientID: client.ClientID, RedirectURI: "https://app.example.com/cb", ResponseType: "code",
		Scope: []string{"files.read"}, State: "s", CodeChallenge: crypto.CodeChallenge(verifier), CodeChallengeMethod: "S256", Resource: exchangeResource}, &user)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DisableUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	refresh := theauth.TokenRequest{GrantType: theauth.GrantTypeRefreshToken, ClientID: client.ClientID, ClientSecret: client.ClientSecret, RefreshToken: tok.RefreshToken}
	if _, err := a.RefreshAccessToken(ctx, refresh); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("refresh after disable: %v", err)
	}
	_, err = a.ExchangeAuthorizationCode(ctx, theauth.TokenRequest{GrantType: theauth.GrantTypeAuthorizationCode, ClientID: client.ClientID,
		ClientSecret: client.ClientSecret, Code: codeFromRedirect(t, res.RedirectURL), CodeVerifier: verifier, RedirectURI: "https://app.example.com/cb"})
	if !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("code after disable: %v", err)
	}
	// The refusal does not spend the refresh token.
	if err := a.EnableUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RefreshAccessToken(ctx, refresh); err != nil {
		t.Fatalf("refresh after enable: %v", err)
	}
}

func TestRegistrationTokenScopesStoredWhenOmitted(t *testing.T) {
	ctx := context.Background()
	h := newDeviceHarness(t)
	_, raw, err := h.auth.CreateRegistrationToken(ctx, theauth.CreateRegistrationTokenInput{Scopes: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	code, body := h.registerWith(raw, `{"client_name":"x","redirect_uris":["https://app.example.com/cb"],"token_endpoint_auth_method":"none"}`)
	if code != http.StatusCreated || body["scope"] != "files.read" {
		t.Fatalf("register: %d scope=%v", code, body["scope"])
	}
}

func TestAuthorizeAndPAREnforceClientScope(t *testing.T) {
	for _, optOut := range []bool{false, true} {
		a, store := newAgentASInstance(t, func(c *theauth.AuthorizationServerConfig) {
			c.ClientCompat.AllowScopesOutsideRegistration = optOut
			c.PAR = &theauth.PARConfig{}
		})
		ctx := context.Background()
		reg, err := a.RegisterClient(ctx, theauth.ClientRegistrationRequest{RedirectURIs: []string{"https://app.example.com/cb"},
			TokenEndpointAuthMethod: theauth.ClientAuthSecretBasic, Scope: "files.read"}, false)
		if err != nil {
			t.Fatal(err)
		}
		user := theauth.User{ID: ulid.New(), Email: "s@example.com"}
		if _, err := store.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
		v, _ := crypto.NewCodeVerifier()
		req := theauth.AuthorizeRequest{ClientID: reg.ClientID, RedirectURI: "https://app.example.com/cb", ResponseType: "code", State: "s",
			Scope: []string{"files.write"}, CodeChallenge: crypto.CodeChallenge(v), CodeChallengeMethod: "S256", Resource: exchangeResource}
		_, aerr := a.StartAuthorize(ctx, req, &user)
		if optOut != (aerr == nil) || (!optOut && !errors.Is(aerr, theauth.ErrOAuthInvalidScope)) {
			t.Fatalf("authorize optOut=%v: %v", optOut, aerr)
		}
		r := chi.NewRouter()
		a.Mount(r)
		srv := httptest.NewServer(r)
		t.Cleanup(srv.Close)
		resp, err := http.PostForm(srv.URL+"/oauth/par", url.Values{"client_id": {reg.ClientID}, "client_secret": {reg.ClientSecret},
			"response_type": {"code"}, "redirect_uri": {req.RedirectURI}, "state": {"s"}, "scope": {"files.write"}, "resource": {exchangeResource},
			"code_challenge": {req.CodeChallenge}, "code_challenge_method": {"S256"}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if want := map[bool]int{false: http.StatusBadRequest, true: http.StatusCreated}[optOut]; resp.StatusCode != want {
			t.Fatalf("par optOut=%v: %d want %d", optOut, resp.StatusCode, want)
		}
	}
}

func TestIDJAGRefusesDelegatedAndDisabledSubjects(t *testing.T) {
	ctx := context.Background()
	fx := newExchangeFixture(t, func(c *theauth.AuthorizationServerConfig) {
		c.IDJAG = &theauth.IDJAGConfig{Audiences: []string{jagAudience}}
	})
	_, sec, _ := fx.agent(t, fx.own(), nil)
	tok, err := fx.exchange(sec, fx.subject)
	if err != nil {
		t.Fatal(err)
	}
	jag := func(id, secret, subject string) error {
		_, err := fx.a.ExchangeToken(ctx, theauth.TokenExchangeRequest{ClientID: id, ClientSecret: secret, SubjectToken: subject,
			SubjectTokenType: theauth.TokenTypeAccessToken, RequestedTokenType: theauth.TokenTypeIDJAG, Audience: jagAudience, Scope: []string{"files.read"}})
		return err
	}
	if err := jag(sec.ClientID, sec.Secret, tok.AccessToken); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("delegated subject: %v", err)
	}
	client := confidentialClient(t, fx.a)
	own := userTokenForDelegation(t, fx.a, fx.user, client)
	if err := jag(client.ClientID, client.ClientSecret, own); err != nil {
		t.Fatalf("plain subject: %v", err)
	}
	now := time.Now()
	if err := fx.store.SetUserDisabledAt(ctx, fx.user.ID, &now); err != nil {
		t.Fatal(err)
	}
	if err := jag(client.ClientID, client.ClientSecret, own); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("disabled subject: %v", err)
	}
}

func TestRequireDPoPCoversClientCredentialsAndJWTBearer(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	idp, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksServerForECKey(t, &idp.PublicKey)
	userID := ulid.New()
	build := func(required ...string) *theauth.TheAuth {
		a, err := theauth.New(theauth.Config{Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key, AgentIdentity: &theauth.AgentConfig{},
			AuthorizationServer: &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com", DisableRotation: true,
				Resources: []theauth.ProtectedResource{{Identifier: exchangeResource, Scopes: []string{"files.read"}}},
				DPoP:      &theauth.DPoPConfig{RequireDPoPForClients: required},
				JWTBearer: &theauth.JWTBearerConfig{AllowPrivateJWKSNetworks: true, AssertionMaxAge: 5 * time.Minute, ReplayCacheTTL: 10 * time.Minute,
					TrustedJWTIssuers: []theauth.TrustedJWTIssuer{{Issuer: jagIDP, JWKSURL: jwks, AllowedAlgorithms: []string{"ES256"},
						SubjectMapper: fixedMapper{userID}}}}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(a.Close)
		return a
	}
	setup := build()
	_, sec, err := setup.CreateAgent(ctx, theauth.CreateAgentInput{Owner: theauth.AgentOwner{UserID: &userID}, Name: "bot", Scope: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	a := build(sec.ClientID)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const endpoint = "https://auth.example.com/oauth/token"
	for _, grant := range []string{"client_credentials", "jwt-bearer"} {
		call := func(proof string) (theauth.TokenResponse, error) {
			req := theauth.TokenRequest{ClientID: sec.ClientID, ClientSecret: sec.Secret, Resource: exchangeResource, Scope: []string{"files.read"},
				DPoPProof: proof, HTTPMethod: "POST", HTTPURL: endpoint}
			if grant == "client_credentials" {
				return a.ClientCredentialsToken(ctx, req)
			}
			assertion := buildBearerGrantAssertion(t, idp, jagIDP, "https://auth.example.com", "x", ulid.New().String(), time.Now(), time.Now().Add(time.Minute))
			return a.JWTBearerGrant(ctx, req, assertion)
		}
		if _, err := call(""); !errors.Is(err, internalas.ErrDPoPRequired) {
			t.Fatalf("%s without proof: %v", grant, err)
		}
		tok, err := call(makeDPoPProof(t, priv, "POST", endpoint, "", time.Now()))
		if err != nil || tok.TokenType != "DPoP" {
			t.Fatalf("%s with proof: type=%q err=%v", grant, tok.TokenType, err)
		}
		if cnf, _ := decodeJWTPart(t, tok.AccessToken, 1)["cnf"].(map[string]any); cnf["jkt"] == nil {
			t.Fatalf("%s: token is not bound", grant)
		}
	}
}
