package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestCovRestDevicePollRefusesSelfRegisteredClient(t *testing.T) {
	h := newDeviceHarness(t, func(c *theauth.AuthorizationServerConfig) { c.AllowAnonymousRegistration = true })
	clientID, _, _ := deviceRegisterAndStart(t, h)
	h.clientID = clientID
	status, body := h.poll("any-device-code")
	if status != http.StatusBadRequest || body["error"] != "unauthorized_client" || body["access_token"] != nil {
		t.Fatalf("%d %v", status, body)
	}
}

func TestCovRestDeviceApprovalPastGrantTTL(t *testing.T) {
	clock := newFakeClock(time.Now())
	h := newDeviceHarness(t, func(c *theauth.AuthorizationServerConfig) {
		c.AllowAnonymousRegistration = true
		c.DeviceAuthorization.AllowSelfRegisteredClients = true
		c.ConsentMaxGrantTTL = time.Minute
		c.Clock = clock
	})
	clientID, status, body := deviceRegisterAndStart(t, h)
	if status != http.StatusOK {
		t.Fatal(status, body)
	}
	h.clientID = clientID
	code, deviceCode := between(body, `"user_code":"`, `"`), between(body, `"device_code":"`, `"`)
	if status, resp := h.decide(code, "approve"); status != http.StatusOK {
		t.Fatal(status, resp)
	}
	clock.Advance(2 * time.Minute)
	pollStatus, resp := h.poll(deviceCode)
	if pollStatus != http.StatusBadRequest || resp["error"] != "invalid_grant" || resp["access_token"] != nil {
		t.Fatalf("%d %v", pollStatus, resp)
	}
}

// ID-JAG redemption by a client that must use DPoP is refused without a proof.
func TestCovRestIDJAGRedeemNeedsDPoPProof(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuers := []theauth.TrustedJWTIssuer{{
		Issuer: jagIDP, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
		AllowedAlgorithms: []string{"ES256"}, SubjectMapper: theauth.SubMapper{},
	}}
	store := memory.New()
	build := func(dpop *theauth.DPoPConfig) *theauth.TheAuth {
		a, err := theauth.New(theauth.Config{
			Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: make([]byte, 32),
			AuthorizationServer: &theauth.AuthorizationServerConfig{
				Issuer:          "https://auth.example.com",
				Resources:       []theauth.ProtectedResource{{Identifier: jagResource, Scopes: []string{"api.read"}}},
				DisableRotation: true,
				IDJAG:           &theauth.IDJAGConfig{},
				DPoP:            dpop,
				JWTBearer: &theauth.JWTBearerConfig{
					TrustedJWTIssuers: issuers, AllowPrivateJWKSNetworks: true,
					ClientAssertionMaxAge: time.Minute, AssertionMaxAge: 5 * time.Minute, ReplayCacheTTL: 10 * time.Minute,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(a.Close)
		return a
	}
	client := confidentialClient(t, build(nil))
	a := build(&theauth.DPoPConfig{RequireDPoPForClients: []string{client.ClientID}})
	assertion := jagAssertion(t, priv, "oauth-id-jag+jwt", func(c map[string]any) { c["client_id"] = client.ClientID })
	resp, err := a.JWTBearerGrant(context.Background(), theauth.TokenRequest{
		GrantType: models.GrantTypeJWTBearer, ClientID: client.ClientID, ClientSecret: client.ClientSecret,
		Resource: jagResource, Scope: []string{"api.read"}, Assertion: assertion,
	}, assertion)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "dpop") || resp.AccessToken != "" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

type covRestAgentLookupFails struct {
	*memory.Store
	fail *bool
	err  error
}

func (s covRestAgentLookupFails) AgentByClientID(ctx context.Context, id string) (*theauth.Agent, error) {
	if *s.fail {
		return nil, s.err
	}
	return s.Store.AgentByClientID(ctx, id)
}

type covRestRevokeFails struct {
	*memory.Store
	fail *bool
	err  error
}

func (s covRestRevokeFails) RevokeRefreshToken(ctx context.Context, hash []byte, reason string) error {
	if *s.fail {
		return s.err
	}
	return s.Store.RevokeRefreshToken(ctx, hash, reason)
}

func covRestInstance(t *testing.T, store theauth.Storage) *theauth.TheAuth {
	t.Helper()
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: make([]byte, 32),
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: policyResource, Scopes: []string{"files.read"}}},
			DisableRotation: true,
			IDJAG:           &theauth.IDJAGConfig{Audiences: []string{jagAudience}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func TestCovRestIDJAGIssueFailsClosedOnAgentLookup(t *testing.T) {
	store, fail, down := memory.New(), false, errors.New("agent store down")
	a := covRestInstance(t, covRestAgentLookupFails{store, &fail, down})
	client := confidentialClient(t, a)
	subject, _ := codeFlow(t, a, store, client, nil)
	fail = true
	resp, err := a.ExchangeToken(context.Background(), theauth.TokenExchangeRequest{
		ClientID: client.ClientID, ClientSecret: client.ClientSecret, SubjectToken: subject.AccessToken,
		RequestedTokenType: theauth.TokenTypeIDJAG, Audience: jagAudience,
	})
	if !errors.Is(err, down) || resp.AccessToken != "" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

func TestCovRestRefreshFailsWhenPriorTokenCannotBeRevoked(t *testing.T) {
	store, fail, down := memory.New(), false, errors.New("revoke failed")
	a := covRestInstance(t, covRestRevokeFails{store, &fail, down})
	client := confidentialClient(t, a)
	tok, _ := codeFlow(t, a, store, client, nil)
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token")
	}
	fail = true
	resp, err := a.RefreshAccessToken(context.Background(), theauth.TokenRequest{
		GrantType: theauth.GrantTypeRefreshToken, ClientID: client.ClientID, ClientSecret: client.ClientSecret,
		RefreshToken: tok.RefreshToken,
	})
	if !errors.Is(err, down) || resp.AccessToken != "" || resp.RefreshToken != "" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

// An agent whose client may not use a detail type cannot obtain it by exchanging a user's token.
func TestCovRestExchangeRefusesDetailTypeClientMayNotUse(t *testing.T) {
	ctx := context.Background()
	fx := newExchangeFixture(t, withRAR("payment", "account"))
	subject, user := codeFlow(t, fx.a, fx.store, confidentialClient(t, fx.a), func(r *theauth.AuthorizeRequest) {
		r.Resource = exchangeResource
		r.AuthorizationDetails = `[{"type":"payment"}]`
	})
	fx.user = user
	_, secret, _ := fx.agent(t, fx.own(), nil)
	client, err := fx.store.OAuthClientByClientID(ctx, secret.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	client.AuthorizationDetailsTypes = []string{"account"}
	if _, err := fx.store.UpdateOAuthClient(ctx, *client); err != nil {
		t.Fatal(err)
	}
	resp, err := fx.exchange(secret, subject.AccessToken)
	if !errors.Is(err, theauth.ErrOAuthInvalidAuthorizationDetails) || resp.AccessToken != "" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}
