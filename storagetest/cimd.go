package storagetest

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
)

// CIMDSuiteStorage is the storage RunCIMDClients needs.
type CIMDSuiteStorage interface {
	theauth.Storage
	theauth.OAuthServerStorage
}

// RunCIMDClients checks that a Client ID Metadata Document client, which has no stored client row,
// can complete an authorization code flow and refresh. It writes signing keys, so give it a fresh
// store.
func RunCIMDClients(t *testing.T, store CIMDSuiteStorage) {
	t.Helper()
	t.Run("AuthorizationCodeFlow", func(t *testing.T) { testCIMDFlow(t, store) })
}

// RunClientGrantCascade checks that deleting a registered client, or the user or organization that
// owns it, removes its authorization codes and refresh tokens.
func RunClientGrantCascade(t *testing.T, store theauth.OAuthServerStorage) {
	t.Helper()
	testClientGrantCascade(t, store)
}

// RunClientIDReuse checks that creating a client drops codes and refresh tokens already stored
// under its client id, which an insert racing an earlier delete can leave behind.
func RunClientIDReuse(t *testing.T, store theauth.OAuthServerStorage) {
	t.Helper()
	testClientIDReuse(t, store)
}

func testClientIDReuse(t *testing.T, store theauth.OAuthServerStorage) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	holder := mkUser(t, userStore(t, store), "reuse-"+newID().String()+"@storagetest.example")
	grants := func(client string) (string, []byte) {
		t.Helper()
		code, id := "reuse-code-"+newID().String(), newID()
		hash := sha256Hash([]byte("reuse-" + id.String()))
		if err := store.InsertAuthorizationCode(ctx, theauth.AuthorizationCode{
			Code: code, ClientID: client, UserID: holder, RedirectURI: "https://example.com/callback",
			Scope: []string{"openid"}, Resource: "https://files.example.com/mcp", CodeChallenge: "x",
			CodeChallengeMethod: "S256", ExpiresAt: now.Add(time.Minute), CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertAuthorizationCode: %v", err)
		}
		if err := store.InsertRefreshToken(ctx, theauth.RefreshToken{
			ID: id, Hash: hash, FamilyID: newID(), ClientID: client, UserID: &holder,
			Scope: []string{"openid"}, Resource: "https://files.example.com/mcp", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("InsertRefreshToken: %v", err)
		}
		return code, hash
	}
	register := func(client string) error {
		_, err := store.InsertOAuthClient(ctx, theauth.OAuthClient{
			ID: newID(), ClientID: client, ClientName: client, RedirectURIs: []string{"https://example.com/callback"},
			GrantTypes: []string{theauth.GrantTypeAuthorizationCode}, ResponseTypes: []string{theauth.ResponseTypeCode},
			Scope: "openid", TokenEndpointAuthMethod: theauth.ClientAuthNone, CreatedAt: now,
		})
		return err
	}
	client, other := "Reuse-Client-"+newID().String(), "reuse-other-"+newID().String()
	code, hash := grants(client)
	// Another client id, and one differing only in case, keep their rows.
	otherCode, otherHash := grants(other)
	caseCode, caseHash := grants(strings.ToLower(client))
	if err := register(client); err != nil {
		t.Fatalf("InsertOAuthClient: %v", err)
	}
	if _, err := store.RefreshTokenByHash(ctx, hash); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("leftover refresh token became live: %v", err)
	}
	if _, err := store.ConsumeAuthorizationCode(ctx, code); err == nil {
		t.Fatal("leftover authorization code became live")
	}
	for _, h := range [][]byte{otherHash, caseHash} {
		if _, err := store.RefreshTokenByHash(ctx, h); err != nil {
			t.Fatalf("another client id lost its refresh token: %v", err)
		}
	}
	for _, c := range []string{otherCode, caseCode} {
		if _, err := store.ConsumeAuthorizationCode(ctx, c); err != nil {
			t.Fatalf("another client id lost its code: %v", err)
		}
	}
	// A refused duplicate create removes nothing.
	liveCode, liveHash := grants(client)
	if err := register(client); err == nil {
		t.Fatal("duplicate client id was accepted")
	}
	if _, err := store.RefreshTokenByHash(ctx, liveHash); err != nil {
		t.Fatalf("a refused create removed a refresh token: %v", err)
	}
	if _, err := store.ConsumeAuthorizationCode(ctx, liveCode); err != nil {
		t.Fatalf("a refused create removed a code: %v", err)
	}
}

func testCIMDFlow(t *testing.T, store CIMDSuiteStorage) {
	const resource, redirect = "https://files.example.com/mcp", "https://app.example.com/cb"
	ctx := context.Background()
	var clientID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": clientID, "client_name": "CIMD client", "redirect_uris": []string{redirect},
			"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
			"token_endpoint_auth_method": "none", "scope": "files.read",
		})
	}))
	t.Cleanup(srv.Close)
	// Longer than a 255 character column, with mixed case that must survive the round trip.
	clientID = srv.URL + "/Client/" + strings.Repeat("m", 600)

	key := make([]byte, 32)
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key,
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:                  "https://auth.example.com",
			Resources:               []theauth.ProtectedResource{{Identifier: resource, Scopes: []string{"files.read"}}},
			DisableRotation:         true,
			AllowUnconsentedClients: true,
			CIMD: &theauth.CIMDConfig{
				TrustPolicy: theauth.AllowAnyHTTPS(),
				HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server
				}},
			},
		},
	})
	if err != nil {
		t.Fatalf("theauth.New: %v", err)
	}
	t.Cleanup(a.Close)

	userID := newID()
	user := theauth.User{ID: userID, Email: "cimd-" + userID.String() + "@storagetest.example", CreatedAt: time.Now()}
	if _, err := store.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.StartAuthorize(ctx, theauth.AuthorizeRequest{
		ClientID: clientID, RedirectURI: redirect, ResponseType: "code", Scope: []string{"files.read"}, State: "s",
		CodeChallenge: crypto.CodeChallenge(verifier), CodeChallengeMethod: "S256", Resource: resource,
	}, &user)
	if err != nil {
		t.Fatalf("StartAuthorize: %v", err)
	}
	u, err := url.Parse(res.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := a.ExchangeAuthorizationCode(ctx, theauth.TokenRequest{
		GrantType: theauth.GrantTypeAuthorizationCode, ClientID: clientID, Code: u.Query().Get("code"),
		CodeVerifier: verifier, RedirectURI: redirect,
	})
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("empty token response")
	}
	next, err := a.RefreshAccessToken(ctx, theauth.TokenRequest{
		GrantType: theauth.GrantTypeRefreshToken, ClientID: clientID, RefreshToken: tok.RefreshToken,
	})
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	rt, err := store.RefreshTokenByHash(ctx, crypto.HashToken(next.RefreshToken))
	if err != nil || rt.ClientID != clientID {
		t.Fatalf("stored client id does not round trip: %v", err)
	}
}

func testClientGrantCascade(t *testing.T, store theauth.OAuthServerStorage) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	holder := mkUser(t, userStore(t, store), "cascade-"+newID().String()+"@storagetest.example")

	grants := func(t *testing.T, client string) (string, []byte) {
		t.Helper()
		code := "cascade-code-" + newID().String()
		if err := store.InsertAuthorizationCode(ctx, theauth.AuthorizationCode{
			Code: code, ClientID: client, UserID: holder, RedirectURI: "https://example.com/callback",
			Scope: []string{"openid"}, Resource: "https://files.example.com/mcp", CodeChallenge: "x",
			CodeChallengeMethod: "S256", ExpiresAt: now.Add(time.Minute), CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertAuthorizationCode: %v", err)
		}
		id := newID()
		rt := theauth.RefreshToken{
			ID: id, Hash: sha256Hash([]byte("cascade-" + id.String())), FamilyID: newID(), ClientID: client, UserID: &holder,
			Scope: []string{"openid"}, Resource: "https://files.example.com/mcp", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		}
		if err := store.InsertRefreshToken(ctx, rt); err != nil {
			t.Fatalf("InsertRefreshToken: %v", err)
		}
		return code, rt.Hash
	}
	gone := func(t *testing.T, code string, hash []byte) {
		t.Helper()
		if _, err := store.RefreshTokenByHash(ctx, hash); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("refresh token survived: %v", err)
		}
		if _, err := store.ConsumeAuthorizationCode(ctx, code); err == nil {
			t.Fatal("authorization code survived")
		}
	}
	register := func(t *testing.T, owner theauth.ClientOwner) string {
		t.Helper()
		id := "cascade-client-" + newID().String()
		if _, err := store.InsertOAuthClient(ctx, theauth.OAuthClient{
			ID: newID(), ClientID: id, ClientName: id, RedirectURIs: []string{"https://example.com/callback"},
			GrantTypes: []string{theauth.GrantTypeAuthorizationCode}, ResponseTypes: []string{theauth.ResponseTypeCode},
			Scope: "openid", TokenEndpointAuthMethod: theauth.ClientAuthNone, Owner: owner, CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertOAuthClient: %v", err)
		}
		return id
	}

	t.Run("DeleteClient", func(t *testing.T) {
		client, other := register(t, theauth.ClientOwner{}), register(t, theauth.ClientOwner{})
		code, hash := grants(t, client)
		keptCode, keptHash := grants(t, other)
		if err := store.DeleteOAuthClient(ctx, client); err != nil {
			t.Fatalf("DeleteOAuthClient: %v", err)
		}
		gone(t, code, hash)
		if _, err := store.RefreshTokenByHash(ctx, keptHash); err != nil {
			t.Fatalf("another client lost its refresh token: %v", err)
		}
		if _, err := store.ConsumeAuthorizationCode(ctx, keptCode); err != nil {
			t.Fatalf("another client lost its code: %v", err)
		}
	})

	t.Run("DeleteOwningUser", func(t *testing.T) {
		del, ok := any(store).(theauth.AccountDeleteStorage)
		if !ok {
			t.Skip("storage does not implement AccountDeleteStorage")
		}
		owner := mkUser(t, userStore(t, store), "cascade-owner-"+newID().String()+"@storagetest.example")
		code, hash := grants(t, register(t, theauth.ClientOwner{UserID: &owner}))
		if err := del.DeleteUserCascade(ctx, owner); err != nil {
			t.Fatalf("DeleteUserCascade: %v", err)
		}
		gone(t, code, hash)
	})

	t.Run("DeleteOwningOrganization", func(t *testing.T) {
		orgs, ok := any(store).(theauth.OrganizationStorage)
		if !ok {
			t.Skip("storage does not implement OrganizationStorage")
		}
		orgID := newID()
		if _, err := orgs.InsertOrganization(ctx, theauth.Organization{
			ID: orgID, Name: "cascade", Slug: "cascade-" + strings.ToLower(orgID.String()), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertOrganization: %v", err)
		}
		code, hash := grants(t, register(t, theauth.ClientOwner{OrganizationID: &orgID}))
		if err := orgs.DeleteOrganization(ctx, orgID); err != nil {
			t.Fatalf("DeleteOrganization: %v", err)
		}
		gone(t, code, hash)
	})
}

func userStore(t *testing.T, store any) theauth.UserStorage {
	t.Helper()
	u, ok := store.(theauth.UserStorage)
	if !ok {
		t.Fatal("storage does not implement UserStorage")
	}
	return u
}
