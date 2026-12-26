package integration

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// Each kind of stored credential on its own must make the link ask before it removes anything.
func TestMagicLinkAsksForAnySingleCredential(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	cases := map[string]func(*mbFixture, theauth.ULID) error{
		"none": nil,
		"passkey": func(f *mbFixture, id theauth.ULID) error {
			_, err := f.store.InsertWebAuthnCredential(ctx, theauth.WebAuthnCredential{ID: newULIDForTest(), UserID: id, CredentialID: []byte("one"), PublicKey: []byte("pk"), CreatedAt: now})
			return err
		},
		"totp": func(f *mbFixture, id theauth.ULID) error {
			return f.store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: id, SecretEnc: []byte("s"), CreatedAt: now})
		},
		"identity": func(f *mbFixture, id theauth.ULID) error {
			_, err := f.store.UpsertOAuthAccount(ctx, theauth.OAuthAccount{ID: newULIDForTest(), UserID: id, Provider: "other", ProviderUserID: "one", CreatedAt: now, UpdatedAt: now})
			return err
		},
		"api token": func(f *mbFixture, id theauth.ULID) error {
			_, _, err := f.a.MintAPIToken(ctx, theauth.MintAPITokenInput{OwnerID: id, OwnerKind: theauth.OwnerKindUser, Name: "one", Abilities: []string{"read"}})
			return err
		},
	}
	for name, seed := range cases {
		t.Run(name, func(t *testing.T) {
			f := newMBFixture(t)
			const email = "single@example.com"
			u, err := f.store.CreateUser(ctx, theauth.User{ID: newULIDForTest(), Email: email, CreatedAt: now, UpdatedAt: now})
			if err != nil {
				t.Fatal(err)
			}
			if seed != nil {
				if err := seed(f, u.ID); err != nil {
					t.Fatal(err)
				}
			}
			tok, err := testutil.RequestMagicLinkForTest(f.a, ctx, email)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := noFollow.Get(f.srv.URL + "/auth/magic-link/verify?token=" + url.QueryEscape(tok))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			asked := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html")
			if asked != (seed != nil) {
				t.Fatalf("confirm page shown = %v, status %d", asked, resp.StatusCode)
			}
		})
	}
}

func TestFirstProofEndsPendingOAuthGrants(t *testing.T) {
	ctx := context.Background()
	f := newMBFixture(t)
	now := time.Now()
	uid := f.userID
	if err := f.store.InsertRefreshToken(ctx, theauth.RefreshToken{
		ID: newULIDForTest(), Hash: []byte("rt"), FamilyID: newULIDForTest(), ClientID: "c1", UserID: &uid,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.InsertAuthorizationCode(ctx, theauth.AuthorizationCode{
		Code: "early-code", ClientID: "c1", UserID: uid, CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	f.magicLink()
	got, err := f.store.RefreshTokenByHash(ctx, []byte("rt"))
	if err != nil || got.RevokedAt == nil {
		t.Errorf("refresh token survived: %v", err)
	}
	if _, err := f.store.ConsumeAuthorizationCode(ctx, "early-code"); err == nil {
		t.Error("authorization code survived")
	}
}

type failingCleanupStore struct{ *memory.Store }

func (failingCleanupStore) DeleteTOTPSecret(context.Context, theauth.ULID) error {
	return errors.New("storage down")
}

func TestFailedCleanupLeavesTheAddressUnverified(t *testing.T) {
	ctx := context.Background()
	f := newMBFixture(t, func(c *theauth.Config) { c.Storage = failingCleanupStore{c.Storage.(*memory.Store)} })
	tok, err := testutil.RequestMagicLinkForTest(f.a, ctx, mbEmail)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/auth/magic-link/verify", strings.NewReader(url.Values{"token": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < http.StatusBadRequest || len(resp.Cookies()) != 0 {
		t.Fatalf("signed in after a failed cleanup: status %d", resp.StatusCode)
	}
	u, err := f.store.UserByID(ctx, f.userID)
	if err != nil || u.EmailVerifiedAt != nil {
		t.Fatalf("address marked verified after a failed cleanup: %v", err)
	}
}

func TestMagicLinkConfirmNeedsAToken(t *testing.T) {
	f := newMBFixture(t)
	if got := f.do(http.MethodPost, "/auth/magic-link/verify", "", f.early); got != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", got)
	}
}

type failingFactorStore struct{ *memory.Store }

func (failingFactorStore) TOTPSecretByUserID(context.Context, theauth.ULID) (*theauth.TOTPSecret, error) {
	return nil, errors.New("storage down")
}

// A provider sign-in must not skip the second factor because it could not be read.
func TestOAuthSignInFailsWhenSecondFactorCannotBeRead(t *testing.T) {
	f := newMBFixture(t, func(c *theauth.Config) {
		c.Storage = failingFactorStore{c.Storage.(*memory.Store)}
		c.TOTP = &theauth.TOTPConfig{Issuer: "test"}
		c.KeepCredentialsOnEmailVerification = true
	})
	state, _, binding := startFlow(t, f.srv, "")
	resp := callback(t, f.srv, state, binding)
	if resp.StatusCode < http.StatusBadRequest {
		t.Fatalf("status = %d, want a refusal", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "theauth_session" && c.Value != "" {
			t.Fatal("a session cookie was set")
		}
	}
}
