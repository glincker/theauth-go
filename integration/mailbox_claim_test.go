package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

const (
	mbEmail    = "owner@example.com"
	mbPassword = "first-password-123"
)

type mbFixture struct {
	t      *testing.T
	a      *theauth.TheAuth
	store  *memory.Store
	srv    *httptest.Server
	userID theauth.ULID
	early  *http.Cookie // session issued at signup, before any mailbox proof
}

// newMBFixture signs up an unverified password account and gives it one of each credential.
func newMBFixture(t *testing.T, mutate ...func(*theauth.Config)) *mbFixture {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	cfg := theauth.Config{
		Storage: store, BaseURL: "http://localhost", EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
		RateLimitPerIP: 1000, RateLimitPerEmail: 1000,
		Providers: []theauth.Provider{&hardenProvider{user: theauth.ProviderUser{ID: "owner-1", Email: mbEmail, EmailVerified: true}}},
		APITokens: &theauth.APITokensConfig{UserAbilities: func(context.Context, *theauth.User) ([]string, error) {
			return []string{"read"}, nil
		}},
	}
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := theauth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	a.Mount(r)
	f := &mbFixture{t: t, a: a, store: store, srv: httptest.NewServer(r)}
	t.Cleanup(func() { f.srv.Close(); a.Close() })

	user, tok, err := testutil.SignupWithPasswordForTest(a, ctx, mbEmail, mbPassword)
	if err != nil {
		t.Fatal(err)
	}
	f.userID, f.early = user.ID, &http.Cookie{Name: "theauth_session", Value: tok}

	now := time.Now()
	if _, err := store.InsertWebAuthnCredential(ctx, theauth.WebAuthnCredential{
		ID: newULIDForTest(), UserID: user.ID, CredentialID: []byte("early"), PublicKey: []byte("pk"), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: user.ID, SecretEnc: []byte("s"), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfirmTOTPSecret(ctx, user.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertOAuthAccount(ctx, theauth.OAuthAccount{
		ID: newULIDForTest(), UserID: user.ID, Provider: "other", ProviderUserID: "early", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.MintAPIToken(ctx, theauth.MintAPITokenInput{
		OwnerID: user.ID, OwnerKind: theauth.OwnerKindUser, Name: "early", Abilities: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *mbFixture) do(method, path, body string, cookies ...*http.Cookie) int {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (f *mbFixture) magicLink(cookies ...*http.Cookie) {
	f.t.Helper()
	tok, err := testutil.RequestMagicLinkForTest(f.a, context.Background(), mbEmail)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, f.srv.URL+"/auth/magic-link/verify?token="+url.QueryEscape(tok), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = resp.Body.Close()
	// Press the button when the link asks first.
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		req, _ = http.NewRequest(http.MethodPost, f.srv.URL+"/auth/magic-link/verify", strings.NewReader(url.Values{"token": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		if resp, err = noFollow.Do(req); err != nil {
			f.t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("magic link verify: status %d", resp.StatusCode)
	}
}

func (f *mbFixture) oauth(cookies ...*http.Cookie) {
	f.t.Helper()
	state, _, binding := startFlow(f.t, f.srv, "")
	if resp := callback(f.t, f.srv, state, binding); resp.StatusCode >= http.StatusBadRequest {
		f.t.Fatalf("oauth callback: status %d", resp.StatusCode)
	}
}

func (f *mbFixture) reset() {
	f.t.Helper()
	tok, err := testutil.RequestPasswordResetForTest(f.a, context.Background(), mbEmail)
	if err != nil {
		f.t.Fatal(err)
	}
	body := `{"token":"` + tok + `","newPassword":"second-password-456"}`
	if got := f.do(http.MethodPost, "/auth/email-password/reset", body); got != http.StatusOK {
		f.t.Fatalf("reset: status %d", got)
	}
}

// remaining lists which of the signup-time credentials still work.
func (f *mbFixture) remaining() []string {
	f.t.Helper()
	ctx := context.Background()
	var left []string
	if f.do(http.MethodGet, "/auth/me", "", f.early) == http.StatusOK {
		left = append(left, "session")
	}
	if _, _, err := testutil.SigninWithPasswordForTest(f.a, ctx, mbEmail, mbPassword, "ua", "127.0.0.1"); err == nil {
		left = append(left, "password")
	}
	creds, err := f.store.WebAuthnCredentialsByUserID(ctx, f.userID)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(creds) > 0 {
		left = append(left, "passkey")
	}
	if _, err := f.store.TOTPSecretByUserID(ctx, f.userID); err == nil {
		left = append(left, "totp")
	} else if !errors.Is(err, theauth.ErrStorageNotFound) {
		f.t.Fatal(err)
	}
	accts, err := f.store.OAuthAccountsByUserID(ctx, f.userID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, acct := range accts {
		if acct.Provider == "other" {
			left = append(left, "identity")
		}
	}
	tokens, err := f.a.ListAPITokens(ctx, f.userID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, tok := range tokens {
		if tok.RevokedAt == nil {
			left = append(left, "apitoken")
		}
	}
	return left
}

const mbAll = "session,password,passkey,totp,identity,apitoken"

func (f *mbFixture) want(all string) {
	f.t.Helper()
	if got := strings.Join(f.remaining(), ","); got != all {
		f.t.Errorf("credentials left = %q, want %q", got, all)
	}
	u, err := f.store.UserByID(context.Background(), f.userID)
	if err != nil {
		f.t.Fatal(err)
	}
	if u.EmailVerifiedAt == nil {
		f.t.Error("address not marked verified")
	}
}

func TestMagicLinkFirstProofDropsEarlierCredentials(t *testing.T) {
	f := newMBFixture(t)
	f.magicLink()
	f.want("")
}

func TestOAuthFirstProofDropsEarlierCredentials(t *testing.T) {
	f := newMBFixture(t)
	f.oauth()
	f.want("")
	accts, err := f.store.OAuthAccountsByUserID(context.Background(), f.userID)
	if err != nil || len(accts) != 1 || accts[0].Provider != "hard" {
		t.Fatalf("linked providers = %v, %v", accts, err)
	}
}

func TestPasswordResetFirstProofDropsEarlierCredentials(t *testing.T) {
	f := newMBFixture(t)
	f.reset()
	f.want("")
	if _, _, err := testutil.SigninWithPasswordForTest(f.a, context.Background(), mbEmail, "second-password-456", "ua", "127.0.0.1"); err != nil {
		t.Fatalf("new password: %v", err)
	}
}

func TestFirstProofWithSignupSessionKeepsCredentials(t *testing.T) {
	f := newMBFixture(t)
	f.magicLink(f.early)
	f.want(mbAll)
}

func TestProofOnVerifiedAccountKeepsCredentials(t *testing.T) {
	f := newMBFixture(t)
	if err := f.store.MarkEmailVerified(context.Background(), f.userID); err != nil {
		t.Fatal(err)
	}
	f.magicLink()
	f.want(mbAll)
}
