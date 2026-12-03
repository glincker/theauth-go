package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
)

// ecFoothold is what an account holds besides its password and sessions.
type ecFoothold struct {
	name       string
	passkey    theauth.ULID
	oauth      string
	token      theauth.ULID
	app        theauth.RegisteredClient
	appRefresh string
}

func ecPlant(f *caFixture, u theauth.User, name string) ecFoothold {
	f.t.Helper()
	ctx := context.Background()
	now := time.Now()
	h := ecFoothold{name: name, passkey: newULIDForTest(), oauth: name + "-idp", app: f.client(name)}
	if _, err := f.store.InsertWebAuthnCredential(ctx, theauth.WebAuthnCredential{
		ID: h.passkey, UserID: u.ID, CredentialID: []byte("cred-" + name), PublicKey: []byte("pk"), Name: name, CreatedAt: now,
	}); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.store.UpsertOAuthAccount(ctx, theauth.OAuthAccount{
		ID: newULIDForTest(), UserID: u.ID, Provider: h.oauth, ProviderUserID: name, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		f.t.Fatal(err)
	}
	_, tok, err := f.a.MintAPIToken(ctx, theauth.MintAPITokenInput{OwnerID: u.ID, OwnerKind: theauth.OwnerKindUser, Name: name, Abilities: []string{"read"}})
	if err != nil {
		f.t.Fatal(err)
	}
	h.token = tok.ID
	h.appRefresh = f.connect(u, h.app).RefreshToken
	return h
}

func ecEnrollTOTP(f *caFixture, u theauth.User) {
	f.t.Helper()
	ctx := context.Background()
	now := time.Now()
	if err := f.store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: u.ID, SecretEnc: []byte("secret"), CreatedAt: now}); err != nil {
		f.t.Fatal(err)
	}
	if err := f.store.ConfirmTOTPSecret(ctx, u.ID, now); err != nil {
		f.t.Fatal(err)
	}
}

func ecRecoveryCodes(f *caFixture, u theauth.User) {
	f.t.Helper()
	if err := f.store.InsertRecoveryCodes(context.Background(), []theauth.RecoveryCode{
		{ID: newULIDForTest(), UserID: u.ID, CodeHash: []byte("hash"), CreatedAt: time.Now()},
	}); err != nil {
		f.t.Fatal(err)
	}
}

func ecHas(f *caFixture, u theauth.User, h ecFoothold) (passkey, oauth, token, app bool) {
	f.t.Helper()
	ctx := context.Background()
	creds, err := f.store.WebAuthnCredentialsByUserID(ctx, u.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, c := range creds {
		passkey = passkey || c.ID == h.passkey
	}
	accts, err := f.store.OAuthAccountsByUserID(ctx, u.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, a := range accts {
		oauth = oauth || a.Provider == h.oauth
	}
	tokens, err := f.a.ListAPITokens(ctx, u.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, t := range tokens {
		token = token || (t.ID == h.token && t.RevokedAt == nil)
	}
	for _, a := range f.apps(u) {
		app = app || a.ClientID == h.app.ClientID
	}
	return passkey, oauth, token, app
}

func newECFootholdFixture(t *testing.T) (*caFixture, *snSink, theauth.User) {
	t.Helper()
	sink := &snSink{}
	f := newCAFixture(t, func(c *theauth.Config) {
		c.EmailSender = sink
		c.EmailChange = &theauth.EmailChangeConfig{}
		c.APITokens = &theauth.APITokensConfig{UserAbilities: func(context.Context, *theauth.User) ([]string, error) {
			return []string{"read"}, nil
		}}
	})
	u, _ := f.user("ec-foot@example.test")
	if err := f.store.MarkEmailVerified(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.UserByID(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return f, sink, *got
}

// ecChange runs a change, calling between after the request and returning the undo token.
func ecChange(f *caFixture, sink *snSink, u theauth.User, between func()) (undo string) {
	f.t.Helper()
	ctx := context.Background()
	tok, err := f.a.IssueSessionByUserID(ctx, u.ID, "ua", "127.0.0.1")
	if err != nil {
		f.t.Fatal(err)
	}
	sess, _, err := testutil.ValidateSessionForTest(f.a, ctx, tok)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.a.RequestEmailChange(ctx, *sess, ecNew); err != nil {
		f.t.Fatal(err)
	}
	fx := snFixture{a: f.a, sink: sink}
	confirm := ecToken(f.t, ecMails(fx), ecNew, ecConfirm)
	time.Sleep(2 * time.Millisecond)
	between()
	if _, err := f.a.ConfirmEmailChange(ctx, confirm); err != nil {
		f.t.Fatal(err)
	}
	return ecToken(f.t, ecMails(fx), u.Email, ecUndo)
}

func TestEmailChangeUndoRemovesCredentialsAddedSince(t *testing.T) {
	ctx := context.Background()
	f, sink, u := newECFootholdFixture(t)
	old := ecPlant(f, u, "before")
	time.Sleep(5 * time.Millisecond)
	var during ecFoothold
	undo := ecChange(f, sink, u, func() { during = ecPlant(f, u, "between") })
	after := ecPlant(f, u, "after")
	ecEnrollTOTP(f, u)
	ecRecoveryCodes(f, u)

	if err := f.a.UndoEmailChange(ctx, undo); err != nil {
		t.Fatal(err)
	}
	if p, o, k, a := ecHas(f, u, old); !p || !o || !k || !a {
		t.Fatalf("an earlier credential was removed: passkey=%v oauth=%v token=%v app=%v", p, o, k, a)
	}
	for _, h := range []ecFoothold{during, after} {
		if p, o, k, a := ecHas(f, u, h); p || o || k || a {
			t.Fatalf("%s survived the undo: passkey=%v oauth=%v token=%v app=%v", h.name, p, o, k, a)
		}
		if _, err := f.refresh(h.app, h.appRefresh); err == nil {
			t.Fatalf("%s refresh token still works", h.name)
		}
	}
	if _, err := f.store.TOTPSecretByUserID(ctx, u.ID); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("totp enrolled after the request survived: %v", err)
	}
	if n, err := f.store.CountUnusedRecoveryCodes(ctx, u.ID); err != nil || n != 0 {
		t.Fatalf("recovery codes = %d, %v", n, err)
	}
}

// An authenticator that predates the change stays. Recovery codes cannot be dated, so all go.
func TestEmailChangeUndoKeepsEarlierTOTP(t *testing.T) {
	ctx := context.Background()
	f, sink, u := newECFootholdFixture(t)
	ecEnrollTOTP(f, u)
	ecRecoveryCodes(f, u)
	time.Sleep(5 * time.Millisecond)
	undo := ecChange(f, sink, u, func() {})
	if err := f.a.UndoEmailChange(ctx, undo); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.TOTPSecretByUserID(ctx, u.ID); err != nil {
		t.Fatalf("earlier totp removed: %v", err)
	}
	if n, err := f.store.CountUnusedRecoveryCodes(ctx, u.ID); err != nil || n != 0 {
		t.Fatalf("recovery codes = %d, %v", n, err)
	}
}
