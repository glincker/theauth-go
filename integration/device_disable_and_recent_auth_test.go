package integration

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestDeviceTokenRefusedForDisabledUser(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	a, err := theauth.New(theauth.Config{Storage: st, BaseURL: "http://localhost", AccountState: true, APITokens: &theauth.APITokensConfig{
		UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return []string{"read"}, nil },
		Device:        &theauth.DeviceConfig{Interval: time.Millisecond}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	u, err := st.CreateUser(ctx, theauth.User{Email: "bob@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := a.StartDeviceAuth(ctx, theauth.StartDeviceAuthInput{ClientName: "cli", Abilities: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DecideDeviceRequest(ctx, &u, "127.0.0.1", s.UserCode, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.DisableUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RedeemDeviceCode(ctx, s.DeviceCode); !errors.Is(err, theauth.ErrDeviceDenied) {
		t.Fatalf("redeem after disable: %v, want ErrDeviceDenied", err)
	}
}

func TestRequireRecentAuthForFactorChanges(t *testing.T) {
	key := make([]byte, 32)
	routes := []struct{ method, path string }{
		{"DELETE", "/auth/totp/"},
		{"POST", "/auth/totp/recovery-codes"},
		{"POST", "/auth/totp/enroll/begin"},
		{"POST", "/auth/totp/enroll/finish"},
		{"POST", "/auth/webauthn/register/begin"},
		{"POST", "/auth/webauthn/register/finish"},
		{"DELETE", "/auth/webauthn/credentials/x"},
	}
	for _, maxAge := range []time.Duration{0, time.Minute} {
		f := newSessFixture(t, func(c *theauth.Config) {
			c.EncryptionKey = key
			c.TOTP = &theauth.TOTPConfig{Issuer: "t"}
			c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "t", RPOrigins: []string{"http://localhost"}}
			c.RequireRecentAuthForFactorChanges = maxAge
		})
		f.seed(t, f.user, "tok-old", seedOpts{age: 10 * time.Minute})
		for _, rt := range routes {
			resp, body := f.do(t, rt.method, rt.path, "tok-old", nil)
			refused := resp.StatusCode == http.StatusForbidden
			if refused != (maxAge > 0) {
				t.Errorf("maxAge=%s %s %s = %d %s", maxAge, rt.method, rt.path, resp.StatusCode, body)
			}
		}
	}
}

func TestNegativeRecentAuthForFactorChangesRejected(t *testing.T) {
	_, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", RequireRecentAuthForFactorChanges: -time.Second})
	if err == nil {
		t.Fatal("negative RequireRecentAuthForFactorChanges must be rejected")
	}
}

func TestLinkSessionIsNotRecentAuth(t *testing.T) {
	ctx := context.Background()
	f := newSessFixture(t, func(c *theauth.Config) {
		c.SessionLinks = &theauth.SessionLinksConfig{CredentialChecker: theauth.CredentialCheckerFunc(func(context.Context, string) error { return nil })}
	})
	link, _, err := f.a.MintSessionLink(ctx, theauth.MintSessionLinkInput{UserID: f.user.ID})
	if err != nil {
		t.Fatal(err)
	}
	tok, sess, err := f.a.ConsumeSessionLink(ctx, link, "ua", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, "GET", "/sensitive", tok, nil); code != http.StatusForbidden {
		t.Fatalf("link session = %d, want 403", code)
	}
	rotated, _, err := f.a.RotateSession(ctx, sess)
	if err != nil {
		t.Fatal(err)
	}
	if code := f.status(t, "GET", "/sensitive", rotated, nil); code != http.StatusForbidden {
		t.Fatalf("rotated link session = %d, want 403", code)
	}
}

func TestDisableUserRevokesConnectedApps(t *testing.T) {
	ctx := context.Background()
	f := newCAFixture(t, func(c *theauth.Config) { c.AccountState = true })
	u, _ := f.user("apps@example.com")
	c := f.client("app")
	tok := f.connect(u, c)
	if err := f.a.DisableUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.a.EnableUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.refresh(c, tok.RefreshToken); err == nil {
		t.Fatal("refresh token survived disable and enable")
	}
}
