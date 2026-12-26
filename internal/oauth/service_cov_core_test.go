package oauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/oauth"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type idpProvider struct {
	name    string
	user    oauth.ProviderUser
	refresh string
}

func (p *idpProvider) Name() string                              { return p.name }
func (p *idpProvider) AuthURL(_, _, _ string, _ []string) string { return "https://idp.test/a" }
func (p *idpProvider) ExchangeCode(context.Context, string, string, string) (*oauth.ProviderToken, error) {
	return &oauth.ProviderToken{AccessToken: "a", RefreshToken: p.refresh}, nil
}
func (p *idpProvider) UserInfo(context.Context, *oauth.ProviderToken) (*oauth.ProviderUser, error) {
	u := p.user
	return &u, nil
}

type okSessions struct{ n int }

func (s *okSessions) Issue(context.Context, models.User, string, string) (string, models.Session, error) {
	s.n++
	return "tok", models.Session{}, nil
}

type flow struct {
	store    *memory.Store
	sessions *okSessions
	prov     *idpProvider
	svc      *oauth.Service
	asked    int
	trust    bool
	trustErr error
}

func newFlow(t *testing.T, resolved bool, cfg oauth.Config) *flow {
	t.Helper()
	f := &flow{store: memory.New(), sessions: &okSessions{},
		prov: &idpProvider{name: "corp", user: oauth.ProviderUser{ID: "sub", Email: " Ceo@A.test ", EmailVerified: true}}}
	if resolved {
		cfg.ResolverEmailTrust = func(context.Context, string, string) (bool, error) {
			f.asked++
			return f.trust, f.trustErr
		}
	}
	static := map[string]oauth.Provider{"corp": f.prov}
	if resolved {
		static = nil
	}
	f.svc = oauth.New(static, f.store, "http://localhost", make([]byte, 32), f.sessions, nil, nil, cfg)
	if resolved {
		f.svc.SetLookup(oauth.NewRegistry(nil, &fakeResolver{m: map[string]oauth.Provider{"corp": f.prov}}, false, 0))
	}
	t.Cleanup(f.svc.Stop)
	return f
}

func (f *flow) login(t *testing.T) error {
	t.Helper()
	ctx := context.Background()
	st, err := f.svc.Start(ctx, httptest.NewRequest(http.MethodGet, "http://localhost/", nil), "corp", "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = f.svc.Callback(ctx, "corp", "c", st.State, st.Binding, "ua", "ip")
	return err
}

func (f *flow) existing(t *testing.T, verified bool) models.User {
	t.Helper()
	u := models.User{ID: ulid.New(), Email: "ceo@a.test"}
	if verified {
		now := time.Now()
		u.EmailVerifiedAt = &now
	}
	u, err := f.store.CreateUser(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// refused asserts no session was issued and nothing was linked.
func (f *flow) refused(t *testing.T) {
	t.Helper()
	if f.sessions.n != 0 {
		t.Error("session issued")
	}
	if _, err := f.store.OAuthAccountByProviderUserID(context.Background(), "corp", "sub"); err == nil {
		t.Error("identity linked")
	}
}

func TestResolverProviderCannotTakeOverByEmail(t *testing.T) {
	boom := errors.New("boom")
	for _, trustErr := range []error{nil, boom} {
		f := newFlow(t, true, oauth.Config{})
		f.existing(t, true)
		f.trust, f.trustErr = false, trustErr
		err := f.login(t)
		want := oauth.ErrUnverifiedEmailLink
		if trustErr != nil {
			want = boom
		}
		if !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
		f.refused(t)
	}
}

func TestRefusedAddressCreatesNoAccount(t *testing.T) {
	boom := errors.New("boom")
	for _, trustErr := range []error{nil, boom} {
		f := newFlow(t, true, oauth.Config{})
		f.trustErr = trustErr
		if err := f.login(t); err == nil {
			t.Fatal("sign-in allowed")
		}
		if _, err := f.store.UserByEmail(context.Background(), "ceo@a.test"); err == nil {
			t.Errorf("trustErr=%v: account created", trustErr)
		}
		f.refused(t)
	}
}

func TestProviderWithoutAddressCreatesNoAccount(t *testing.T) {
	f := newFlow(t, false, oauth.Config{})
	f.prov.user.Email = ""
	if err := f.login(t); !errors.Is(err, oauth.ErrEmailRequired) {
		t.Fatalf("err = %v", err)
	}
	f.refused(t)
}

func TestMailboxProofRunsOnlyForTrustedAddresses(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name            string
		trust           bool
		trustErr, proof error
		wantErr         error
		wantProofs      int
	}{
		{"trusted", true, nil, nil, nil, 1},
		{"trust error", false, boom, nil, boom, 0},
		{"proof error", true, nil, boom, boom, 1},
	}
	for _, c := range cases {
		f := newFlow(t, true, oauth.Config{})
		u := f.existing(t, false)
		f.trust, f.trustErr = c.trust, c.trustErr
		proofs := 0
		f.svc.SetMailboxProof(func(context.Context, models.ULID) error { proofs++; return c.proof })
		if err := f.login(t); !errors.Is(err, c.wantErr) || proofs != c.wantProofs {
			t.Errorf("%s: err = %v proofs = %d", c.name, err, proofs)
		}
		if f.asked > 1 {
			t.Errorf("%s: trust asked %d times", c.name, f.asked)
		}
		if c.wantErr != nil {
			f.refused(t)
		} else if a, err := f.store.OAuthAccountByProviderUserID(context.Background(), "corp", "sub"); err != nil || a.UserID != u.ID {
			t.Errorf("%s: not linked: %v", c.name, err)
		}
	}
}

func TestLaterLoginKeepsStoredRefreshToken(t *testing.T) {
	f := newFlow(t, false, oauth.Config{})
	f.prov.refresh = "r1"
	if err := f.login(t); err != nil {
		t.Fatal(err)
	}
	first, err := f.store.OAuthAccountByProviderUserID(context.Background(), "corp", "sub")
	if err != nil {
		t.Fatal(err)
	}
	f.prov.refresh = ""
	if err := f.login(t); err != nil {
		t.Fatal(err)
	}
	after, err := f.store.OAuthAccountByProviderUserID(context.Background(), "corp", "sub")
	if err != nil || len(after.RefreshTokenEnc) == 0 || string(after.RefreshTokenEnc) != string(first.RefreshTokenEnc) {
		t.Errorf("refresh token lost: %v", err)
	}
}

func TestSignupPolicyUsesTheVerifiedAddress(t *testing.T) {
	cases := []struct {
		name     string
		cfg      oauth.Config
		verified bool
		allowed  bool
	}{
		{"closed", oauth.Config{Signup: oauth.SignupClosed}, true, false},
		{"domain ok", oauth.Config{Signup: oauth.SignupAllowedDomains, AllowedEmailDomains: []string{"a.test"}}, true, true},
		{"domain other", oauth.Config{Signup: oauth.SignupAllowedDomains, AllowedEmailDomains: []string{"b.test"}}, true, false},
		{"domain unverified", oauth.Config{Signup: oauth.SignupAllowedDomains, AllowedEmailDomains: []string{"a.test"}}, false, false},
		{"invite unverified", oauth.Config{Signup: oauth.SignupInvite, InviteCheck: func(context.Context, string) (bool, error) { return true, nil }}, false, false},
		{"invited", oauth.Config{Signup: oauth.SignupInvite, InviteCheck: func(_ context.Context, e string) (bool, error) { return e == "ceo@a.test", nil }}, true, true},
		{"invite error", oauth.Config{Signup: oauth.SignupInvite, InviteCheck: func(context.Context, string) (bool, error) { return true, errors.New("x") }}, true, false},
	}
	for _, c := range cases {
		f := newFlow(t, false, c.cfg)
		f.prov.user.EmailVerified = c.verified
		err := f.login(t)
		_, uerr := f.store.UserByEmail(context.Background(), "ceo@a.test")
		if (err == nil) != c.allowed || (uerr == nil) != c.allowed {
			t.Errorf("%s: login = %v, lookup = %v", c.name, err, uerr)
		}
	}
}

// A plain lookup, without a registry, never counts as resolver supplied; unknown names are refused.
func TestCallbackRefusesUnknownProvider(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		f := newFlow(t, resolved, oauth.Config{})
		if _, _, _, err := f.svc.Callback(context.Background(), "nope", "c", "s", "b", "ua", "ip"); err == nil {
			t.Errorf("resolved=%v: allowed", resolved)
		}
		f.refused(t)
	}
}

func TestCallbackFailsWhenResolverFails(t *testing.T) {
	f := newFlow(t, true, oauth.Config{})
	boom := errors.New("boom")
	f.svc.SetLookup(oauth.NewRegistry(nil, &fakeResolver{err: boom}, false, 0))
	if _, _, _, err := f.svc.Callback(context.Background(), "corp", "c", "s", "b", "ua", "ip"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("err = %v", err)
	}
	f.refused(t)
}
