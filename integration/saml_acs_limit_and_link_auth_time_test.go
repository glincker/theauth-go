package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestSAMLACSHasItsOwnPerIPLimit(t *testing.T) {
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", Organizations: &theauth.OrganizationsConfig{},
		SAML: &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM, LoginRateLimitPerMinute: 2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	r := chi.NewRouter()
	a.Mount(r)
	do := func(method, path string) int {
		req := httptest.NewRequest(method, "/auth/saml/01ARZ3NDEKTSV4RRFFQ69G5FAV/"+path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for i := 0; i < 2; i++ {
		do(http.MethodPost, "acs")
	}
	if got := do(http.MethodPost, "acs"); got != http.StatusTooManyRequests {
		t.Errorf("acs over limit = %d, want 429", got)
	}
	if got := do(http.MethodGet, "login"); got == http.StatusTooManyRequests {
		t.Error("login shares the acs bucket")
	}
}

type failingRevocationStore struct{ *caStore }

func (failingRevocationStore) PutOAuthGrantRevocation(context.Context, theauth.OAuthGrantRevocation) error {
	return errors.New("down")
}

func TestDisableUserAuditsWhenConnectedAppRevocationFails(t *testing.T) {
	ctx := context.Background()
	var st failingRevocationStore
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AccountState, c.Audit = true, &theauth.AuditConfig{}
		st = failingRevocationStore{c.Storage.(*caStore)}
		c.Storage = st
	})
	u, _ := f.user("z@example.com")
	if err := f.a.DisableUser(ctx, u.ID); err == nil {
		t.Fatal("revocation failure was not reported")
	}
	f.a.Close()
	events, _, err := st.QueryAuditEvents(ctx, theauth.AuditQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == "account.disabled" {
			return
		}
	}
	t.Error("account.disabled not audited")
}

func TestLinkSessionHasNoAuthTime(t *testing.T) {
	f, _ := newLinkFixture(t)
	ctx := context.Background()
	link, _, err := f.a.MintSessionLink(ctx, theauth.MintSessionLinkInput{UserID: f.user.ID, CredentialID: "api-token-1"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.a.ConsumeSessionLink(ctx, link, "ua", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	// A max age longer than the time since 1970 only refuses a zero auth time.
	r.With(f.a.RequireRecentAuth(200*365*24*time.Hour)).Get("/x", func(http.ResponseWriter, *http.Request) {})
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.AddCookie(&http.Cookie{Name: "theauth_session", Value: tok})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
}
