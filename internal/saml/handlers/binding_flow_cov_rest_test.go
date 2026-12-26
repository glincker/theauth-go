package handlers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/saml"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/internal/theauthtest"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// A login started in one browser cannot be completed in another.
func TestCovRestACSNeedsTheBrowserThatStartedLogin(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://sp.example.test", EncryptionKey: make([]byte, 32),
		Organizations: &theauth.OrganizationsConfig{},
		SAML:          &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	owner := theauthtest.NewUser(t, store, "o@x.test")
	org, err := a.CreateOrganization(ctx, "Acme", "acme", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := a.CreateSAMLConnection(ctx, theauth.SAMLConnectionInput{
		OrganizationID: org.ID,
		IdPEntityID:    samltest.IdPEntityID(), IdPSSOURL: samltest.IdPSSOURL(), IdPX509Cert: samltest.IdPCertPEM(),
		SPEntityID: "https://sp.example.test/saml", SPACSURL: "https://sp.example.test/acs",
	})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	a.Mount(r)
	base := "/auth/saml/" + conn.ID.String()

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, base+"/login", nil))
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, saml.BindingCookiePrefix) {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteNoneMode || cookie.MaxAge <= 0 {
		t.Fatalf("binding cookie: %+v (status %d)", cookie, w.Code)
	}
	assertion := samltest.Default(conn.SPEntityID, conn.SPACSURL)
	assertion.InResponseTo = strings.TrimPrefix(cookie.Name, saml.BindingCookiePrefix)
	resp, err := assertion.SignAndEncode()
	if err != nil {
		t.Fatal(err)
	}
	post := func(c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, base+"/acs", strings.NewReader(url.Values{"SAMLResponse": {resp}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	if rec := post(nil); rec.Code < 400 || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("other browser: status %d cookies %v", rec.Code, rec.Result().Cookies())
	}
	if rec := post(cookie); rec.Code != http.StatusFound || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("owning browser: status %d %s", rec.Code, rec.Body)
	}
}
