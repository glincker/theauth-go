package integration

import (
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/go-chi/chi/v5"
)

func TestSAMLResponseNeedsTheBrowserThatStartedTheLogin(t *testing.T) {
	f := newSSOFixture(t, nil)
	base := f.server.URL + "/auth/saml/" + f.conn.ID.String()
	start, err := noFollow.Get(base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = start.Body.Close()
	loc, err := url.Parse(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(loc.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(flate.NewReader(strings.NewReader(string(raw))))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		ID string `xml:"ID,attr"`
	}
	if err := xml.Unmarshal(plain, &req); err != nil {
		t.Fatal(err)
	}
	as := samltest.Default(f.conn.SPEntityID, f.conn.SPACSURL)
	as.Email, as.NameID, as.InResponseTo = "a@example.com", "a@example.com", req.ID
	enc, err := as.SignAndEncode()
	if err != nil {
		t.Fatal(err)
	}
	post := func(cookies []*http.Cookie) int {
		t.Helper()
		r, _ := http.NewRequest(http.MethodPost, base+"/acs", strings.NewReader(url.Values{"SAMLResponse": {enc}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// A browser posts to the ACS from the IdP's origin.
		r.Header.Set("Origin", "https://idp.example.com")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		resp, err := noFollow.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := post(nil); got != http.StatusForbidden {
		t.Errorf("another browser: status %d, want 403", got)
	}
	cookies := start.Cookies()
	for _, c := range cookies {
		if c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly {
			t.Errorf("cookie attributes: %+v", c)
		}
	}
	if got := post(cookies); got != http.StatusFound {
		t.Errorf("same browser: status %d, want 302", got)
	}
}

func TestSAMLLoginCookiePassesOriginCheckUnderASubRouter(t *testing.T) {
	f := newSSOFixture(t, nil)
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) { f.auth.Mount(r) })
	req := httptest.NewRequest(http.MethodPost, "/api/auth/saml/"+f.conn.ID.String()+"/acs", strings.NewReader("SAMLResponse=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://idp.example.com")
	req.AddCookie(&http.Cookie{Name: "__Host-theauth_saml_x", Value: "1"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if strings.Contains(w.Body.String(), "csrf_origin_rejected") {
		t.Fatalf("origin check refused the identity provider: %d %s", w.Code, w.Body.String())
	}
}
