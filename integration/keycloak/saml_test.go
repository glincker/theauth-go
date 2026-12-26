//go:build keycloak

package keycloak

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	oklog "github.com/oklog/ulid/v2"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

const userPassword = "interop-user-password"

type keycloakAdmin struct {
	t     *testing.T
	base  string
	token string
}

func newAdmin(t *testing.T) *keycloakAdmin {
	t.Helper()
	base, password := os.Getenv("KEYCLOAK_URL"), os.Getenv("KEYCLOAK_ADMIN_PASSWORD")
	if base == "" || password == "" {
		t.Skip("KEYCLOAK_URL and KEYCLOAK_ADMIN_PASSWORD are not set")
	}
	resp, err := http.PostForm(base+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {password},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		t.Fatalf("admin token: status %d err %v", resp.StatusCode, err)
	}
	return &keycloakAdmin{t: t, base: base, token: out.AccessToken}
}

func (k *keycloakAdmin) post(path string, body any) {
	k.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		k.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, k.base+path, bytes.NewReader(raw))
	if err != nil {
		k.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(resp.Body)
		k.t.Fatalf("POST %s: %d %s", path, resp.StatusCode, msg)
	}
}

// idpCertPEM reads the realm's signing certificate from its SAML metadata.
func (k *keycloakAdmin) idpCertPEM(realm string) string {
	k.t.Helper()
	resp, err := http.Get(k.base + "/realms/" + realm + "/protocol/saml/descriptor")
	if err != nil {
		k.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		k.t.Fatal(err)
	}
	m := regexp.MustCompile(`<ds:X509Certificate>([^<]+)</ds:X509Certificate>`).FindSubmatch(body)
	if m == nil {
		k.t.Fatalf("no certificate in descriptor: %s", body)
	}
	der, err := base64.StdEncoding.DecodeString(string(m[1]))
	if err != nil {
		k.t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type serviceProvider struct {
	auth  *theauth.TheAuth
	store *memory.Store
	srv   *httptest.Server
	cert  []byte
	key   []byte
}

func newServiceProvider(t *testing.T) *serviceProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "theauth interop SP"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sp := &serviceProvider{
		store: memory.New(),
		cert:  der,
		key:   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}
	router := chi.NewRouter()
	sp.srv = httptest.NewServer(router)
	t.Cleanup(sp.srv.Close)
	sp.auth, err = theauth.New(theauth.Config{
		Storage: sp.store, BaseURL: sp.srv.URL,
		Organizations: &theauth.OrganizationsConfig{},
		SAML: &theauth.SAMLConfig{
			SPCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			SPPrivateKeyPEM:  sp.key,
		},
		RateLimitPerIP: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sp.auth.Close)
	sp.auth.Mount(router)
	return sp
}

type clientOptions struct {
	signAssertion bool
	encrypt       bool
}

// connect creates a realm with one user and a SAML client, and the matching theauth connection.
func connect(t *testing.T, k *keycloakAdmin, sp *serviceProvider, opts clientOptions) (theauth.SAMLConnection, string) {
	t.Helper()
	ctx := context.Background()
	suffix := strings.ToLower(oklog.Make().String())
	realm, email := "interop-"+suffix, "user-"+suffix+"@interop.test"

	owner := theauth.User{ID: theauth.ULID(oklog.Make()), Email: "owner-" + suffix + "@interop.test"}
	if _, err := sp.store.CreateUser(ctx, owner); err != nil {
		t.Fatal(err)
	}
	org, err := sp.auth.CreateOrganization(ctx, "Interop "+suffix, realm, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	k.post("/admin/realms", map[string]any{"realm": realm, "enabled": true, "sslRequired": "none"})
	k.post("/admin/realms/"+realm+"/users", map[string]any{
		"username": email, "email": email, "emailVerified": true, "enabled": true, "firstName": "Inter", "lastName": "Op",
		"credentials": []any{map[string]any{"type": "password", "value": userPassword, "temporary": false}},
	})

	// The ACS path carries the connection id, so the connection is created first and updated after.
	input := theauth.SAMLConnectionInput{
		OrganizationID: org.ID,
		IdPEntityID:    k.base + "/realms/" + realm,
		IdPSSOURL:      k.base + "/realms/" + realm + "/protocol/saml",
		IdPX509Cert:    k.idpCertPEM(realm),
		SPEntityID:     sp.srv.URL + "/saml/" + suffix,
		SPACSURL:       sp.srv.URL + "/auth/saml/pending/acs",
		AttributeMap:   theauth.SAMLAttributeMap{Email: "email", GivenName: "firstName", FamilyName: "lastName"},
	}
	conn, err := sp.auth.CreateSAMLConnection(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	input.SPACSURL = sp.srv.URL + "/auth/saml/" + conn.ID.String() + "/acs"
	conn, err = sp.auth.UpdateSAMLConnection(ctx, conn.ID, input)
	if err != nil {
		t.Fatal(err)
	}

	mapper := func(property, name string) map[string]any {
		return map[string]any{"name": name, "protocol": "saml", "protocolMapper": "saml-user-property-mapper",
			"config": map[string]any{"user.attribute": property, "attribute.name": name, "attribute.nameformat": "Basic"}}
	}
	flag := func(b bool) string {
		if b {
			return "true"
		}
		return "false"
	}
	spCert := base64.StdEncoding.EncodeToString(sp.cert)
	k.post("/admin/realms/"+realm+"/clients", map[string]any{
		"clientId": input.SPEntityID, "protocol": "saml", "enabled": true, "frontchannelLogout": false,
		"redirectUris": []string{input.SPACSURL},
		"attributes": map[string]any{
			"saml_assertion_consumer_url_post": input.SPACSURL,
			"saml.force.post.binding":          "true",
			"saml.authnstatement":              "true",
			"saml.server.signature":            "true",
			"saml.assertion.signature":         flag(opts.signAssertion),
			"saml.signature.algorithm":         "RSA_SHA256",
			// Keycloak verifies every AuthnRequest against the SP certificate.
			"saml.client.signature":       "true",
			"saml.signing.certificate":    spCert,
			"saml.encrypt":                flag(opts.encrypt),
			"saml.encryption.certificate": spCert,
			"saml_name_id_format":         "email",
			"saml_force_name_id_format":   "true",
		},
		"protocolMappers": []any{mapper("email", "email"), mapper("firstName", "firstName"), mapper("lastName", "lastName")},
	})
	return conn, email
}

// looseJar keeps cookies by name. Keycloak marks its cookies Secure even on http://localhost.
type looseJar struct {
	mu      sync.Mutex
	cookies map[string]*http.Cookie
}

func (j *looseJar) SetCookies(_ *url.URL, cs []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range cs {
		j.cookies[c.Name] = c
	}
}

func (j *looseJar) Cookies(*url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]*http.Cookie, 0, len(j.cookies))
	for _, c := range j.cookies {
		out = append(out, &http.Cookie{Name: c.Name, Value: c.Value})
	}
	return out
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func read(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	actionRe = regexp.MustCompile(`(?is)<form[^>]*?\saction="([^"]+)"`)
	inputRe  = regexp.MustCompile(`(?is)<input[^>]*?\sname="([^"]+)"[^>]*?\svalue="([^"]*)"`)
)

// spCookies are the login cookies the service provider set, which a browser sends back to the ACS.
var spCookies []*http.Cookie

// signIn plays the browser: SP login, Keycloak password form, then the auto-submitted response form.
// It returns the form Keycloak wants posted to the ACS.
func signIn(t *testing.T, sp *serviceProvider, conn theauth.SAMLConnection, email, relay string) url.Values {
	t.Helper()
	client := &http.Client{CheckRedirect: noRedirect}
	resp, err := client.Get(sp.srv.URL + "/auth/saml/" + conn.ID.String() + "/login?RelayState=" + url.QueryEscape(relay))
	if err != nil {
		t.Fatal(err)
	}
	body := read(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("sp login: %d %s", resp.StatusCode, body)
	}
	spCookies = append(spCookies, resp.Cookies()...)
	idp := &http.Client{Jar: &looseJar{cookies: map[string]*http.Cookie{}}}
	resp, err = idp.Get(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	body = read(t, resp)
	m := actionRe.FindStringSubmatch(body)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("keycloak refused the AuthnRequest: %d %s", resp.StatusCode, body)
	}
	resp, err = idp.PostForm(html.UnescapeString(m[1]), url.Values{"username": {email}, "password": {userPassword}})
	if err != nil {
		t.Fatal(err)
	}
	body = read(t, resp)
	form := url.Values{}
	for _, in := range inputRe.FindAllStringSubmatch(body, -1) {
		form.Set(html.UnescapeString(in[1]), html.UnescapeString(in[2]))
	}
	if form.Get("SAMLResponse") == "" {
		t.Fatalf("no SAMLResponse from keycloak: %d %s", resp.StatusCode, body)
	}
	return form
}

// postACS submits the response the way a cross-site form post does: foreign Origin, only
// the SameSite=None login cookies.
func postACS(t *testing.T, k *keycloakAdmin, conn theauth.SAMLConnection, form url.Values) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, conn.SPACSURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", k.base)
	for _, c := range spCookies {
		req.AddCookie(c)
	}
	resp, err := (&http.Client{CheckRedirect: noRedirect}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := read(t, resp)
	// A refusal by the Origin check would let the negative cases pass for the wrong reason.
	if strings.Contains(body, "csrf_origin_rejected") {
		t.Fatalf("acs: origin check refused the post: %s", body)
	}
	return resp, body
}

func sessionUser(t *testing.T, sp *serviceProvider, resp *http.Response) theauth.User {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, sp.srv.URL+"/auth/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range resp.Cookies() {
		req.AddCookie(c)
	}
	me, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := read(t, me)
	var u theauth.User
	if me.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &u) != nil {
		t.Fatalf("/auth/me: %d %s", me.StatusCode, body)
	}
	return u
}

func TestKeycloakSAMLSignIn(t *testing.T) {
	k, sp := newAdmin(t), newServiceProvider(t)
	conn, email := connect(t, k, sp, clientOptions{signAssertion: true})

	form := signIn(t, sp, conn, email, "/welcome")
	resp, body := postACS(t, k, conn, form)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/welcome" {
		t.Fatalf("acs: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	first := sessionUser(t, sp, resp)
	if first.Email != email {
		t.Fatalf("email = %q, want %q", first.Email, email)
	}
	stored, err := sp.store.UserByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	if stored.GivenName != "Inter" || stored.FamilyName != "Op" {
		t.Errorf("mapped name = %q %q", stored.GivenName, stored.FamilyName)
	}

	t.Run("replayed response is refused", func(t *testing.T) {
		if again, body := postACS(t, k, conn, form); again.StatusCode != http.StatusForbidden {
			t.Fatalf("replay: %d %s", again.StatusCode, body)
		}
	})
	t.Run("second sign in resolves the same user", func(t *testing.T) {
		resp, body := postACS(t, k, conn, signIn(t, sp, conn, email, ""))
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("acs: %d %s", resp.StatusCode, body)
		}
		if again := sessionUser(t, sp, resp); again.ID != first.ID {
			t.Fatalf("user changed: %s then %s", first.ID, again.ID)
		}
	})
	t.Run("tampered assertion is refused", func(t *testing.T) {
		form := signIn(t, sp, conn, email, "")
		raw, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
		if err != nil {
			t.Fatal(err)
		}
		forged := bytes.ReplaceAll(raw, []byte(email), []byte("attacker@interop.test"))
		if bytes.Equal(raw, forged) {
			t.Fatal("email not present in response")
		}
		form.Set("SAMLResponse", base64.StdEncoding.EncodeToString(forged))
		if resp, body := postACS(t, k, conn, form); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("tampered: %d %s", resp.StatusCode, body)
		}
	})
	t.Run("response for another connection is refused", func(t *testing.T) {
		other, _ := connect(t, k, sp, clientOptions{signAssertion: true})
		if resp, body := postACS(t, k, other, signIn(t, sp, conn, email, "")); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross connection: %d %s", resp.StatusCode, body)
		}
	})
}

func TestKeycloakSAMLRefusesUnsignedAssertion(t *testing.T) {
	k, sp := newAdmin(t), newServiceProvider(t)
	conn, email := connect(t, k, sp, clientOptions{signAssertion: false})
	if resp, body := postACS(t, k, conn, signIn(t, sp, conn, email, "")); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned assertion: %d %s", resp.StatusCode, body)
	}
}

// Encrypted assertions are not supported: the signature gate runs before decryption. This pins the
// refusal so a change in behaviour is noticed.
func TestKeycloakSAMLEncryptedAssertionNotSupported(t *testing.T) {
	k, sp := newAdmin(t), newServiceProvider(t)
	conn, email := connect(t, k, sp, clientOptions{signAssertion: true, encrypt: true})
	resp, body := postACS(t, k, conn, signIn(t, sp, conn, email, ""))
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not signed") {
		t.Fatalf("encrypted assertion: %d %s", resp.StatusCode, body)
	}
}
