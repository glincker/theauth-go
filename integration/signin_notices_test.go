package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	ghprov "github.com/glincker/theauth-go/v2/provider/github"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"
)

const (
	snPassword = "signin-notices-password-1"
	snCookie   = "theauth_device_id"
	snUA       = "Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit Chrome/120.0 Safari/537"
)

// snStore wraps the memory store to inject device storage failures.
type snStore struct {
	*memory.Store
	mu        sync.Mutex
	failTouch error
	failEnd   error
	onConsume func()
}

func (s *snStore) ConsumeSigninReport(ctx context.Context, hash []byte, at time.Time) (*theauth.SigninReportRecord, error) {
	s.mu.Lock()
	fn := s.onConsume
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
	return s.Store.ConsumeSigninReport(ctx, hash, at)
}

func (s *snStore) TouchKnownDevice(ctx context.Context, userID theauth.ULID, hash []byte, at time.Time) (bool, error) {
	s.mu.Lock()
	err := s.failTouch
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	return s.Store.TouchKnownDevice(ctx, userID, hash, at)
}

func (s *snStore) RevokeUserSessions(ctx context.Context, userID theauth.ULID) error {
	s.mu.Lock()
	err := s.failEnd
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Store.RevokeUserSessions(ctx, userID)
}

type snMail struct{ to, subject, body string }

type snSink struct {
	mu      sync.Mutex
	notices []theauth.SigninNotice
	mails   []snMail
	audits  []theauth.AuditEvent
}

func (s *snSink) notify(_ context.Context, n theauth.SigninNotice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notices = append(s.notices, n)
	return nil
}

func (s *snSink) Send(_ context.Context, to, subject, body string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mails = append(s.mails, snMail{to, subject, body})
	return nil
}

func (s *snSink) Stream(_ context.Context, batch []theauth.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audits = append(s.audits, batch...)
	return nil
}

func (s *snSink) Name() string { return "signin-notices-test" }

type snFixture struct {
	a     *theauth.TheAuth
	store *snStore
	srv   *httptest.Server
	sink  *snSink
	clock *psClock
	user  theauth.User
}

func newSNFixture(t *testing.T, mutate func(*theauth.Config, *snSink)) snFixture {
	t.Helper()
	store := &snStore{Store: memory.New()}
	sink := &snSink{}
	clock := &psClock{now: time.Now()}
	cfg := theauth.Config{
		Storage: store, BaseURL: "http://localhost", SessionTTL: time.Hour,
		RateLimitPerIP: 100000, RateLimitPerEmail: 100000,
		EncryptionKey: bytes.Repeat([]byte("k"), 32), EmailSender: sink,
		SigninNotices: &theauth.SigninNoticesConfig{Notify: sink.notify, ReportRateLimitPerIP: 100000},
		Audit:         &theauth.AuditConfig{FlushInterval: 5 * time.Millisecond, Sinks: []theauth.AuditSink{sink}},
	}
	if mutate != nil {
		mutate(&cfg, sink)
	}
	a, err := theauth.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	testutil.SetSessionClockForTest(a, clock.Now)
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(func() { srv.Close(); a.Close() })
	f := snFixture{a: a, store: store, srv: srv, sink: sink, clock: clock}
	f.user = f.mkUser(t, "sn@example.test")
	return f
}

func (f snFixture) mkUser(t *testing.T, addr string) theauth.User {
	t.Helper()
	u, err := f.store.CreateUser(context.Background(), theauth.User{ID: newULIDForTest(), Email: addr, CreatedAt: time.Now(), UpdatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := crypto.HashPassword(snPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetUserPassword(context.Background(), u.ID, hash); err != nil {
		t.Fatal(err)
	}
	return u
}

type snResp struct {
	status  int
	body    string
	header  http.Header
	cookies map[string]*http.Cookie
}

// do sends one request. A same-origin Origin header is set unless hdr overrides it.
func (f snFixture) do(t *testing.T, method, path, body string, hdr map[string]string, cookies ...*http.Cookie) snResp {
	t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "http://localhost")
	req.Header.Set("User-Agent", snUA)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	resp, err := psNoRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	out := snResp{status: resp.StatusCode, body: string(b), header: resp.Header, cookies: map[string]*http.Cookie{}}
	for _, c := range resp.Cookies() {
		out.cookies[c.Name] = c
	}
	return out
}

func (f snFixture) signin(t *testing.T, addr string, cookies ...*http.Cookie) snResp {
	t.Helper()
	r := f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"`+addr+`","password":"`+snPassword+`"}`, nil, cookies...)
	if r.status != http.StatusOK {
		t.Fatalf("signin: %d %s", r.status, r.body)
	}
	return r
}

// take waits for pending deliveries and returns and clears the notices.
func (f snFixture) take() []theauth.SigninNotice {
	testutil.FlushSigninNoticesForTest(f.a)
	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	out := f.sink.notices
	f.sink.notices = nil
	return out
}

func (f snFixture) expectKinds(t *testing.T, label string, kinds ...theauth.SigninNoticeKind) []theauth.SigninNotice {
	t.Helper()
	got := f.take()
	var have []theauth.SigninNoticeKind
	for _, n := range got {
		have = append(have, n.Kind)
	}
	if len(have) != len(kinds) {
		t.Fatalf("%s: notices = %v, want %v", label, have, kinds)
	}
	for i := range kinds {
		if have[i] != kinds[i] {
			t.Fatalf("%s: notices = %v, want %v", label, have, kinds)
		}
	}
	return got
}

func (f snFixture) waitAudit(t *testing.T, action string) theauth.AuditEvent {
	t.Helper()
	testutil.FlushSigninNoticesForTest(f.a)
	return f.pollAudit(t, action)
}

// pollAudit is waitAudit without the flush, for sends that are still blocked.
func (f snFixture) pollAudit(t *testing.T, action string) theauth.AuditEvent {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.sink.mu.Lock()
		for _, e := range f.sink.audits {
			if e.Action == action {
				f.sink.mu.Unlock()
				return e
			}
		}
		f.sink.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("audit %s not emitted", action)
	return theauth.AuditEvent{}
}

const newDevice = theauth.NoticeNewDeviceSignin

func TestSigninNoticeNewDeviceOnce(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices.Location = func(_ context.Context, ip string) string { return "near " + ip }
	})
	first := f.signin(t, f.user.Email)
	dev := first.cookies[snCookie]
	if dev == nil || !dev.HttpOnly || dev.SameSite != http.SameSiteLaxMode || dev.Path != "/" || dev.MaxAge < 399*86400 {
		t.Fatalf("device cookie = %+v", dev)
	}
	n := f.expectKinds(t, "first sign-in", newDevice)[0]
	if n.UserID != f.user.ID || n.UserAgent != snUA || n.IPPrefix != "127.0.0.0/24" || n.Location != "near 127.0.0.1" || n.At.IsZero() {
		t.Fatalf("notice = %+v", n)
	}
	if !strings.HasPrefix(n.ReportURL, "http://localhost/auth/signin-notices/report?token=") {
		t.Fatalf("report url = %q", n.ReportURL)
	}
	again := f.signin(t, f.user.Email, dev)
	f.expectKinds(t, "same device")
	if again.cookies[snCookie] == nil || again.cookies[snCookie].Value != dev.Value {
		t.Fatalf("known device cookie changed: %+v", again.cookies[snCookie])
	}
	second := f.signin(t, f.user.Email)
	f.expectKinds(t, "second device", newDevice)
	if second.cookies[snCookie].Value == dev.Value {
		t.Fatal("two devices got one id")
	}
	f.waitAudit(t, "signin.notice_sent")
}

func TestSigninNoticePlantedCookieIsNeverAdopted(t *testing.T) {
	f := newSNFixture(t, nil)
	planted := &http.Cookie{Name: snCookie, Value: strings.Repeat("A", 43)}
	r := f.signin(t, f.user.Email, planted)
	f.expectKinds(t, "planted id", newDevice)
	got := r.cookies[snCookie].Value
	if strings.HasPrefix(got, planted.Value) {
		t.Fatal("an id the server did not mint became the device id")
	}
	// The planted value alone still counts as unknown.
	f.signin(t, f.user.Email, planted)
	f.expectKinds(t, "planted id again", newDevice)
}

func TestSigninNoticeSharedBrowser(t *testing.T) {
	f := newSNFixture(t, nil)
	other := f.mkUser(t, "sn-other@example.test")
	a := f.signin(t, f.user.Email)
	f.expectKinds(t, "user a", newDevice)
	b := f.signin(t, other.Email, a.cookies[snCookie])
	f.expectKinds(t, "user b on the same browser", newDevice)
	a2 := f.signin(t, f.user.Email, b.cookies[snCookie])
	f.expectKinds(t, "user a again")
	f.signin(t, other.Email, a2.cookies[snCookie])
	f.expectKinds(t, "user b again")
}

func TestSigninNoticeSignupDoesNotFire(t *testing.T) {
	f := newSNFixture(t, nil)
	r := f.do(t, http.MethodPost, "/auth/email-password/signup", `{"email":"sn-new@example.test","password":"`+snPassword+`"}`, nil)
	if r.status >= 300 || r.cookies[snCookie] == nil {
		t.Fatalf("signup: %d %s cookie=%v", r.status, r.body, r.cookies[snCookie])
	}
	f.expectKinds(t, "signup")
	f.signin(t, "sn-new@example.test", r.cookies[snCookie])
	f.expectKinds(t, "first sign-in from the signup device")
}

func TestSigninNoticeRefreshStepUpAndPasswordChange(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.PersistentSessions = &theauth.PersistentSessionsConfig{Secret: psSecret, RefreshRateLimitPerIP: 1000}
	})
	r := f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"sn@example.test","password":"`+snPassword+`","remember":true}`, nil)
	f.expectKinds(t, "sign-in", newDevice)
	sess, rem := r.cookies["theauth_session"], r.cookies["theauth_remember"]
	up := f.do(t, http.MethodPost, "/auth/step-up", `{"method":"password","password":"`+snPassword+`"}`, nil, sess)
	if up.status != http.StatusOK {
		t.Fatalf("step-up: %d %s", up.status, up.body)
	}
	f.expectKinds(t, "step-up")
	f.clock.advance(2 * time.Hour)
	ref := f.do(t, http.MethodPost, "/auth/session/refresh", "", nil, sess, rem)
	if ref.status != http.StatusOK || ref.cookies["theauth_session"] == nil {
		t.Fatalf("refresh: %d %s", ref.status, ref.body)
	}
	f.expectKinds(t, "refresh without a device cookie")
	ns := ref.cookies["theauth_session"]
	old, _, err := testutil.ValidateSessionForTest(f.a, context.Background(), ns.Value)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.a.RotateSession(context.Background(), *old); err != nil {
		t.Fatal(err)
	}
	f.expectKinds(t, "rotation")
}

func TestSigninNoticeMFAFiresOnceAfterCompletion(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.TOTP = &theauth.TOTPConfig{Issuer: "sn"} })
	ctx := context.Background()
	enroll, err := f.a.BeginTOTPEnrollment(ctx, f.user.ID, f.user.Email)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(enroll.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := f.a.FinishTOTPEnrollment(ctx, f.user.ID, enroll.EnrollmentID, code)
	if err != nil {
		t.Fatal(err)
	}
	f.expectKinds(t, "enrollment", theauth.NoticeMFAEnabled)

	step1 := f.signin(t, f.user.Email)
	if !strings.Contains(step1.body, "totp_required") || step1.cookies[snCookie] != nil {
		t.Fatalf("first step: %s, device cookie %v", step1.body, step1.cookies[snCookie])
	}
	f.expectKinds(t, "pending second factor")
	step2 := f.do(t, http.MethodPost, "/auth/totp/recovery", `{"code":"`+codes[0]+`"}`, nil, step1.cookies["theauth_session"])
	if step2.status != http.StatusOK || step2.cookies[snCookie] == nil {
		t.Fatalf("second step: %d %s", step2.status, step2.body)
	}
	f.expectKinds(t, "completed second factor", newDevice)

	dev := step2.cookies[snCookie]
	step1 = f.signin(t, f.user.Email, dev)
	f.do(t, http.MethodPost, "/auth/totp/recovery", `{"code":"`+codes[1]+`"}`, nil, step1.cookies["theauth_session"], dev)
	f.expectKinds(t, "known device with second factor")

	del := f.do(t, http.MethodDelete, "/auth/totp", "", nil, step2.cookies["theauth_session"])
	if del.status != http.StatusNoContent {
		t.Fatalf("disable totp: %d %s", del.status, del.body)
	}
	f.expectKinds(t, "disable", theauth.NoticeMFADisabled)
}

func TestSigninNoticeProgrammatic(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		f := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices.NotifyWithoutDevice = optIn })
		if _, _, err := testutil.SigninWithPasswordForTest(f.a, context.Background(), f.user.Email, snPassword, snUA, "203.0.113.9"); err != nil {
			t.Fatal(err)
		}
		if !optIn {
			f.expectKinds(t, "programmatic without opt in")
			continue
		}
		n := f.expectKinds(t, "programmatic with opt in", newDevice)[0]
		if n.IPPrefix != "203.0.113.0/24" || n.ReportURL == "" {
			t.Fatalf("notice = %+v", n)
		}
		if _, _, err := testutil.SignupWithPasswordForTest(f.a, context.Background(), "sn-prog@example.test", snPassword); err != nil {
			t.Fatal(err)
		}
		f.expectKinds(t, "programmatic signup")
	}
}

func TestSigninNoticeMagicLinkAndOAuth(t *testing.T) {
	mock := mockGitHubServer(t, "gho_sn", "oauth-sn@example.test", 81)
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.Providers = []theauth.Provider{ghprov.New(ghprov.Config{
			ClientID: "cid", ClientSecret: "csec",
			TokenURL: mock.URL + "/login/oauth/access_token", UserURL: mock.URL + "/user",
			EmailsURL: mock.URL + "/user/emails", AuthorizeURL: mock.URL + "/login/oauth/authorize",
		})}
	})
	magic := func(addr string, cookies ...*http.Cookie) snResp {
		raw, err := testutil.RequestMagicLinkForTest(f.a, context.Background(), addr)
		if err != nil {
			t.Fatal(err)
		}
		r := f.do(t, http.MethodGet, "/auth/magic-link/verify?token="+url.QueryEscape(raw), "", nil, cookies...)
		if r.status != http.StatusOK {
			t.Fatalf("magic link: %d %s", r.status, r.body)
		}
		return r
	}
	r := magic("sn-magic-new@example.test")
	f.expectKinds(t, "magic link signup")
	magic("sn-magic-new@example.test", r.cookies[snCookie])
	f.expectKinds(t, "magic link known device")
	if err := f.store.MarkEmailVerified(context.Background(), f.user.ID); err != nil {
		t.Fatal(err)
	}
	magic(f.user.Email)
	n := f.expectKinds(t, "magic link new device", newDevice)[0]
	if n.IPPrefix != "127.0.0.0/24" || n.UserAgent != snUA {
		t.Fatalf("magic link notice lacks request facts: %+v", n)
	}

	oauth := func(cookies ...*http.Cookie) snResp {
		start := f.do(t, http.MethodGet, "/auth/providers/github/start", "", nil)
		loc, err := url.Parse(start.header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		cookies = append(cookies, start.cookies["theauth_oauth_state"])
		r := f.do(t, http.MethodGet, "/auth/providers/github/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), "", nil, cookies...)
		if r.status != http.StatusFound {
			t.Fatalf("oauth callback: %d %s", r.status, r.body)
		}
		return r
	}
	first := oauth()
	f.expectKinds(t, "oauth signup")
	oauth(first.cookies[snCookie])
	f.expectKinds(t, "oauth known device")
	oauth()
	f.expectKinds(t, "oauth new device", newDevice)
}

func TestSigninNoticePasskeys(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "sn", RPOrigins: []string{"http://localhost"}}
	})
	ctx := context.Background()
	sa := newSoftAuthenticator(t, "localhost", "http://localhost")
	creation, regTok, err := f.a.BeginPasskeyRegistration(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := f.a.FinishPasskeyRegistration(ctx, f.user.ID, regTok, "key", bytes.NewReader(sa.register(t, softB64([]byte(creation.Response.Challenge)))))
	if err != nil {
		t.Fatal(err)
	}
	added := f.expectKinds(t, "passkey added", theauth.NoticePasskeyAdded)[0]
	if added.UserID != f.user.ID || added.ReportURL != "" || added.Details["credential_id"] != cred.ID.String() {
		t.Fatalf("passkey notice = %+v", added)
	}
	login := func(cookies ...*http.Cookie) snResp {
		begin := f.do(t, http.MethodPost, "/auth/webauthn/login/begin", "", nil)
		var b struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal([]byte(begin.body), &b); err != nil {
			t.Fatalf("begin: %d %s", begin.status, begin.body)
		}
		for _, c := range begin.cookies {
			cookies = append(cookies, c)
		}
		r := f.do(t, http.MethodPost, "/auth/webauthn/login/finish", string(sa.assert(t, b.PublicKey.Challenge, f.user.ID[:])), nil, cookies...)
		if r.status != http.StatusOK {
			t.Fatalf("passkey finish: %d %s", r.status, r.body)
		}
		return r
	}
	r := login()
	f.expectKinds(t, "passkey new device", newDevice)
	again := login(r.cookies[snCookie])
	f.expectKinds(t, "passkey known device")
	del := f.do(t, http.MethodDelete, "/auth/webauthn/credentials/"+cred.ID.String(), "", nil, again.cookies["theauth_session"])
	if del.status != http.StatusNoContent {
		t.Fatalf("delete passkey: %d %s", del.status, del.body)
	}
	f.expectKinds(t, "passkey removed", theauth.NoticePasskeyRemoved)
}

func TestSigninNoticeSAML(t *testing.T) {
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.BaseURL, c.SecureCookie = "https://sp.example.test", true
		c.Organizations = &theauth.OrganizationsConfig{}
		c.SAML = &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
	})
	ctx := context.Background()
	org, err := f.a.CreateOrganization(ctx, "Acme", "acme", f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := f.a.CreateSAMLConnection(ctx, theauth.SAMLConnectionInput{
		OrganizationID: org.ID, IdPEntityID: samltest.IdPEntityID(), IdPSSOURL: samltest.IdPSSOURL(),
		IdPX509Cert: samltest.IdPCertPEM(), SPEntityID: "https://sp.example.test/saml",
		SPACSURL: "https://sp.example.test/auth/saml/acs", AttributeMap: theauth.DefaultSAMLAttributeMap(),
		AllowIDPInitiated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The IdP posts cross-site: no Lax cookie arrives and Origin is the IdP.
	acs := func(cookies ...*http.Cookie) snResp {
		as := samltest.Default(conn.SPEntityID, conn.SPACSURL)
		as.Email, as.NameID = "saml-sn@samltest.local", "saml-sn"
		enc, err := as.SignAndEncode()
		if err != nil {
			t.Fatal(err)
		}
		r := f.do(t, http.MethodPost, "/auth/saml/"+conn.ID.String()+"/acs", url.Values{"SAMLResponse": {enc}}.Encode(),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://idp.example.test"}, cookies...)
		if r.status != http.StatusFound {
			t.Fatalf("acs: %d %s", r.status, r.body)
		}
		return r
	}
	first := acs()
	f.expectKinds(t, "saml signup")
	dev := first.cookies[snCookie]
	if dev == nil {
		t.Fatal("saml sign-in set no device cookie")
	}
	start := f.do(t, http.MethodGet, "/auth/saml/"+conn.ID.String()+"/login", "", nil, dev)
	carry := start.cookies[snCookie+"_saml"]
	if carry == nil || carry.SameSite != http.SameSiteNoneMode || !carry.Secure || !carry.HttpOnly || carry.Path != "/auth/saml" {
		t.Fatalf("carry cookie = %+v", carry)
	}
	done := acs(carry)
	f.expectKinds(t, "saml known device carried across the IdP post")
	if c := done.cookies[snCookie+"_saml"]; c == nil || c.MaxAge >= 0 {
		t.Fatalf("carry cookie not cleared: %+v", c)
	}
	acs()
	f.expectKinds(t, "saml new device", newDevice)
	// The carry cookie never widens the CSRF exemption for requests that hold other cookies.
	bad := f.do(t, http.MethodPost, "/auth/saml/"+conn.ID.String()+"/acs", "SAMLResponse=x",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://idp.example.test"},
		carry, &http.Cookie{Name: "theauth_session", Value: "x"})
	if bad.status != http.StatusForbidden {
		t.Fatalf("cross-site post with a session cookie = %d, want 403", bad.status)
	}
}

func TestSigninNoticePasswordEvents(t *testing.T) {
	f := newSNFixture(t, nil)
	ctx := context.Background()
	r := f.signin(t, f.user.Email)
	f.take()
	chg := f.do(t, http.MethodPost, "/auth/password/change", `{"currentPassword":"`+snPassword+`","newPassword":"`+snPassword+`-2"}`, nil, r.cookies["theauth_session"], r.cookies[snCookie])
	if chg.status != http.StatusNoContent {
		t.Fatalf("change: %d %s", chg.status, chg.body)
	}
	n := f.expectKinds(t, "password change", theauth.NoticePasswordChanged)[0]
	if n.UserID != f.user.ID || n.UserAgent != snUA || n.IPPrefix != "127.0.0.0/24" || n.ReportURL != "" {
		t.Fatalf("password notice = %+v", n)
	}
	tok, err := testutil.RequestPasswordResetForTest(f.a, ctx, f.user.Email)
	if err != nil {
		t.Fatal(err)
	}
	if err := testutil.ResetPasswordForTest(f.a, ctx, tok, snPassword+"-3"); err != nil {
		t.Fatal(err)
	}
	f.expectKinds(t, "password reset", theauth.NoticePasswordChanged)
	if err := f.a.ResetPasswordAdmin(ctx, f.user.Email, snPassword+"-4"); err != nil {
		t.Fatal(err)
	}
	f.expectKinds(t, "admin reset", theauth.NoticePasswordChanged)
}

func TestSigninNoticeSecurityEventAPIAndFilter(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices.Events = []theauth.SigninNoticeKind{theauth.NoticeEmailChanged}
	})
	ctx := context.Background()
	r := f.signin(t, f.user.Email)
	f.expectKinds(t, "filtered sign-in")
	if r.cookies[snCookie] == nil {
		t.Fatal("a filtered sign-in must still record the device")
	}
	details := map[string]string{"source": "test"}
	if err := f.a.NotifySecurityEvent(ctx, f.user.ID, theauth.NoticeEmailChanged, details); err != nil {
		t.Fatal(err)
	}
	details["source"] = "mutated"
	n := f.expectKinds(t, "email changed", theauth.NoticeEmailChanged)[0]
	if n.Details["source"] != "test" {
		t.Fatalf("details = %v", n.Details)
	}
	if err := f.a.NotifySecurityEvent(ctx, f.user.ID, theauth.NoticePasswordChanged, nil); err != nil {
		t.Fatal(err)
	}
	f.expectKinds(t, "filtered event")
	if err := f.a.NotifySecurityEvent(ctx, newULIDForTest(), theauth.NoticeEmailChanged, nil); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("unknown user = %v", err)
	}
	if err := f.a.NotifySecurityEvent(ctx, f.user.ID, "", nil); err == nil {
		t.Fatal("empty kind accepted")
	}
}

func TestSigninNoticeDefaultMail(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices.Notify = nil })
	f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"sn@example.test","password":"`+snPassword+`"}`,
		map[string]string{"User-Agent": snUA + "\t visit https://evil.example"})
	testutil.FlushSigninNoticesForTest(f.a)
	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	if len(f.sink.mails) != 1 {
		t.Fatalf("mails = %d", len(f.sink.mails))
	}
	m := f.sink.mails[0]
	if m.to != f.user.Email || !strings.Contains(m.body, "/auth/signin-notices/report?token=") || !strings.Contains(m.body, "127.0.0.0/24") {
		t.Fatalf("mail = %+v", m)
	}
	if strings.Contains(m.body, "evil.example") || strings.Contains(m.body, "127.0.0.1") {
		t.Fatalf("mail carries the raw user agent or full address: %s", m.body)
	}
}

func TestSigninNoticeDeliveryFailureNeverBreaksSignin(t *testing.T) {
	block := make(chan struct{})
	release := sync.OnceFunc(func() { close(block) })
	t.Cleanup(release)
	cases := map[string]func(context.Context, theauth.SigninNotice) error{
		"error": func(context.Context, theauth.SigninNotice) error { return errors.New("smtp down") },
		"panic": func(context.Context, theauth.SigninNotice) error { panic("boom") },
		"hang":  func(context.Context, theauth.SigninNotice) error { <-block; return nil },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
				c.SigninNotices.Notify, c.SigninNotices.SendTimeout = fn, 50*time.Millisecond
			})
			if name == "hang" {
				// Runs before the fixture's Close, which waits for the blocked send.
				t.Cleanup(release)
			}
			start := time.Now()
			r := f.signin(t, f.user.Email)
			if r.cookies["theauth_session"] == nil {
				t.Fatal("no session")
			}
			ev := f.pollAudit(t, "signin.notice_failed")
			if ev.Metadata["reason"] == nil || time.Since(start) > 3*time.Second {
				t.Fatalf("audit = %v", ev.Metadata)
			}
		})
	}
	t.Run("device store down", func(t *testing.T) {
		f := newSNFixture(t, nil)
		dev := f.signin(t, f.user.Email).cookies[snCookie]
		f.take()
		f.store.mu.Lock()
		f.store.failTouch = errors.New("db down")
		f.store.mu.Unlock()
		f.signin(t, f.user.Email, dev)
		f.expectKinds(t, "unverifiable device is reported", newDevice)
		f.waitAudit(t, "signin.notice_failed")
	})
}

var snTokenRe = regexp.MustCompile(`name="token" value="([^"]+)"`)

func reportToken(t *testing.T, n theauth.SigninNotice) string {
	t.Helper()
	u, err := url.Parse(n.ReportURL)
	if err != nil || u.Query().Get("token") == "" {
		t.Fatalf("report url %q: %v", n.ReportURL, err)
	}
	return u.Query().Get("token")
}

func (f snFixture) report(t *testing.T, tok string, hdr map[string]string, cookies ...*http.Cookie) snResp {
	t.Helper()
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range hdr {
		h[k] = v
	}
	return f.do(t, http.MethodPost, "/auth/signin-notices/report", url.Values{"token": {tok}}.Encode(), h, cookies...)
}

func TestSigninNoticeReport(t *testing.T) {
	var mu sync.Mutex
	var reports []theauth.SigninReport
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.TOTP = &theauth.TOTPConfig{Issuer: "sn"}
		c.TrustedDevices = &theauth.TrustedDevicesConfig{}
		c.PersistentSessions = &theauth.PersistentSessionsConfig{Secret: psSecret, RefreshRateLimitPerIP: 1000}
		c.LifecycleHooks = &theauth.LifecycleHooks{OnReportedNotMe: func(_ context.Context, u *theauth.User, r theauth.SigninReport) error {
			mu.Lock()
			defer mu.Unlock()
			if u.ID != r.UserID {
				t.Errorf("hook user mismatch")
			}
			reports = append(reports, r)
			return nil
		}}
	})
	ctx := context.Background()
	other := f.mkUser(t, "sn-bystander@example.test")
	body := `{"email":"sn@example.test","password":"` + snPassword + `","remember":true}`
	mine := f.do(t, http.MethodPost, "/auth/email-password/signin", body, nil)
	f.take()
	thief := f.do(t, http.MethodPost, "/auth/email-password/signin", body, nil)
	tok := reportToken(t, f.expectKinds(t, "thief", newDevice)[0])
	bystander := f.signin(t, other.Email)
	f.take()
	now := time.Now()
	if err := f.store.InsertTrustedDevice(ctx, theauth.TrustedDevice{ID: newULIDForTest(), UserID: f.user.ID,
		TokenHash: crypto.HashToken("trusted"), CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	alive := func(r snResp) bool {
		return f.do(t, http.MethodGet, "/auth/me", "", nil, r.cookies["theauth_session"]).status == http.StatusOK
	}
	for i := 0; i < 2; i++ {
		page := f.do(t, http.MethodGet, "/auth/signin-notices/report?token="+url.QueryEscape(tok), "", nil)
		m := snTokenRe.FindStringSubmatch(page.body)
		if page.status != http.StatusOK || m == nil || m[1] != tok || !strings.Contains(page.body, `method="post"`) {
			t.Fatalf("confirm page: %d %s", page.status, page.body)
		}
		csp := page.header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "form-action 'self'") {
			t.Fatalf("csp = %q", csp)
		}
		if page.header.Get("Cache-Control") != "no-store" || page.header.Get("Referrer-Policy") != "same-origin" || len(page.cookies) != 0 {
			t.Fatalf("headers = %v", page.header)
		}
	}
	if !alive(mine) || !alive(thief) {
		t.Fatal("GET changed state")
	}

	if r := f.report(t, tok, map[string]string{"Origin": "https://evil.example"}, mine.cookies["theauth_session"]); r.status != http.StatusForbidden {
		t.Fatalf("cross origin post = %d", r.status)
	}
	f.store.mu.Lock()
	f.store.failEnd = errors.New("db down")
	f.store.mu.Unlock()
	if r := f.report(t, tok, nil); r.status != http.StatusInternalServerError {
		t.Fatalf("post during outage = %d", r.status)
	}
	f.store.mu.Lock()
	f.store.failEnd = nil
	f.store.mu.Unlock()

	done := f.report(t, tok, nil)
	if done.status != http.StatusOK {
		t.Fatalf("report: %d %s", done.status, done.body)
	}
	if alive(mine) || alive(thief) || !alive(bystander) {
		t.Fatal("report did not revoke exactly the user's sessions")
	}
	for name, r := range map[string]snResp{"owner": mine, "thief": thief} {
		ref := f.do(t, http.MethodPost, "/auth/session/refresh", "", nil, r.cookies["theauth_remember"])
		if ref.status != http.StatusUnauthorized {
			t.Fatalf("%s remembered device survived: %d %s", name, ref.status, ref.body)
		}
	}
	if list, err := f.a.ListTrustedDevices(ctx, f.user.ID); err != nil || len(list) != 0 {
		t.Fatalf("trusted devices = %v, %v", list, err)
	}
	f.waitAudit(t, "signin.reported_not_me")
	mu.Lock()
	if len(reports) != 1 || reports[0].IPPrefix != "127.0.0.0/24" || reports[0].SignedInAt.IsZero() {
		t.Fatalf("hook calls = %+v", reports)
	}
	mu.Unlock()

	// The reported device is forgotten, the owner's earlier one is not.
	f.signin(t, f.user.Email, thief.cookies[snCookie])
	f.expectKinds(t, "reported device is new again", newDevice)
	f.signin(t, f.user.Email, mine.cookies[snCookie])
	f.expectKinds(t, "owner device stays known")

	used := f.report(t, tok, nil)
	forged := f.report(t, "nope.nope", nil)
	empty := f.report(t, "", nil)
	if used.status != http.StatusGone || forged.status != used.status || empty.status != used.status || forged.body != used.body || empty.body != used.body {
		t.Fatalf("used, forged, empty = %d %d %d", used.status, forged.status, empty.status)
	}
	if g := f.do(t, http.MethodGet, "/auth/signin-notices/report?token="+url.QueryEscape(tok), "", nil); g.status != http.StatusGone || g.body != used.body {
		t.Fatalf("used token page = %d", g.status)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 1 {
		t.Fatalf("hook fired %d times", len(reports))
	}
}

func TestSigninNoticeReportJSONExpiryForeignAndRateLimit(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices.ReportLinkTTL = time.Hour })
	f.signin(t, f.user.Email)
	tok := reportToken(t, f.take()[0])

	// A token from another install, and one whose row verifies under another secret, are refused.
	g := newSNFixture(t, nil)
	if r := g.report(t, tok, nil); r.status != http.StatusGone {
		t.Fatalf("foreign token = %d", r.status)
	}
	h, err := theauth.New(theauth.Config{Storage: f.store, BaseURL: "http://localhost",
		SigninNotices: &theauth.SigninNoticesConfig{Secret: bytes.Repeat([]byte("z"), 32), Notify: f.sink.notify}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	hs := httptest.NewServer(h.Handler())
	defer hs.Close()
	other := f
	other.srv = hs
	if r := other.report(t, tok, nil); r.status != http.StatusGone {
		t.Fatalf("token signed by another secret = %d", r.status)
	}

	f.clock.advance(2 * time.Hour)
	r := f.do(t, http.MethodPost, "/auth/signin-notices/report", `{"token":"`+tok+`"}`, nil)
	if r.status != http.StatusGone || !strings.Contains(r.body, `"report_link_invalid"`) {
		t.Fatalf("expired token = %d %s", r.status, r.body)
	}
	f.signin(t, f.user.Email)
	fresh := reportToken(t, f.take()[0])
	r = f.do(t, http.MethodPost, "/auth/signin-notices/report", `{"token":"`+fresh+`"}`, nil)
	if r.status != http.StatusOK || !strings.Contains(r.body, `"ok":true`) {
		t.Fatalf("json report = %d %s", r.status, r.body)
	}

	limited := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices.ReportRateLimitPerIP = 2 })
	var last int
	for i := 0; i < 4; i++ {
		last = limited.report(t, "x.y", nil).status
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("report endpoint not rate limited: %d", last)
	}
}

func TestSigninNoticeDisabledChangesNothing(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices = nil })
	r := f.signin(t, f.user.Email)
	if len(r.cookies) != 1 || r.cookies["theauth_session"] == nil {
		t.Fatalf("disabled install set cookies %v", r.cookies)
	}
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if p := f.do(t, m, "/auth/signin-notices/report", "", nil); p.status != http.StatusNotFound && p.status != http.StatusMethodNotAllowed {
			t.Fatalf("disabled: %s report = %d", m, p.status)
		}
	}
	if err := f.a.NotifySecurityEvent(context.Background(), f.user.ID, theauth.NoticeEmailChanged, nil); err != nil {
		t.Fatalf("disabled NotifySecurityEvent = %v", err)
	}
	f.expectKinds(t, "disabled")
}

func TestSigninNoticeNewRejectsBadConfig(t *testing.T) {
	key := bytes.Repeat([]byte("k"), 32)
	cases := map[string]theauth.Config{
		"no secret":       {Storage: memory.New(), SigninNotices: &theauth.SigninNoticesConfig{}},
		"short secret":    {Storage: memory.New(), SigninNotices: &theauth.SigninNoticesConfig{Secret: []byte("short")}},
		"cookie clash":    {Storage: memory.New(), EncryptionKey: key, SigninNotices: &theauth.SigninNoticesConfig{DeviceCookieName: "theauth_session"}},
		"negative ttl":    {Storage: memory.New(), EncryptionKey: key, SigninNotices: &theauth.SigninNoticesConfig{ReportLinkTTL: -time.Second}},
		"missing storage": {Storage: struct{ theauth.Storage }{memory.New()}, EncryptionKey: key, SigninNotices: &theauth.SigninNoticesConfig{}},
	}
	for name, cfg := range cases {
		cfg.BaseURL = "http://localhost"
		if _, err := theauth.New(cfg); err == nil {
			t.Fatalf("%s: New accepted an invalid SigninNotices config", name)
		}
	}
}

func TestSigninNoticeDoctor(t *testing.T) {
	has := func(a *theauth.TheAuth) bool {
		for _, fd := range a.Doctor(context.Background()).Findings {
			if fd.ID == theauth.DoctorSigninNoticesNoDelivery {
				return true
			}
		}
		return false
	}
	silent := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices.Notify, c.EmailSender = nil, nil })
	if !has(silent.a) {
		t.Fatal("no finding with neither Notify nor EmailSender")
	}
	for name, mut := range map[string]func(*theauth.Config, *snSink){
		"notify only": func(c *theauth.Config, _ *snSink) { c.EmailSender = nil },
		"sender only": func(c *theauth.Config, _ *snSink) { c.SigninNotices.Notify = nil },
		"feature off": func(c *theauth.Config, _ *snSink) { c.SigninNotices, c.EmailSender = nil, nil },
	} {
		if has(newSNFixture(t, mut).a) {
			t.Fatalf("%s: unexpected finding", name)
		}
	}
}
