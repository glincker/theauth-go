package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	ghprov "github.com/glincker/theauth-go/v2/provider/github"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
	"github.com/pquerna/otp/totp"
)

// conformanceDir is the canonical copy of the language neutral suite.
const conformanceDir = "../conformance/persistent-sessions"

// conformanceSuiteDigest pins the manifest. The SDK pins the same value; change both together.
const conformanceSuiteDigest = "53b627a8c3ad6727aabbce42283bd7f2b036855f65b4ddb36c38f2b47d6273b8"

var updateConformanceManifest = flag.Bool("update-conformance-manifest", false, "rewrite conformance/persistent-sessions/manifest.json")

// Paths and methods this implementation does not have. Each must carry a reason; a scenario that
// uses anything else unsupported fails.
var psUnsupported = map[string]string{
	"method:login_approval": "theauth-go has no login approval sign-in",
	"path:account_recovery": "theauth-go has no account recovery flow",
}

type psManifest struct {
	Version     int               `json:"version"`
	Scenarios   map[string]string `json:"scenarios"`
	SuiteDigest string            `json:"suiteDigest"`
}

func suiteDigest(files map[string]string) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		_, _ = fmt.Fprintf(h, "%s %s\n", n, files[n])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func loadConformanceFiles(t *testing.T) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(conformanceDir, "scenarios", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no conformance scenarios: %v", err)
	}
	out := map[string][]byte{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = b
	}
	return out
}

// TestPersistentConformanceManifest catches drift: every scenario must match the manifest, and the
// manifest must match the digest pinned here and in the SDK.
func TestPersistentConformanceManifest(t *testing.T) {
	files := loadConformanceFiles(t)
	sums := map[string]string{}
	for n, b := range files {
		s := sha256.Sum256(b)
		sums[n] = hex.EncodeToString(s[:])
	}
	path := filepath.Join(conformanceDir, "manifest.json")
	if *updateConformanceManifest {
		b, _ := json.MarshalIndent(psManifest{Version: 1, Scenarios: sums, SuiteDigest: suiteDigest(sums)}, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("manifest rewritten, suiteDigest %s: pin it here and in the SDK", suiteDigest(sums))
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m psManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Scenarios) != len(sums) {
		t.Fatalf("manifest lists %d scenarios, folder has %d", len(m.Scenarios), len(sums))
	}
	for n, s := range sums {
		if m.Scenarios[n] != s {
			t.Errorf("%s changed without updating the manifest", n)
		}
	}
	if d := suiteDigest(m.Scenarios); d != m.SuiteDigest || d != conformanceSuiteDigest {
		t.Fatalf("suite digest %s, manifest %s, pinned %s: update the manifest and the pin in both repositories", d, m.SuiteDigest, conformanceSuiteDigest)
	}
}

type psScenario struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Config      psConfig         `json:"config"`
	Steps       []map[string]any `json:"steps"`
}

type psConfig struct {
	SessionTTL       int64 `json:"sessionTtl"`
	IdleTimeout      int64 `json:"idleTimeout"`
	AbsoluteLifetime int64 `json:"absoluteLifetime"`
	Grace            int64 `json:"grace"`
	MaxSessions      int   `json:"maxSessions"`
	AccountState     bool  `json:"accountState"`
	TOTP             bool  `json:"totp"`
}

func TestPersistentSessionsConformance(t *testing.T) {
	for name, raw := range loadConformanceFiles(t) {
		var sc psScenario
		if err := json.Unmarshal(raw, &sc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Run(strings.TrimSuffix(name, ".json"), func(t *testing.T) {
			t.Parallel()
			newPSHarness(t, sc.Config).run(sc.Steps)
		})
	}
}

type psClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *psClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *psClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type psInstance struct {
	a   *theauth.TheAuth
	srv *httptest.Server
}

type psUser struct {
	id       theauth.ULID
	email    string
	password string
	totp     string
	recovery []string
	passkey  *softAuthenticator
}

// psTok is what a client holds after a sign-in or refresh.
type psTok struct {
	user, remember, session string
	rememberRaw, sessionRaw string
	signin                  theauth.Session
}

type psHarness struct {
	t       *testing.T
	store   *memory.Store
	clock   *psClock
	cfg     psConfig
	mock    *httptest.Server
	inst    map[string]*psInstance
	users   map[string]*psUser
	saved   map[string]psTok
	skipped map[string]bool
	issued  []string

	mu       sync.Mutex
	decision string
	limits   map[theauth.ULID]theauth.RememberLimits
}

var psSecret = bytes.Repeat([]byte("k"), 32)

func newPSHarness(t *testing.T, cfg psConfig) *psHarness {
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 3600
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 30 * 86400
	}
	if cfg.AbsoluteLifetime == 0 {
		cfg.AbsoluteLifetime = 90 * 86400
	}
	if cfg.Grace == 0 {
		cfg.Grace = 30
	}
	h := &psHarness{
		t: t, store: memory.New(), clock: &psClock{now: time.Now()}, cfg: cfg,
		inst: map[string]*psInstance{}, users: map[string]*psUser{}, saved: map[string]psTok{},
		skipped: map[string]bool{}, decision: "allow", limits: map[theauth.ULID]theauth.RememberLimits{},
	}
	h.mock = mockGitHubServer(t, "gho_ps", "oauth-ps@example.test", 77)
	h.startInstance("default")
	return h
}

func (h *psHarness) config() theauth.Config {
	sec := func(n int64) time.Duration { return time.Duration(n) * time.Second }
	cfg := theauth.Config{
		Storage: h.store, BaseURL: "http://localhost", SessionTTL: sec(h.cfg.SessionTTL),
		RateLimitPerIP: 100000, RateLimitPerEmail: 100000, EmailSender: email.Noop{},
		EncryptionKey: bytes.Repeat([]byte("e"), 32), PostLoginRedirect: "/after-login",
		AccountState: h.cfg.AccountState,
		WebAuthn:     &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "conformance", RPOrigins: []string{"http://localhost"}},
		Providers: []theauth.Provider{ghprov.New(ghprov.Config{
			ClientID: "cid", ClientSecret: "csec",
			TokenURL: h.mock.URL + "/login/oauth/access_token", UserURL: h.mock.URL + "/user",
			EmailsURL: h.mock.URL + "/user/emails", AuthorizeURL: h.mock.URL + "/login/oauth/authorize",
		})},
		PersistentSessions: &theauth.PersistentSessionsConfig{
			Secret: psSecret, IdleTimeout: sec(h.cfg.IdleTimeout), AbsoluteLifetime: sec(h.cfg.AbsoluteLifetime),
			Grace: sec(h.cfg.Grace), RefreshRateLimitPerIP: 100000,
			Limits: func(_ context.Context, in theauth.RememberLimitsInput) theauth.RememberLimits {
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.limits[in.UserID]
			},
			Check: func(context.Context, theauth.RefreshCheckInput) (theauth.RefreshDecision, error) {
				h.mu.Lock()
				defer h.mu.Unlock()
				switch h.decision {
				case "deny":
					return theauth.RefreshDeny, nil
				case "revoke":
					return theauth.RefreshRevoke, nil
				case "error":
					return theauth.RefreshAllow, errors.New("policy backend down")
				}
				return theauth.RefreshAllow, nil
			},
		},
	}
	if h.cfg.TOTP {
		cfg.TOTP = &theauth.TOTPConfig{Issuer: "conformance"}
	}
	if h.cfg.MaxSessions > 0 {
		cfg.SessionPolicy = &theauth.SessionPolicy{MaxConcurrentSessions: h.cfg.MaxSessions, Overflow: theauth.SessionEvictOldest}
	}
	return cfg
}

func (h *psHarness) startInstance(name string) {
	a, err := theauth.New(h.config())
	if err != nil {
		h.t.Fatalf("New: %v", err)
	}
	testutil.SetSessionClockForTest(a, h.clock.Now)
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	h.t.Cleanup(func() { srv.Close(); a.Close() })
	h.inst[name] = &psInstance{a: a, srv: srv}
}

func (h *psHarness) instance(step map[string]any) *psInstance {
	name, _ := step["instance"].(string)
	if name == "" {
		name = "default"
	}
	in, ok := h.inst[name]
	if !ok {
		h.t.Fatalf("unknown instance %q", name)
	}
	return in
}

type psResp struct {
	status  int
	code    string
	cookies map[string]*http.Cookie
	raw     map[string]string
	body    []byte
	header  http.Header
}

var psNoRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (h *psHarness) do(in *psInstance, method, path string, body any, cookies map[string]string) psResp {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, in.srv.URL+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", "http://localhost")
	}
	for k, v := range cookies {
		if v != "" {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
	}
	resp, err := psNoRedirect.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out := psResp{status: resp.StatusCode, cookies: map[string]*http.Cookie{}, raw: map[string]string{}, header: resp.Header}
	out.body, _ = io.ReadAll(resp.Body)
	for _, line := range resp.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err == nil {
			out.cookies[c.Name] = c
			// Max-Age is computed per response, so identity is name, value and Expires.
			out.raw[c.Name] = c.Name + "=" + c.Value + "; Expires=" + c.Expires.UTC().Format(http.TimeFormat)
		}
	}
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(out.body, &e)
	out.code = e.Code
	return out
}

func str(step map[string]any, k string) string { s, _ := step[k].(string); return s }
func num(step map[string]any, k string) int64  { f, _ := step[k].(float64); return int64(f) }
func boolean(step map[string]any, k string) (bool, bool) {
	b, ok := step[k].(bool)
	return b, ok
}
func expectOf(step map[string]any) map[string]any { e, _ := step["expect"].(map[string]any); return e }

func (h *psHarness) tok(name string) psTok {
	h.t.Helper()
	t, ok := h.saved[name]
	if !ok {
		h.t.Fatalf("no saved result %q", name)
	}
	return t
}

func (h *psHarness) familyOf(name string) *theauth.SessionFamilyRecord {
	h.t.Helper()
	t := h.tok(name)
	sel, _, _ := strings.Cut(t.remember, ".")
	id, err := parseULIDForTest(sel)
	if err != nil {
		h.t.Fatalf("%s holds no remember token", name)
	}
	f, err := h.store.SessionFamilyByID(context.Background(), id)
	if err != nil {
		h.t.Fatalf("family of %s: %v", name, err)
	}
	return f
}

// refs lists the saved names a step reads, so steps about a skipped device are skipped too.
func refs(step map[string]any) []string {
	var out []string
	for _, k := range []string{"remember", "session", "of", "target", "keep", "actor", "as", "sameAs"} {
		if s := str(step, k); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (h *psHarness) run(steps []map[string]any) {
	for i, step := range steps {
		op := str(step, "op")
		skip := false
		for _, r := range refs(step) {
			if h.skipped[r] {
				skip = true
			}
		}
		if skip {
			if s := str(step, "save"); s != "" {
				h.skipped[s] = true
			}
			continue
		}
		h.t.Logf("step %d: %s", i, op)
		h.step(op, step)
	}
}

func (h *psHarness) unsupported(key string, step map[string]any) bool {
	reason, ok := psUnsupported[key]
	if !ok {
		return false
	}
	h.t.Logf("skipped %s: %s", key, reason)
	if s := str(step, "save"); s != "" {
		h.skipped[s] = true
	}
	if s := str(step, "target"); s != "" {
		h.skipped[s] = true
	}
	return true
}

func (h *psHarness) step(op string, step map[string]any) {
	ctx := context.Background()
	t := h.t
	switch op {
	case "user":
		h.mkUser(str(step, "name"))
	case "advance":
		h.clock.advance(time.Duration(num(step, "seconds")) * time.Second)
	case "signin":
		method := str(step, "method")
		if h.unsupported("method:"+method, step) {
			return
		}
		remember, _ := boolean(step, "remember")
		tk := h.signin(str(step, "user"), method, remember)
		h.saved[str(step, "save")] = tk
		exp := expectOf(step)
		if want, ok := boolean(exp, "family"); ok && want != (tk.remember != "") {
			t.Fatalf("signin %s remember=%v: remember token issued = %v", method, remember, tk.remember != "")
		}
		if m := str(exp, "method"); m != "" && tk.remember != "" {
			if got := h.familyOf(str(step, "save")).Method; got != m {
				t.Fatalf("signin %s recorded method %q", m, got)
			}
		}
	case "refresh":
		h.refreshStep(step)
	case "refresh_parallel":
		h.parallelStep(step)
	case "authenticate":
		r := h.do(h.instance(step), http.MethodGet, "/auth/me", nil, map[string]string{"theauth_session": h.tok(str(step, "session")).session})
		if want, _ := boolean(expectOf(step), "ok"); want != (r.status == http.StatusOK) {
			t.Fatalf("authenticate %s: status %d, want ok=%v", str(step, "session"), r.status, want)
		}
	case "step_up":
		tk := h.tok(str(step, "session"))
		r := h.do(h.instance(step), http.MethodPost, "/auth/step-up", map[string]any{"method": "password", "password": h.users[tk.user].password}, map[string]string{"theauth_session": tk.session})
		if r.status != http.StatusOK {
			t.Fatalf("step-up: %d %s", r.status, r.body)
		}
	case "expect_session":
		tk := h.tok(str(step, "session"))
		sess, _, err := testutil.ValidateSessionForTest(h.inst["default"].a, ctx, tk.session)
		if err != nil {
			t.Fatalf("expect_session: %v", err)
		}
		if el, ok := boolean(step, "elevated"); ok && !el && sess.ElevatedUntil != nil {
			t.Fatal("refreshed session carries step-up elevation")
		}
		if from := str(step, "freshAuthFrom"); from != "" {
			orig := h.tok(from).signin
			if !sess.AuthTime.Equal(orig.AuthTime) || sess.CreatedAt.After(orig.CreatedAt) {
				t.Fatalf("refreshed session auth time %v created %v; original sign-in %v %v", sess.AuthTime, sess.CreatedAt, orig.AuthTime, orig.CreatedAt)
			}
			if strings.Join(sess.AuthMethods, ",") != strings.Join(orig.AuthMethods, ",") {
				t.Fatalf("refreshed session methods %v, sign-in %v", sess.AuthMethods, orig.AuthMethods)
			}
		}
	case "expect_family":
		f := h.familyOf(str(step, "of"))
		if want, ok := boolean(step, "revoked"); ok && want != (f.RevokedAt != nil) {
			t.Fatalf("family of %s revoked = %v, want %v", str(step, "of"), f.RevokedAt != nil, want)
		}
		if g, ok := step["generation"]; ok && int64(g.(float64)) != f.Generation {
			t.Fatalf("family generation %d, want %v", f.Generation, g)
		}
	case "revoke":
		h.revoke(step)
	case "check_hook":
		h.mu.Lock()
		h.decision = str(step, "decision")
		h.mu.Unlock()
	case "limits_hook":
		h.mu.Lock()
		h.limits[h.users[str(step, "user")].id] = theauth.RememberLimits{
			IdleTimeout:      time.Duration(num(step, "idleTimeout")) * time.Second,
			AbsoluteLifetime: time.Duration(num(step, "absoluteLifetime")) * time.Second,
		}
		h.mu.Unlock()
	case "instance":
		h.startInstance(str(step, "name"))
	case "restart":
		name := str(step, "instance")
		h.inst[name].srv.Close()
		h.inst[name].a.Close()
		h.startInstance(name)
	case "list":
		r := h.do(h.instance(step), http.MethodGet, "/auth/session-families", nil, map[string]string{"theauth_session": h.tok(str(step, "as")).session})
		var body struct {
			Devices []theauth.SessionFamily `json:"devices"`
		}
		if err := json.Unmarshal(r.body, &body); err != nil || r.status != http.StatusOK {
			t.Fatalf("list: %d %s", r.status, r.body)
		}
		dormant := 0
		for _, d := range body.Devices {
			if !d.Live {
				dormant++
			}
		}
		exp := expectOf(step)
		if int64(len(body.Devices)) != num(exp, "count") || int64(dormant) != num(exp, "dormant") {
			t.Fatalf("list: %d devices, %d dormant; want %v", len(body.Devices), dormant, exp)
		}
	case "rename", "forget", "revoke_device":
		h.deviceStep(op, step)
	case "expect_hashes_only":
		h.expectHashesOnly()
	default:
		t.Fatalf("unknown op %q", op)
	}
}

func (h *psHarness) mkUser(name string) *psUser {
	u := &psUser{email: name + "@ps.example.test", password: "conformance-password-1"}
	stored, err := h.store.CreateUser(context.Background(), theauth.User{ID: newULIDForTest(), Email: u.email, CreatedAt: time.Now(), UpdatedAt: time.Now()})
	if err != nil {
		h.t.Fatal(err)
	}
	u.id = stored.ID
	hash, err := crypto.HashPassword(u.password)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.store.SetUserPassword(context.Background(), u.id, hash); err != nil {
		h.t.Fatal(err)
	}
	// Magic link sign-in to a never verified password account asks first, so these start verified.
	if err := h.store.MarkEmailVerified(context.Background(), u.id); err != nil {
		h.t.Fatal(err)
	}
	h.users[name] = u
	return u
}

func (h *psHarness) fromResp(user string, r psResp, prev psTok) psTok {
	tk := prev
	tk.user = user
	if c := r.cookies["theauth_session"]; c != nil && c.Value != "" {
		tk.session, tk.sessionRaw = c.Value, r.raw["theauth_session"]
	}
	if c := r.cookies["theauth_remember"]; c != nil && c.Value != "" {
		tk.remember, tk.rememberRaw = c.Value, r.raw["theauth_remember"]
	}
	for _, v := range []string{tk.session, tk.remember} {
		if v != "" {
			h.issued = append(h.issued, v)
		}
	}
	return tk
}

func (h *psHarness) signin(user, method string, remember bool) psTok {
	t := h.t
	in := h.inst["default"]
	u := h.users[user]
	var tk psTok
	switch method {
	case "password":
		r := h.do(in, http.MethodPost, "/auth/email-password/signin", map[string]any{"email": u.email, "password": u.password, "remember": remember}, nil)
		if r.status != http.StatusOK {
			t.Fatalf("password signin: %d %s", r.status, r.body)
		}
		tk = h.fromResp(user, r, psTok{})
	case "signup":
		addr := fmt.Sprintf("%s+%d@ps.example.test", user, len(h.issued))
		r := h.do(in, http.MethodPost, "/auth/email-password/signup", map[string]any{"email": addr, "password": u.password, "remember": remember}, nil)
		if r.status >= 300 {
			t.Fatalf("signup: %d %s", r.status, r.body)
		}
		tk = h.fromResp(user, r, psTok{})
	case "mfa":
		h.ensureTOTP(u)
		r := h.do(in, http.MethodPost, "/auth/email-password/signin", map[string]any{"email": u.email, "password": u.password, "remember": remember}, nil)
		if r.status != http.StatusOK || !bytes.Contains(r.body, []byte("totp_required")) {
			t.Fatalf("mfa first step: %d %s", r.status, r.body)
		}
		cookies := map[string]string{"theauth_session": r.cookies["theauth_session"].Value}
		if c := r.cookies["theauth_remember_intent"]; c != nil && c.Value != "" {
			cookies["theauth_remember_intent"] = c.Value
		}
		code := u.recovery[0]
		u.recovery = u.recovery[1:]
		r2 := h.do(in, http.MethodPost, "/auth/totp/recovery", map[string]any{"code": code}, cookies)
		if r2.status != http.StatusOK {
			t.Fatalf("mfa second step: %d %s", r2.status, r2.body)
		}
		tk = h.fromResp(user, r2, psTok{})
	case "magic_link":
		r := h.do(in, http.MethodPost, "/auth/magic-link", map[string]any{"email": u.email, "remember": remember}, nil)
		if r.status != http.StatusOK {
			t.Fatalf("magic link request: %d %s", r.status, r.body)
		}
		raw, err := testutil.RequestMagicLinkForTest(in.a, context.Background(), u.email)
		if err != nil {
			t.Fatal(err)
		}
		cookies := map[string]string{}
		if c := r.cookies["theauth_remember_intent"]; c != nil && c.MaxAge >= 0 && c.Value != "" {
			cookies["theauth_remember_intent"] = c.Value
		}
		r2 := h.do(in, http.MethodGet, "/auth/magic-link/verify?token="+url.QueryEscape(raw), nil, cookies)
		if r2.status != http.StatusOK {
			t.Fatalf("magic link verify: %d %s", r2.status, r2.body)
		}
		tk = h.fromResp(user, r2, psTok{})
	case "oauth":
		q := "0"
		if remember {
			q = "1"
		}
		r := h.do(in, http.MethodGet, "/auth/providers/github/start?remember="+q, nil, nil)
		if r.status != http.StatusFound {
			t.Fatalf("oauth start: %d %s", r.status, r.body)
		}
		loc, _ := url.Parse(r.header.Get("Location"))
		cookies := map[string]string{"theauth_oauth_state": r.cookies["theauth_oauth_state"].Value}
		if c := r.cookies["theauth_remember_intent"]; c != nil && c.MaxAge >= 0 && c.Value != "" {
			cookies["theauth_remember_intent"] = c.Value
		}
		r2 := h.do(in, http.MethodGet, "/auth/providers/github/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), nil, cookies)
		if r2.status != http.StatusFound {
			t.Fatalf("oauth callback: %d %s", r2.status, r2.body)
		}
		tk = h.fromResp(user, r2, psTok{})
	case "passkey":
		if u.passkey == nil {
			u.passkey = newSoftAuthenticator(t, "localhost", "http://localhost")
			creation, regTok, err := in.a.BeginPasskeyRegistration(context.Background(), u.id)
			if err != nil {
				t.Fatal(err)
			}
			body := u.passkey.register(t, softB64([]byte(creation.Response.Challenge)))
			if _, err := in.a.FinishPasskeyRegistration(context.Background(), u.id, regTok, "conformance", bytes.NewReader(body)); err != nil {
				t.Fatalf("passkey registration: %v", err)
			}
		}
		r := h.do(in, http.MethodPost, "/auth/webauthn/login/begin", map[string]any{"remember": remember}, nil)
		if r.status != http.StatusOK {
			t.Fatalf("passkey begin: %d %s", r.status, r.body)
		}
		var begin struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(r.body, &begin); err != nil || begin.PublicKey.Challenge == "" {
			t.Fatalf("passkey begin body: %v %s", err, r.body)
		}
		cookies := map[string]string{}
		for name, c := range r.cookies {
			if c.MaxAge >= 0 && c.Value != "" {
				cookies[name] = c.Value
			}
		}
		r2 := h.do(in, http.MethodPost, "/auth/webauthn/login/finish", json.RawMessage(u.passkey.assert(t, begin.PublicKey.Challenge, u.id[:])), cookies)
		if r2.status != http.StatusOK {
			t.Fatalf("passkey finish: %d %s", r2.status, r2.body)
		}
		tk = h.fromResp(user, r2, psTok{})
	case "email_code":
		ctx := theauth.WithRememberMethod(context.Background(), remember, "email_code")
		s, err := in.a.IssueSessionByUserID(ctx, u.id, "conformance", "203.0.113.9")
		if err != nil {
			t.Fatal(err)
		}
		tk = psTok{user: user, session: s}
		if rt, _, ok := theauth.RememberFromContext(ctx); ok {
			tk.remember = rt
		}
		h.issued = append(h.issued, tk.session, tk.remember)
	default:
		t.Fatalf("no harness for method %q", method)
	}
	if tk.session == "" {
		t.Fatalf("signin %s set no session cookie", method)
	}
	sess, _, err := testutil.ValidateSessionForTest(in.a, context.Background(), tk.session)
	if err != nil {
		t.Fatalf("signin %s session invalid: %v", method, err)
	}
	tk.signin = *sess
	return tk
}

func (h *psHarness) ensureTOTP(u *psUser) {
	if u.totp != "" {
		return
	}
	ctx := context.Background()
	in := h.inst["default"].a
	res, err := testutil.BeginTOTPEnrollmentForTest(in, ctx, u.id, u.email)
	if err != nil {
		h.t.Fatal(err)
	}
	code, err := totp.GenerateCode(res.Secret, time.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	codes, err := testutil.FinishTOTPEnrollmentForTest(in, ctx, u.id, res.EnrollmentID, code)
	if err != nil {
		h.t.Fatal(err)
	}
	u.totp, u.recovery = res.Secret, codes
}

func (h *psHarness) refresh(in *psInstance, tk psTok, withSession bool) psResp {
	cookies := map[string]string{"theauth_remember": tk.remember}
	if withSession {
		cookies["theauth_session"] = tk.session
	}
	return h.do(in, http.MethodPost, "/auth/session/refresh", nil, cookies)
}

func (h *psHarness) checkRefresh(r psResp, exp map[string]any, label string) {
	t := h.t
	ok, _ := boolean(exp, "ok")
	if ok != (r.status == http.StatusOK) {
		t.Fatalf("%s: status %d code %q, want ok=%v", label, r.status, r.code, ok)
	}
	if c := str(exp, "code"); c != "" && c != r.code {
		t.Fatalf("%s: code %q, want %q", label, r.code, c)
	}
	if !ok {
		return
	}
	var body struct {
		Rotated bool `json:"rotated"`
	}
	_ = json.Unmarshal(r.body, &body)
	if want, has := boolean(exp, "rotated"); has && want != body.Rotated {
		t.Fatalf("%s: rotated %v, want %v", label, body.Rotated, want)
	}
	if body.Rotated && (r.raw["theauth_session"] == "" || r.raw["theauth_remember"] == "") {
		t.Fatalf("%s: rotated without both cookies", label)
	}
}

func (h *psHarness) refreshStep(step map[string]any) {
	tk := h.tok(str(step, "remember"))
	withSession := false
	if s := str(step, "session"); s != "" {
		tk.session = h.tok(s).session
		withSession = true
	}
	r := h.refresh(h.instance(step), tk, withSession)
	exp := expectOf(step)
	h.checkRefresh(r, exp, "refresh "+str(step, "remember"))
	if r.status != http.StatusOK {
		return
	}
	nt := h.fromResp(tk.user, r, tk)
	nt.signin = tk.signin
	if same := str(exp, "sameAs"); same != "" {
		o := h.tok(same)
		if nt.sessionRaw != o.sessionRaw || nt.rememberRaw != o.rememberRaw {
			h.t.Fatalf("refresh: cookies differ from %s\n got %s | %s\nwant %s | %s", same, nt.sessionRaw, nt.rememberRaw, o.sessionRaw, o.rememberRaw)
		}
	}
	if g, ok := exp["generation"]; ok {
		if f := h.familyOfTok(nt); f.Generation != int64(g.(float64)) {
			h.t.Fatalf("refresh: generation %d, want %v", f.Generation, g)
		}
	}
	if s := str(step, "save"); s != "" {
		h.saved[s] = nt
	}
}

func (h *psHarness) familyOfTok(tk psTok) *theauth.SessionFamilyRecord {
	sel, _, _ := strings.Cut(tk.remember, ".")
	id, err := parseULIDForTest(sel)
	if err != nil {
		h.t.Fatal(err)
	}
	f, err := h.store.SessionFamilyByID(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	return f
}

func (h *psHarness) parallelStep(step map[string]any) {
	tk := h.tok(str(step, "remember"))
	n := int(num(step, "count"))
	in := h.instance(step)
	out := make([]psResp, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out[i] = h.refresh(in, tk, false)
		}()
	}
	close(start)
	wg.Wait()
	exp := expectOf(step)
	distinct := map[string]bool{}
	for i, r := range out {
		h.checkRefresh(r, exp, fmt.Sprintf("parallel refresh %d", i))
		distinct[r.raw["theauth_session"]+"|"+r.raw["theauth_remember"]] = true
	}
	if d := num(exp, "distinct"); d > 0 && int64(len(distinct)) != d {
		h.t.Fatalf("parallel refresh gave %d distinct cookie pairs, want %d", len(distinct), d)
	}
	nt := h.fromResp(tk.user, out[0], tk)
	if g, ok := exp["generation"]; ok && h.familyOfTok(nt).Generation != int64(g.(float64)) {
		h.t.Fatalf("parallel refresh generation %d, want %v", h.familyOfTok(nt).Generation, g)
	}
	h.saved[str(step, "save")] = nt
}

func (h *psHarness) revoke(step map[string]any) {
	path := str(step, "path")
	if h.unsupported("path:"+path, step) {
		return
	}
	ctx := context.Background()
	in := h.inst["default"]
	target := h.tok(str(step, "target"))
	u := h.users[target.user]
	var keep psTok
	if k := str(step, "keep"); k != "" {
		keep = h.tok(k)
	}
	f := h.familyOfTok(target)
	need := func(r psResp, want int) {
		if r.status != want {
			h.t.Fatalf("revoke %s: status %d %s", path, r.status, r.body)
		}
	}
	var err error
	switch path {
	case "logout":
		need(h.do(in, http.MethodDelete, "/auth/sessions/current", nil, map[string]string{"theauth_session": target.session, "theauth_remember": target.remember}), http.StatusNoContent)
	case "revoke_one":
		need(h.do(in, http.MethodDelete, "/auth/sessions/"+f.SessionID.String(), nil, map[string]string{"theauth_session": keep.session}), http.StatusNoContent)
	case "revoke_others":
		need(h.do(in, http.MethodPost, "/auth/sessions/revoke-others", nil, map[string]string{"theauth_session": keep.session}), http.StatusOK)
	case "revoke_all":
		err = in.a.RevokeUserSessions(ctx, u.id)
	case "password_change":
		next := u.password + "-2"
		need(h.do(in, http.MethodPost, "/auth/password/change", map[string]any{"currentPassword": u.password, "newPassword": next}, map[string]string{"theauth_session": keep.session}), http.StatusNoContent)
		u.password = next
	case "password_reset":
		tok, terr := testutil.RequestPasswordResetForTest(in.a, ctx, u.email)
		if terr != nil || tok == "" {
			h.t.Fatalf("reset token: %v", terr)
		}
		next := u.password + "-r"
		need(h.do(in, http.MethodPost, "/auth/email-password/reset", map[string]any{"token": tok, "newPassword": next}, nil), http.StatusOK)
		u.password = next
	case "mfa_reset":
		h.ensureTOTP(u)
		need(h.do(in, http.MethodDelete, "/auth/totp/", nil, map[string]string{"theauth_session": keep.session}), http.StatusNoContent)
	case "disable":
		err = in.a.DisableUser(ctx, u.id)
	case "enable":
		err = in.a.EnableUser(ctx, u.id)
	case "delete":
		err = in.a.DeleteUser(ctx, u.id)
	case "scim_deprovision":
		// Reproduces the SCIM handler: disable, revoke sessions, then the audit event it emits.
		now := time.Now()
		if err = h.store.SetUserDisabledAt(ctx, u.id, &now); err == nil {
			err = h.store.RevokeUserSessions(ctx, u.id)
		}
		in.a.EmitAudit(ctx, "scim.user.deactivated", theauth.TargetRef{Type: "user", ID: u.id.String()}, nil)
	case "admin_revoke":
		// Reproduces the admin API handler: revoke the session row, then emit session.revoked.
		if err = h.store.RevokeSession(ctx, f.SessionID); err == nil {
			in.a.EmitAudit(ctx, "session.revoked", theauth.TargetRef{Type: "session", ID: f.SessionID.String()}, nil)
		}
	default:
		h.t.Fatalf("no harness for revocation path %q", path)
	}
	if err != nil {
		h.t.Fatalf("revoke %s: %v", path, err)
	}
}

func (h *psHarness) deviceStep(op string, step map[string]any) {
	actor := h.tok(str(step, "actor"))
	fam := h.familyOf(str(step, "target"))
	in := h.instance(step)
	cookies := map[string]string{"theauth_session": actor.session}
	var r psResp
	switch op {
	case "rename":
		r = h.do(in, http.MethodPatch, "/auth/session-families/"+fam.ID.String(), map[string]any{"label": str(step, "label")}, cookies)
	case "forget":
		r = h.do(in, http.MethodPost, "/auth/session-families/"+fam.ID.String()+"/forget", nil, cookies)
	case "revoke_device":
		r = h.do(in, http.MethodDelete, "/auth/session-families/"+fam.ID.String(), nil, cookies)
	}
	exp := expectOf(step)
	if c := str(exp, "code"); c != "" {
		if r.code != c || r.status != http.StatusNotFound {
			h.t.Fatalf("%s: %d %q, want %s", op, r.status, r.code, c)
		}
		return
	}
	if r.status != http.StatusNoContent {
		h.t.Fatalf("%s: %d %s", op, r.status, r.body)
	}
	if op == "rename" && h.familyOf(str(step, "target")).Label != str(step, "label") {
		h.t.Fatal("rename not stored")
	}
}

// expectHashesOnly checks that no token handed to a client appears in any stored family or session.
func (h *psHarness) expectHashesOnly() {
	ctx := context.Background()
	var dump strings.Builder
	for _, u := range h.users {
		fams, err := h.store.ListUserSessionFamilies(ctx, u.id)
		if err != nil {
			h.t.Fatal(err)
		}
		for _, f := range fams {
			fmt.Fprintf(&dump, "%+v %x\n", f, f.VerifierHash)
			if s, err := h.store.SessionByID(ctx, f.SessionID); err == nil {
				fmt.Fprintf(&dump, "%+v %x\n", *s, s.TokenHash)
			}
		}
	}
	all := dump.String()
	if all == "" {
		h.t.Fatal("nothing stored to inspect")
	}
	for _, tok := range h.issued {
		if tok == "" {
			continue
		}
		_, verifier, _ := strings.Cut(tok, ".")
		for _, needle := range []string{tok, verifier, hex.EncodeToString([]byte(tok))} {
			if needle != "" && strings.Contains(all, needle) {
				h.t.Fatalf("plaintext token found in storage")
			}
		}
	}
}

func newULIDForTest() theauth.ULID { return ulid.New() }

func parseULIDForTest(s string) (theauth.ULID, error) { return oklogulid.ParseStrict(s) }
