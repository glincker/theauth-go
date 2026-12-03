package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/email"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// psStore wraps the memory store to inject failures and pauses. Embedding keeps every optional
// capability visible to theauth.New.
type psStore struct {
	*memory.Store
	mu             sync.Mutex
	failFamilyByID error
	failUserByID   error
	failRevoke     error
	pauseCreate    chan struct{}
	createReached  chan struct{}
}

func (s *psStore) SessionFamilyByID(ctx context.Context, id theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	s.mu.Lock()
	err := s.failFamilyByID
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.Store.SessionFamilyByID(ctx, id)
}

func (s *psStore) UserByID(ctx context.Context, id theauth.ULID) (*theauth.User, error) {
	s.mu.Lock()
	err := s.failUserByID
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.Store.UserByID(ctx, id)
}

func (s *psStore) CreateSession(ctx context.Context, sess theauth.Session) (theauth.Session, error) {
	s.mu.Lock()
	pause, reached := s.pauseCreate, s.createReached
	s.mu.Unlock()
	if pause != nil {
		close(reached)
		<-pause
	}
	return s.Store.CreateSession(ctx, sess)
}

func (s *psStore) revokeErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failRevoke
}

func (s *psStore) RevokeSessionFamily(ctx context.Context, id theauth.ULID, reason string, at time.Time) (*theauth.SessionFamilyRecord, error) {
	if err := s.revokeErr(); err != nil {
		return nil, err
	}
	return s.Store.RevokeSessionFamily(ctx, id, reason, at)
}

func (s *psStore) RevokeUserSessionFamilies(ctx context.Context, userID, keep theauth.ULID, reason string, at time.Time) ([]theauth.SessionFamilyRecord, error) {
	if err := s.revokeErr(); err != nil {
		return nil, err
	}
	return s.Store.RevokeUserSessionFamilies(ctx, userID, keep, reason, at)
}

type psFixture struct {
	a     *theauth.TheAuth
	store *psStore
	srv   *httptest.Server
	user  theauth.User
	clock *psClock
}

const psPassword = "persistent-password-1"

func newPSFixture(t *testing.T, mutate func(*theauth.Config)) psFixture {
	t.Helper()
	store := &psStore{Store: memory.New()}
	clock := &psClock{now: time.Now()}
	cfg := theauth.Config{
		Storage: store, BaseURL: "http://localhost", SessionTTL: time.Hour,
		RateLimitPerIP: 1000, RateLimitPerEmail: 1000,
		PersistentSessions: &theauth.PersistentSessionsConfig{Secret: psSecret, RefreshRateLimitPerIP: 1000},
	}
	if mutate != nil {
		mutate(&cfg)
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
	u, err := store.CreateUser(context.Background(), theauth.User{ID: newULIDForTest(), Email: "ps@example.test", CreatedAt: time.Now(), UpdatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := crypto.HashPassword(psPassword)
	if err := store.SetUserPassword(context.Background(), u.ID, hash); err != nil {
		t.Fatal(err)
	}
	return psFixture{a: a, store: store, srv: srv, user: u, clock: clock}
}

func (f psFixture) req(t *testing.T, method, path, body string, hdr map[string]string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	r, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	resp, err := psNoRedirect.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func cookieNamed(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var sameOrigin = map[string]string{"Origin": "http://localhost"}

// signinRemember signs in with remember on and returns the session and remember cookies.
func (f psFixture) signinRemember(t *testing.T) (*http.Cookie, *http.Cookie) {
	t.Helper()
	resp := f.req(t, http.MethodPost, "/auth/email-password/signin", `{"email":"ps@example.test","password":"`+psPassword+`","remember":true}`, sameOrigin)
	s, r := cookieNamed(resp, "theauth_session"), cookieNamed(resp, "theauth_remember")
	if resp.StatusCode != http.StatusOK || s == nil || r == nil {
		t.Fatalf("signin: %d session=%v remember=%v", resp.StatusCode, s, r)
	}
	if !r.HttpOnly || r.SameSite != http.SameSiteLaxMode || r.Path != "/" {
		t.Fatalf("remember cookie attributes: %+v", r)
	}
	return s, r
}

func TestPersistentDisabledKeepsRoutesAndCookies(t *testing.T) {
	f := newPSFixture(t, func(c *theauth.Config) { c.PersistentSessions = nil })
	resp := f.req(t, http.MethodPost, "/auth/email-password/signin", `{"email":"ps@example.test","password":"`+psPassword+`","remember":true}`, sameOrigin)
	if resp.StatusCode != http.StatusOK || cookieNamed(resp, "theauth_remember") != nil || cookieNamed(resp, "theauth_remember_intent") != nil {
		t.Fatalf("disabled: status %d, remember cookies present", resp.StatusCode)
	}
	for _, p := range []struct{ m, path string }{{http.MethodPost, "/auth/session/refresh"}, {http.MethodGet, "/auth/session-families"}} {
		if r := f.req(t, p.m, p.path, "", sameOrigin); r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("disabled: %s %s = %d, want no route", p.m, p.path, r.StatusCode)
		}
	}
	if _, err := f.a.RefreshSession(context.Background(), theauth.RefreshInput{RememberToken: "x"}); !errors.Is(err, theauth.ErrPersistentSessionsDisabled) {
		t.Fatalf("RefreshSession disabled = %v", err)
	}
	r := f.req(t, http.MethodGet, "/auth/me", "", nil, &http.Cookie{Name: "theauth_remember", Value: "x"})
	if r.StatusCode != http.StatusUnauthorized || r.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("disabled /me = %d", r.StatusCode)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r.Body)
	if strings.Contains(buf.String(), "session_expired") {
		t.Fatal("disabled install returned the session_expired code")
	}
}

func TestPersistentNewRejectsBadConfig(t *testing.T) {
	cases := map[string]func(*theauth.PersistentSessionsConfig){
		"short secret":   func(c *theauth.PersistentSessionsConfig) { c.Secret = []byte("short") },
		"short previous": func(c *theauth.PersistentSessionsConfig) { c.PreviousSecrets = [][]byte{[]byte("x")} },
		"long grace":     func(c *theauth.PersistentSessionsConfig) { c.Grace = time.Hour },
		"cookie clash":   func(c *theauth.PersistentSessionsConfig) { c.CookieName = "theauth_session" },
		"negative idle":  func(c *theauth.PersistentSessionsConfig) { c.IdleTimeout = -time.Second },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			ps := &theauth.PersistentSessionsConfig{Secret: psSecret}
			mut(ps)
			if _, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", PersistentSessions: ps}); err == nil {
				t.Fatal("New accepted an invalid PersistentSessions config")
			}
		})
	}
}

func TestPersistentRefreshCSRFAndTransport(t *testing.T) {
	f := newPSFixture(t, nil)
	_, rem := f.signinRemember(t)
	for name, hdr := range map[string]map[string]string{
		"no origin headers": nil,
		"foreign origin":    {"Origin": "https://evil.example"},
		"same-site fetch":   {"Sec-Fetch-Site": "same-site"},
	} {
		if r := f.req(t, http.MethodPost, "/auth/session/refresh", "", hdr, rem); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: refresh = %d, want 403", name, r.StatusCode)
		}
	}
	if r := f.req(t, http.MethodGet, "/auth/session/refresh", "", sameOrigin, rem); r.StatusCode == http.StatusOK {
		t.Fatal("refresh answered a GET")
	}
	// The general CSRF switch does not turn the refresh check off.
	g := newPSFixture(t, func(c *theauth.Config) { c.DisableCSRFProtection = true })
	_, rem2 := g.signinRemember(t)
	if r := g.req(t, http.MethodPost, "/auth/session/refresh", "", nil, rem2); r.StatusCode != http.StatusForbidden {
		t.Fatalf("refresh without origin and CSRF disabled = %d, want 403", r.StatusCode)
	}
	// With cookies configured Secure, plain http is refused even from a trusted origin.
	s := newPSFixture(t, func(c *theauth.Config) { c.SecureCookie = true })
	if r := s.req(t, http.MethodPost, "/auth/session/refresh", "", sameOrigin, &http.Cookie{Name: "theauth_remember", Value: "x"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("secure cookies over http = %d, want 403", r.StatusCode)
	}
}

func TestPersistentSessionExpiredCode(t *testing.T) {
	f := newPSFixture(t, nil)
	sess, rem := f.signinRemember(t)
	f.clock.advance(2 * time.Hour)
	r := f.req(t, http.MethodGet, "/auth/me", "", nil, sess, rem)
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r.Body)
	if r.StatusCode != http.StatusUnauthorized || !strings.Contains(buf.String(), `"session_expired"`) {
		t.Fatalf("expired session with remember cookie = %d %s", r.StatusCode, buf.String())
	}
	r = f.req(t, http.MethodGet, "/auth/me", "", nil, sess)
	buf.Reset()
	_, _ = buf.ReadFrom(r.Body)
	if strings.Contains(buf.String(), "session_expired") {
		t.Fatal("session_expired sent to a client without a remember cookie")
	}
	ref := f.req(t, http.MethodPost, "/auth/session/refresh", "", sameOrigin, sess, rem)
	ns := cookieNamed(ref, "theauth_session")
	if ref.StatusCode != http.StatusOK || ns == nil {
		t.Fatalf("refresh = %d", ref.StatusCode)
	}
	if r := f.req(t, http.MethodGet, "/auth/me", "", nil, ns); r.StatusCode != http.StatusOK {
		t.Fatalf("/me with refreshed session = %d", r.StatusCode)
	}
}

func TestRememberRoutesWrapPasskey(t *testing.T) {
	f := newPSFixture(t, func(c *theauth.Config) {
		c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "ps", RPOrigins: []string{"http://localhost"}}
	})
	r := f.req(t, http.MethodPost, "/auth/webauthn/login/begin", `{"remember":true}`, sameOrigin)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("passkey begin = %d", r.StatusCode)
	}
	if c := cookieNamed(r, "theauth_remember_intent"); c == nil || c.Value == "" || !c.HttpOnly {
		t.Fatal("passkey begin with remember set no intent cookie")
	}
}

func TestPersistentLogoutWinsOverInflightRefresh(t *testing.T) {
	f := newPSFixture(t, nil)
	_, rem := f.signinRemember(t)
	f.clock.advance(2 * time.Hour)
	f.store.mu.Lock()
	f.store.pauseCreate, f.store.createReached = make(chan struct{}), make(chan struct{})
	pause, reached := f.store.pauseCreate, f.store.createReached
	f.store.mu.Unlock()
	type out struct {
		res theauth.RefreshResult
		err error
	}
	done := make(chan out, 1)
	go func() {
		res, err := f.a.RefreshSession(context.Background(), theauth.RefreshInput{RememberToken: rem.Value})
		done <- out{res, err}
	}()
	<-reached
	f.store.mu.Lock()
	f.store.pauseCreate = nil
	f.store.mu.Unlock()
	// Logout with only the remember cookie: the session is dead, the device must still end.
	lo := f.req(t, http.MethodDelete, "/auth/sessions/current", "", sameOrigin, rem)
	if lo.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d", lo.StatusCode)
	}
	close(pause)
	got := <-done
	if !errors.Is(got.err, theauth.ErrRememberInvalid) {
		t.Fatalf("refresh racing logout = %v, want ErrRememberInvalid", got.err)
	}
	fams, _ := f.store.ListUserSessionFamilies(context.Background(), f.user.ID)
	if len(fams) != 0 {
		t.Fatalf("family survived logout: %+v", fams)
	}
	f.clock.advance(time.Second)
	if _, err := f.a.RefreshSession(context.Background(), theauth.RefreshInput{RememberToken: rem.Value}); err == nil {
		t.Fatal("remember token still refreshes after logout")
	}
}

func TestPersistentTransientErrorsDoNotRevoke(t *testing.T) {
	f := newPSFixture(t, nil)
	_, rem := f.signinRemember(t)
	f.clock.advance(2 * time.Hour)
	ctx := context.Background()
	f.store.mu.Lock()
	f.store.failFamilyByID = errors.New("db down")
	f.store.mu.Unlock()
	r := f.req(t, http.MethodPost, "/auth/session/refresh", "", sameOrigin, rem)
	if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
		t.Fatalf("refresh with store down = %d", r.StatusCode)
	}
	if c := cookieNamed(r, "theauth_remember"); c != nil {
		t.Fatal("transient failure cleared the remember cookie")
	}
	f.store.mu.Lock()
	f.store.failFamilyByID, f.store.failUserByID = nil, errors.New("db down")
	f.store.mu.Unlock()
	if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value}); !errors.Is(err, theauth.ErrRefreshUnavailable) {
		t.Fatalf("refresh with user lookup down = %v", err)
	}
	f.store.mu.Lock()
	f.store.failUserByID = nil
	f.store.mu.Unlock()
	if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value}); err != nil {
		t.Fatalf("refresh after outage = %v, want success", err)
	}
}

func TestPersistentExclusionsAndRebind(t *testing.T) {
	ctx := context.Background()
	t.Run("EligibleHookRefuses", func(t *testing.T) {
		f := newPSFixture(t, func(c *theauth.Config) {
			c.PersistentSessions.Eligible = func(context.Context, theauth.RememberEligibility) bool { return false }
		})
		resp := f.req(t, http.MethodPost, "/auth/email-password/signin", `{"email":"ps@example.test","password":"`+psPassword+`","remember":true}`, sameOrigin)
		if resp.StatusCode != http.StatusOK || cookieNamed(resp, "theauth_remember") != nil {
			t.Fatal("ineligible sign-in was remembered")
		}
	})
	t.Run("RotateSessionKeepsDevice", func(t *testing.T) {
		f := newPSFixture(t, nil)
		sc, rem := f.signinRemember(t)
		old, _, err := testutil.ValidateSessionForTest(f.a, ctx, sc.Value)
		if err != nil {
			t.Fatal(err)
		}
		_, ns, err := f.a.RotateSession(ctx, *old)
		if err != nil {
			t.Fatal(err)
		}
		fams, _ := f.a.ListSessionFamilies(ctx, f.user.ID, ns.ID)
		if len(fams) != 1 || fams[0].SessionID != ns.ID || !fams[0].Current {
			t.Fatalf("family not moved to the rotated session: %+v", fams)
		}
		f.clock.advance(2 * time.Hour)
		if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value}); err != nil {
			t.Fatalf("refresh after RotateSession = %v", err)
		}
	})
	t.Run("OnReuseAndPageGate", func(t *testing.T) {
		var reused []theauth.SessionFamily
		var mu sync.Mutex
		f := newPSFixture(t, func(c *theauth.Config) {
			c.PersistentSessions.OnReuse = func(_ context.Context, fam theauth.SessionFamily) {
				mu.Lock()
				reused = append(reused, fam)
				mu.Unlock()
			}
		})
		_, rem := f.signinRemember(t)
		f.clock.advance(2 * time.Hour)
		req := httptest.NewRequest(http.MethodGet, "http://localhost/app", nil)
		req.AddCookie(rem)
		w := httptest.NewRecorder()
		sess, user, err := f.a.RefreshFromRequest(w, req)
		if err != nil || sess == nil || user == nil || user.ID != f.user.ID {
			t.Fatalf("RefreshFromRequest = %v, %v", sess, err)
		}
		if cookieNamed(w.Result(), "theauth_session") == nil || cookieNamed(w.Result(), "theauth_remember") == nil {
			t.Fatal("page gate did not write both cookies")
		}
		res, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: cookieNamed(w.Result(), "theauth_remember").Value})
		if err != nil || !res.Rotated {
			t.Fatalf("second refresh = %v", err)
		}
		f.clock.advance(time.Minute)
		if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value}); !errors.Is(err, theauth.ErrRememberReused) {
			t.Fatalf("old token = %v, want reuse", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(reused) != 1 || reused[0].SessionID == (theauth.ULID{}) {
			t.Fatalf("OnReuse calls = %+v", reused)
		}
	})
	t.Run("ProgrammaticRememberAndLimits", func(t *testing.T) {
		f := newPSFixture(t, nil)
		c := theauth.WithRemember(ctx, true)
		if _, err := f.a.IssueSessionByUserID(c, f.user.ID, "ua", "203.0.113.1"); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := theauth.RememberFromContext(c); !ok {
			t.Fatal("programmatic remember issued no token")
		}
		if err := f.a.SetPersistentSessionLimits(0, time.Hour); err == nil {
			t.Fatal("SetPersistentSessionLimits accepted a zero idle timeout")
		}
	})
}

func TestPersistentReviewRegressions(t *testing.T) {
	ctx := context.Background()
	t.Run("AnotherUserSigningInEndsTheOldDevice", func(t *testing.T) {
		f := newPSFixture(t, nil)
		_, remA := f.signinRemember(t)
		bob, err := f.store.CreateUser(ctx, theauth.User{ID: newULIDForTest(), Email: "bob@example.test", CreatedAt: time.Now(), UpdatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		hash, _ := crypto.HashPassword(psPassword)
		_ = f.store.SetUserPassword(ctx, bob.ID, hash)
		resp := f.req(t, http.MethodPost, "/auth/email-password/signin", `{"email":"bob@example.test","password":"`+psPassword+`"}`, sameOrigin, remA)
		sessB := cookieNamed(resp, "theauth_session")
		if c := cookieNamed(resp, "theauth_remember"); c == nil || c.MaxAge >= 0 {
			t.Fatal("a sign-in without remember did not clear the earlier remember cookie")
		}
		// Even if the browser kept the old cookie, refresh never switches accounts.
		if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: remA.Value, SessionToken: sessB.Value}); err == nil {
			t.Fatal("refresh with another user's live session succeeded")
		}
		f.clock.advance(2 * time.Hour)
		if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: remA.Value}); !errors.Is(err, theauth.ErrRememberInvalid) {
			t.Fatalf("replaced device still refreshes: %v", err)
		}
	})
	t.Run("SameUserLiveSessionIsANoop", func(t *testing.T) {
		f := newPSFixture(t, nil)
		_, rem := f.signinRemember(t)
		resp := f.req(t, http.MethodPost, "/auth/email-password/signin", `{"email":"ps@example.test","password":"`+psPassword+`","remember":true}`, sameOrigin)
		other := cookieNamed(resp, "theauth_session")
		res, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value, SessionToken: other.Value})
		if err != nil || res.Rotated {
			t.Fatalf("refresh beside a live session = %+v, %v; want a no-op", res, err)
		}
	})
	t.Run("RefreshRespectsSessionCap", func(t *testing.T) {
		f := newPSFixture(t, func(c *theauth.Config) {
			c.SessionPolicy = &theauth.SessionPolicy{MaxConcurrentSessions: 1, Overflow: theauth.SessionReject}
		})
		_, rem := f.signinRemember(t)
		f.clock.advance(2 * time.Hour)
		// Another device holds the only slot; written directly so the setup itself is not capped.
		now := time.Now()
		if _, err := f.store.CreateSession(ctx, theauth.Session{ID: newULIDForTest(), UserID: f.user.ID, TokenHash: crypto.HashToken("other-device"),
			CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		_, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value})
		if !errors.Is(err, theauth.ErrRefreshDenied) {
			t.Fatalf("refresh over the cap = %v, want ErrRefreshDenied", err)
		}
		fams, _ := f.store.ListUserSessionFamilies(ctx, f.user.ID)
		if len(fams) != 1 {
			t.Fatal("a capped refresh revoked the device")
		}
	})
	t.Run("SessionScopedRevocationEndsDevice", func(t *testing.T) {
		f := newPSFixture(t, nil)
		sc, rem := f.signinRemember(t)
		s, _, _ := testutil.ValidateSessionForTest(f.a, ctx, sc.Value)
		// SCIM removal from one organization revokes sessions in storage, then emits this event.
		_ = f.store.RevokeSession(ctx, s.ID)
		f.a.EmitAudit(ctx, "scim.user.org_deactivated", theauth.TargetRef{Type: "user", ID: f.user.ID.String()}, nil)
		if fams, _ := f.store.ListUserSessionFamilies(ctx, f.user.ID); len(fams) != 0 {
			t.Fatal("device survived a session scoped revocation")
		}
		f.clock.advance(2 * time.Hour)
		if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value}); err == nil {
			t.Fatal("revoked device refreshed")
		}
	})
	t.Run("RevokeJustRotatedSessionEndsDevice", func(t *testing.T) {
		f := newPSFixture(t, nil)
		sc, rem := f.signinRemember(t)
		old, _, _ := testutil.ValidateSessionForTest(f.a, ctx, sc.Value)
		f.clock.advance(2 * time.Hour)
		if _, err := f.a.RefreshSession(ctx, theauth.RefreshInput{RememberToken: rem.Value}); err != nil {
			t.Fatal(err)
		}
		if err := f.a.RevokeSessionFamilyBySession(ctx, old.ID); err != nil {
			t.Fatal(err)
		}
		if fams, _ := f.store.ListUserSessionFamilies(ctx, f.user.ID); len(fams) != 0 {
			t.Fatal("revoking the session from before the rotation left the device alive")
		}
	})
	t.Run("PageGateIgnoresCrossSiteNavigation", func(t *testing.T) {
		f := newPSFixture(t, nil)
		_, rem := f.signinRemember(t)
		f.clock.advance(2 * time.Hour)
		req := httptest.NewRequest(http.MethodGet, "http://localhost/app", nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.AddCookie(rem)
		w := httptest.NewRecorder()
		if _, _, err := f.a.RefreshFromRequest(w, req); !errors.Is(err, theauth.ErrRefreshDenied) {
			t.Fatalf("cross-site page gate = %v", err)
		}
		if cookieNamed(w.Result(), "theauth_remember") != nil {
			t.Fatal("cross-site navigation rotated the remember token")
		}
	})
	t.Run("HostPrefixedCookieName", func(t *testing.T) {
		f := newPSFixture(t, func(c *theauth.Config) {
			c.SecureCookie = true
			c.SuppressSecureCookieWarning = true
			c.PersistentSessions.CookieName = "__Host-remember"
			c.EmailSender = email.Noop{}
		})
		resp := f.req(t, http.MethodPost, "/auth/magic-link", `{"email":"ps@example.test","remember":true}`, sameOrigin)
		c := cookieNamed(resp, "__Secure-remember_intent")
		if resp.StatusCode != http.StatusOK || c == nil || c.Value == "" {
			t.Fatalf("magic link request = %d, intent cookie %v", resp.StatusCode, c)
		}
	})
}

func TestRememberIntentIsBoundToItsFlow(t *testing.T) {
	signin := `{"email":"ps@example.test","password":"` + psPassword + `"}`
	request := func(t *testing.T, f psFixture) *http.Cookie {
		t.Helper()
		resp := f.req(t, http.MethodPost, "/auth/magic-link", `{"email":"ps@example.test","remember":true}`, sameOrigin)
		c := cookieNamed(resp, "theauth_remember_intent")
		if c == nil || c.Value == "" {
			t.Fatalf("magic link request = %d, no intent cookie", resp.StatusCode)
		}
		return c
	}
	withEmail := func(c *theauth.Config) { c.EmailSender = email.Noop{} }
	t.Run("NewSignInWithoutRememberDropsStaleIntent", func(t *testing.T) {
		f := newPSFixture(t, withEmail)
		intent := request(t, f)
		resp := f.req(t, http.MethodPost, "/auth/email-password/signin", signin, sameOrigin, intent)
		if resp.StatusCode != http.StatusOK || cookieNamed(resp, "theauth_remember") != nil {
			t.Fatalf("a stale intent remembered a new sign-in: %d", resp.StatusCode)
		}
		if c := cookieNamed(resp, "theauth_remember_intent"); c == nil || c.MaxAge >= 0 {
			t.Fatal("the stale intent cookie was not cleared")
		}
	})
	t.Run("MagicLinkIntentIsForItsEmailOnly", func(t *testing.T) {
		f := newPSFixture(t, withEmail)
		intent := request(t, f)
		ctx := context.Background()
		bob, err := f.store.CreateUser(ctx, theauth.User{ID: newULIDForTest(), Email: "bob@example.test", CreatedAt: time.Now(), UpdatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := testutil.RequestMagicLinkForTest(f.a, ctx, bob.Email)
		if err != nil {
			t.Fatal(err)
		}
		resp := f.req(t, http.MethodGet, "/auth/magic-link/verify?token="+url.QueryEscape(raw), "", nil, intent)
		if resp.StatusCode != http.StatusOK || cookieNamed(resp, "theauth_remember") != nil {
			t.Fatalf("another person's intent remembered this sign-in: %d", resp.StatusCode)
		}
	})
}

func TestPersistentFamilyFailureKeepsOtherRevocations(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("family store down")
	cases := map[string]func(*testing.T, psFixture, *theauth.Session, *http.Cookie, *http.Cookie) error{
		"DisableUser": func(_ *testing.T, f psFixture, _ *theauth.Session, _, _ *http.Cookie) error {
			return f.a.DisableUser(ctx, f.user.ID)
		},
		"SetMustChangePassword": func(_ *testing.T, f psFixture, _ *theauth.Session, _, _ *http.Cookie) error {
			return f.a.SetMustChangePassword(ctx, f.user.ID, true)
		},
		"ChangePassword": func(_ *testing.T, f psFixture, s *theauth.Session, _, _ *http.Cookie) error {
			_, err := f.a.ChangePassword(ctx, *s, psPassword, "another-passphrase-2")
			return err
		},
		"RevokeSession": func(_ *testing.T, f psFixture, s *theauth.Session, _, _ *http.Cookie) error {
			return f.a.RevokeSession(ctx, s.ID)
		},
		"RevokeUserSessions": func(_ *testing.T, f psFixture, _ *theauth.Session, _, _ *http.Cookie) error {
			return f.a.RevokeUserSessions(ctx, f.user.ID)
		},
		"RevokeOwnedSession": func(_ *testing.T, f psFixture, s *theauth.Session, _, _ *http.Cookie) error {
			return f.a.RevokeOwnedSession(ctx, f.user.ID, s.ID)
		},
		"RevokeOtherSessions": func(_ *testing.T, f psFixture, _ *theauth.Session, _, _ *http.Cookie) error {
			_, err := f.a.RevokeOtherSessions(ctx, f.user.ID, newULIDForTest())
			return err
		},
		"Logout": func(t *testing.T, f psFixture, _ *theauth.Session, sc, rem *http.Cookie) error {
			resp := f.req(t, http.MethodDelete, "/auth/sessions/current", "", sameOrigin, sc, rem)
			if c := cookieNamed(resp, "theauth_remember"); c != nil {
				t.Error("a failed logout cleared the cookie needed to retry it")
			}
			if resp.StatusCode == http.StatusInternalServerError {
				return boom
			}
			return nil
		},
		"LogoutSessionCookieOnly": func(t *testing.T, f psFixture, _ *theauth.Session, sc, _ *http.Cookie) error {
			if f.req(t, http.MethodDelete, "/auth/sessions/current", "", sameOrigin, sc).StatusCode == http.StatusInternalServerError {
				return boom
			}
			return nil
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPSFixture(t, func(c *theauth.Config) { c.AccountState = true })
			sc, rem := f.signinRemember(t)
			sess, _, err := testutil.ValidateSessionForTest(f.a, ctx, sc.Value)
			if err != nil {
				t.Fatal(err)
			}
			f.store.mu.Lock()
			f.store.failRevoke = boom
			f.store.mu.Unlock()
			if err := run(t, f, sess, sc, rem); !errors.Is(err, boom) {
				t.Errorf("error = %v, want the family failure", err)
			}
			got, err := f.store.SessionByID(ctx, sess.ID)
			if err != nil || got.RevokedAt == nil {
				t.Errorf("session was not revoked: %+v %v", got, err)
			}
		})
	}
}

// Only a rotation moves a device's idle clock, so a session that can outlive it is refused.
func TestPersistentIdleMustExceedSessionTTL(t *testing.T) {
	for _, idle := range []time.Duration{time.Hour, 2 * time.Hour} {
		_, err := theauth.New(theauth.Config{
			Storage: memory.New(), BaseURL: "http://localhost", SessionTTL: 2 * time.Hour,
			PersistentSessions: &theauth.PersistentSessionsConfig{Secret: psSecret, IdleTimeout: idle},
		})
		if err == nil {
			t.Fatalf("New accepted idle timeout %s with a 2h session", idle)
		}
	}
	f := newPSFixture(t, nil)
	if err := f.a.SetPersistentSessionLimits(time.Hour, 24*time.Hour); err == nil {
		t.Fatal("runtime limits accepted an idle timeout equal to the session TTL")
	}
}

func TestPersistentDeadFamilyBesideLiveSessionIsInvalid(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*testing.T, psFixture, theauth.ULID){
		"revoked": func(t *testing.T, f psFixture, id theauth.ULID) {
			if err := f.a.RevokeSessionFamily(ctx, f.user.ID, id); err != nil {
				t.Fatal(err)
			}
		},
		"forgotten": func(t *testing.T, f psFixture, id theauth.ULID) {
			if err := f.a.ForgetSessionFamily(ctx, f.user.ID, id); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(_ *testing.T, f psFixture, _ theauth.ULID) { f.clock.advance(31 * 24 * time.Hour) },
	}
	for name, kill := range cases {
		for _, own := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/own=%v", name, own), func(t *testing.T) {
				f := newPSFixture(t, nil)
				sc, rem := f.signinRemember(t)
				fams, _ := f.store.ListUserSessionFamilies(ctx, f.user.ID)
				if len(fams) != 1 {
					t.Fatalf("families = %d", len(fams))
				}
				if !own {
					resp := f.req(t, http.MethodPost, "/auth/email-password/signin", `{"email":"ps@example.test","password":"`+psPassword+`"}`, sameOrigin)
					sc = cookieNamed(resp, "theauth_session")
				}
				kill(t, f, fams[0].ID)
				// A fresh session keeps the request's side alive after the clock moved or a revocation.
				if own && name != "forgotten" || name == "expired" {
					now := f.clock.Now()
					row := theauth.Session{ID: fams[0].SessionID, UserID: f.user.ID, TokenHash: crypto.HashToken("live"), CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
					if !own {
						row.ID = newULIDForTest()
					}
					if _, err := f.store.CreateSession(ctx, row); err != nil {
						t.Fatal(err)
					}
					sc = &http.Cookie{Name: "theauth_session", Value: "live"}
				}
				resp := f.req(t, http.MethodPost, "/auth/session/refresh", "", sameOrigin, sc, rem)
				var buf bytes.Buffer
				_, _ = buf.ReadFrom(resp.Body)
				if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(buf.String(), theauth.CodeRememberInvalid) {
					t.Fatalf("refresh = %d %s", resp.StatusCode, buf.String())
				}
				if c := cookieNamed(resp, "theauth_remember"); c == nil || c.MaxAge >= 0 {
					t.Fatal("the dead remember cookie was not cleared")
				}
			})
		}
	}
}
