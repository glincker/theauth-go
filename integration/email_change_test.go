package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	ghprov "github.com/glincker/theauth-go/v2/provider/github"
	"github.com/glincker/theauth-go/v2/signals"
	"github.com/go-chi/chi/v5"
)

const (
	ecNew       = "ec-new@example.test"
	ecRequest   = "/auth/email/change"
	ecConfirm   = "/auth/email/change/confirm"
	ecUndo      = "/auth/email/change/undo"
	ecOldDomain = "sn@example.test"
)

var ecLink = regexp.MustCompile(`http://localhost(/auth/email/change/(?:confirm|undo))\?token=([A-Za-z0-9_\-=]+)`)

func newECFixture(t *testing.T, mutate func(*theauth.Config, *snSink)) snFixture {
	t.Helper()
	f := newSNFixture(t, func(c *theauth.Config, s *snSink) {
		c.SigninNotices = nil
		c.EmailChange = &theauth.EmailChangeConfig{RequestRateLimitPerUser: 1000, ConfirmRateLimitPerIP: 100000}
		if mutate != nil {
			mutate(c, s)
		}
	})
	f.user = ecVerify(t, f, f.user)
	return f
}

// ecVerify marks the user's address verified; only a verified previous address gets mail and undo.
func ecVerify(t *testing.T, f snFixture, u theauth.User) theauth.User {
	t.Helper()
	if err := f.store.MarkEmailVerified(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.UserByID(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return *got
}

// ecSession mints a session for the user without going through a rate limited route.
func ecSession(t *testing.T, f snFixture, u theauth.User) (string, theauth.Session, *http.Cookie) {
	t.Helper()
	tok, sess, err := testutil.IssueSessionForTest(f.a, context.Background(), u, snUA, "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	return tok, sess, &http.Cookie{Name: "theauth_session", Value: tok}
}

// ecMails waits for background delivery and returns and clears the sent mail.
func ecMails(f snFixture) []snMail {
	testutil.FlushEmailChangeForTest(f.a)
	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	out := f.sink.mails
	f.sink.mails = nil
	return out
}

func ecMailTo(mails []snMail, addr string) []snMail {
	var out []snMail
	for _, m := range mails {
		if strings.EqualFold(m.to, addr) {
			out = append(out, m)
		}
	}
	return out
}

func ecToken(t *testing.T, mails []snMail, addr, path string) string {
	t.Helper()
	for _, m := range ecMailTo(mails, addr) {
		if got := ecLink.FindStringSubmatch(m.body); got != nil && got[1] == path {
			return got[2]
		}
	}
	t.Fatalf("no %s link mailed to %s in %+v", path, addr, mails)
	return ""
}

func ecAsk(t *testing.T, f snFixture, cookie *http.Cookie, addr string) snResp {
	t.Helper()
	return f.do(t, http.MethodPost, ecRequest, `{"newEmail":"`+addr+`"}`, nil, cookie)
}

// ecStart requests a change for the user and returns the confirm token.
func ecStart(t *testing.T, f snFixture, u theauth.User, next string) string {
	t.Helper()
	_, _, c := ecSession(t, f, u)
	if r := ecAsk(t, f, c, next); r.status != http.StatusAccepted {
		t.Fatalf("request: %d %s", r.status, r.body)
	}
	return ecToken(t, ecMails(f), next, ecConfirm)
}

func ecPost(t *testing.T, f snFixture, path, token string) snResp {
	t.Helper()
	return f.do(t, http.MethodPost, path, `{"token":"`+token+`"}`, nil)
}

func ecEmail(t *testing.T, f snFixture, id theauth.ULID) string {
	t.Helper()
	u, err := f.store.UserByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u.Email
}

func ecAlive(f snFixture, token string) bool {
	_, _, err := testutil.ValidateSessionForTest(f.a, context.Background(), token)
	return err == nil
}

func ecCode(t *testing.T, r snResp, status int, code string) {
	t.Helper()
	if r.status != status || (code != "" && !strings.Contains(r.body, code)) {
		t.Fatalf("got %d %s, want %d %s", r.status, r.body, status, code)
	}
}

func TestEmailChangeHappyPath(t *testing.T) {
	var kinds []theauth.SigninNoticeKind
	var mu sync.Mutex
	f := newECFixture(t, func(c *theauth.Config, s *snSink) {
		c.PersistentSessions = &theauth.PersistentSessionsConfig{Secret: psSecret, RefreshRateLimitPerIP: 1000}
		c.TOTP = &theauth.TOTPConfig{Issuer: "ec"}
		c.SigninNotices = &theauth.SigninNoticesConfig{
			Events: []theauth.SigninNoticeKind{theauth.NoticeEmailChanged},
			Notify: func(_ context.Context, n theauth.SigninNotice) error {
				mu.Lock()
				defer mu.Unlock()
				kinds = append(kinds, n.Kind)
				return nil
			},
		}
	})
	ctx := context.Background()
	signin := f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"`+ecOldDomain+`","password":"`+snPassword+`","remember":true}`, nil)
	sess, remember := signin.cookies["theauth_session"], signin.cookies["theauth_remember"]
	if sess == nil || remember == nil {
		t.Fatalf("signin: %d %s", signin.status, signin.body)
	}
	magic, err := testutil.RequestMagicLinkForTest(f.a, ctx, ecOldDomain)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := testutil.RequestPasswordResetForTest(f.a, ctx, ecOldDomain)
	if err != nil {
		t.Fatal(err)
	}
	ecMails(f)

	r := ecAsk(t, f, sess, "  EC-New@Example.test ")
	if r.status != http.StatusAccepted {
		t.Fatalf("request: %d %s", r.status, r.body)
	}
	mails := ecMails(f)
	if len(mails) != 2 {
		t.Fatalf("mails = %+v", mails)
	}
	old := ecMailTo(mails, ecOldDomain)
	if len(old) != 1 || strings.Contains(old[0].body, "token=") || strings.Contains(old[0].body, ecNew) {
		t.Fatalf("old address notice = %+v", old)
	}
	token := ecToken(t, mails, ecNew, ecConfirm)

	// A mail scanner following the link changes nothing.
	page := f.do(t, http.MethodGet, ecConfirm+"?token="+url.QueryEscape(token), "", nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `method="post"`) || strings.Contains(page.body, ecOldDomain) {
		t.Fatalf("confirm page: %d %s", page.status, page.body)
	}
	if csp := page.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || page.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", page.header)
	}
	if ecEmail(t, f, f.user.ID) != ecOldDomain || !ecAlive(f, sess.Value) {
		t.Fatal("GET changed state")
	}

	done := f.do(t, http.MethodPost, ecConfirm, "token="+url.QueryEscape(token), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if done.status != http.StatusOK || done.cookies["theauth_session"] != nil {
		t.Fatalf("confirm: %d %s", done.status, done.body)
	}
	u, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil || u.Email != ecNew || u.EmailVerifiedAt == nil {
		t.Fatalf("user = %+v, %v", u, err)
	}
	if ecAlive(f, sess.Value) {
		t.Fatal("session survived the change")
	}
	if ref := f.do(t, http.MethodPost, "/auth/session/refresh", "", nil, sess, remember); ref.status == http.StatusOK {
		t.Fatalf("remembered device survived: %s", ref.body)
	}
	if _, _, err := testutil.ConsumeMagicLinkForTest(f.a, ctx, magic); err == nil {
		t.Fatal("pending magic link survived")
	}
	if err := testutil.ResetPasswordForTest(f.a, ctx, reset, "another-long-password-1"); err == nil {
		t.Fatal("pending reset token survived")
	}
	after := ecMails(f)
	undo := ecToken(t, after, ecOldDomain, ecUndo)
	if len(ecMailTo(after, ecNew)) != 0 {
		t.Fatalf("undo link sent to the new address: %+v", after)
	}
	testutil.FlushSigninNoticesForTest(f.a)
	mu.Lock()
	got := append([]theauth.SigninNoticeKind(nil), kinds...)
	mu.Unlock()
	if len(got) != 1 || got[0] != theauth.NoticeEmailChanged {
		t.Fatalf("notices = %v", got)
	}
	ev := f.waitAudit(t, "user.email_changed")
	raw, err := json.Marshal(ev)
	if err != nil || strings.Contains(strings.ToLower(string(raw)), "@example.test") {
		t.Fatalf("audit holds an address: %s %v", raw, err)
	}
	if ev.Metadata["new_email_hash"] != theauth.HashEmailForAudit(ecNew) || ev.Metadata["old_email_hash"] != theauth.HashEmailForAudit(ecOldDomain) {
		t.Fatalf("audit metadata = %v", ev.Metadata)
	}

	// Reuse is refused.
	ecCode(t, ecPost(t, f, ecConfirm, token), http.StatusGone, "email_change_invalid")

	// Undo: the page is inert, the post restores and revokes.
	newTok, _, _ := ecSession(t, f, *u)
	if p := f.do(t, http.MethodGet, ecUndo+"?token="+url.QueryEscape(undo), "", nil); p.status != http.StatusOK || ecEmail(t, f, f.user.ID) != ecNew {
		t.Fatalf("undo page: %d %s", p.status, p.body)
	}
	ecCode(t, ecPost(t, f, ecConfirm, undo), http.StatusGone, "email_change_invalid")
	if res := ecPost(t, f, ecUndo, undo); res.status != http.StatusOK {
		t.Fatalf("undo: %d %s", res.status, res.body)
	}
	if ecEmail(t, f, f.user.ID) != ecOldDomain || ecAlive(f, newTok) {
		t.Fatal("undo did not restore and revoke")
	}
	f.waitAudit(t, "user.email_change_undone")
	ecCode(t, ecPost(t, f, ecUndo, undo), http.StatusGone, "email_change_invalid")
}

func TestEmailChangeNeedsRecentAuthAndOrigin(t *testing.T) {
	f := newECFixture(t, nil)
	_, sess, c := ecSession(t, f, f.user)
	ecCode(t, f.do(t, http.MethodPost, ecRequest, `{"newEmail":"`+ecNew+`"}`, nil), http.StatusUnauthorized, "")
	ecCode(t, f.do(t, http.MethodPost, ecRequest, `{"newEmail":"`+ecNew+`"}`, map[string]string{"Origin": "https://evil.example"}, c), http.StatusForbidden, "csrf_origin_rejected")
	f.clock.advance(11 * time.Minute)
	ecCode(t, ecAsk(t, f, c, ecNew), http.StatusForbidden, "auth.recent_auth_required")
	var te *theauth.TheAuthError
	if err := f.a.RequestEmailChange(context.Background(), sess, ecNew); !errors.As(err, &te) || te.Code != theauth.CodeReauthRequired {
		t.Fatalf("stale session = %v", err)
	}
	if mails := ecMails(f); len(mails) != 0 {
		t.Fatalf("mails = %+v", mails)
	}
}

func TestEmailChangeValidation(t *testing.T) {
	f := newECFixture(t, nil)
	_, sess, c := ecSession(t, f, f.user)
	for _, bad := range []string{"", "nope", "Name <x@example.test>", "a@b@c", "x@example.test\\r\\nBcc: y@example.test", strings.Repeat("a", 250) + "@example.test"} {
		ecCode(t, ecAsk(t, f, c, bad), http.StatusBadRequest, "invalid_email")
	}
	ecCode(t, ecAsk(t, f, c, "SN@Example.test"), http.StatusBadRequest, "email_unchanged")
	revoked := sess
	if err := f.a.RevokeSession(context.Background(), sess.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.a.RequestEmailChange(context.Background(), revoked, ecNew); err == nil {
		t.Fatal("revoked session accepted")
	}
	if mails := ecMails(f); len(mails) != 0 {
		t.Fatalf("mails = %+v", mails)
	}
}

func TestEmailChangeTakenAddressAnswersTheSame(t *testing.T) {
	f := newECFixture(t, nil)
	holder := f.mkUser(t, "ec-holder@example.test")
	_, _, c := ecSession(t, f, f.user)
	taken := ecAsk(t, f, c, "EC-Holder@example.test")
	takenMails := ecMails(f)
	free := ecAsk(t, f, c, ecNew)
	freeMails := ecMails(f)
	if taken.status != http.StatusAccepted || free.status != taken.status || free.body != taken.body ||
		free.header.Get("Content-Type") != taken.header.Get("Content-Type") {
		t.Fatalf("taken %d %q, free %d %q", taken.status, taken.body, free.status, free.body)
	}
	if len(ecMailTo(takenMails, holder.Email)) != 0 || len(ecMailTo(takenMails, ecOldDomain)) != 1 || len(takenMails) != 1 {
		t.Fatalf("taken mails = %+v", takenMails)
	}
	if len(freeMails) != 2 {
		t.Fatalf("free mails = %+v", freeMails)
	}
}

func TestEmailChangeTakenMeanwhile(t *testing.T) {
	f := newECFixture(t, nil)
	tok, _, _ := ecSession(t, f, f.user)
	token := ecStart(t, f, f.user, ecNew)
	f.mkUser(t, ecNew)
	ecCode(t, ecPost(t, f, ecConfirm, token), http.StatusGone, "email_change_invalid")
	if ecEmail(t, f, f.user.ID) != ecOldDomain || !ecAlive(f, tok) {
		t.Fatal("a failed confirm had effects")
	}
}

func TestEmailChangeRacingConfirms(t *testing.T) {
	f := newECFixture(t, nil)
	token := ecStart(t, f, f.user, ecNew)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.a.ConfirmEmailChange(context.Background(), token); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || ecEmail(t, f, f.user.ID) != ecNew {
		t.Fatalf("wins = %d", wins.Load())
	}
	if n := len(ecMailTo(ecMails(f), ecOldDomain)); n != 1 {
		t.Fatalf("undo mails = %d, want 1", n)
	}
}

func TestEmailChangeExpiryReplaceAndCrossUser(t *testing.T) {
	f := newECFixture(t, nil)
	other := f.mkUser(t, "ec-other@example.test")
	first := ecStart(t, f, f.user, "ec-first@example.test")
	otherToken := ecStart(t, f, other, "ec-other-new@example.test")
	second := ecStart(t, f, f.user, ecNew)
	ecCode(t, ecPost(t, f, ecConfirm, first), http.StatusGone, "email_change_invalid")
	ecCode(t, ecPost(t, f, ecConfirm, "nonsense"), http.StatusGone, "email_change_invalid")
	ecCode(t, ecPost(t, f, ecConfirm, ""), http.StatusGone, "email_change_invalid")

	// Another user's session does not redirect a token: it only ever acts on its owner.
	_, _, c := ecSession(t, f, f.user)
	if r := f.do(t, http.MethodPost, ecConfirm, `{"token":"`+otherToken+`"}`, nil, c); r.status != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.status, r.body)
	}
	if ecEmail(t, f, f.user.ID) != ecOldDomain || ecEmail(t, f, other.ID) != "ec-other-new@example.test" {
		t.Fatal("token acted on the wrong user")
	}

	f.clock.advance(time.Hour + time.Minute)
	ecCode(t, ecPost(t, f, ecConfirm, second), http.StatusGone, "email_change_invalid")
	if p := f.do(t, http.MethodGet, ecConfirm+"?token="+second, "", nil); p.status != http.StatusGone {
		t.Fatalf("expired page: %d", p.status)
	}
}

func TestEmailChangeUndoAfterAnotherChange(t *testing.T) {
	f := newECFixture(t, nil)
	ctx := context.Background()
	change := func(next string) (undo string) {
		u, err := f.store.UserByID(ctx, f.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		token := ecStart(t, f, *u, next)
		if _, err := f.a.ConfirmEmailChange(ctx, token); err != nil {
			t.Fatal(err)
		}
		return ecToken(t, ecMails(f), u.Email, ecUndo)
	}
	first := change("ec-b@example.test")
	f.clock.advance(time.Minute)
	second := change("ec-c@example.test")
	// A second change does not defeat the first undo link, and the first undo cancels the second.
	if err := f.a.UndoEmailChange(ctx, first); err != nil {
		t.Fatal(err)
	}
	if got := ecEmail(t, f, f.user.ID); got != ecOldDomain {
		t.Fatalf("address = %q", got)
	}
	if err := f.a.UndoEmailChange(ctx, second); err == nil {
		t.Fatal("later undo link survived")
	}
}

func TestEmailChangeUndoExpiryAndReservation(t *testing.T) {
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.AccountState = true })
	ctx := context.Background()
	token := ecStart(t, f, f.user, ecNew)
	if _, err := f.a.ConfirmEmailChange(ctx, token); err != nil {
		t.Fatal(err)
	}
	undo := ecToken(t, ecMails(f), ecOldDomain, ecUndo)

	// While the link lives, nobody without the old mailbox can claim the old address.
	signup := f.do(t, http.MethodPost, "/auth/email-password/signup", `{"email":"SN@example.test","password":"`+snPassword+`"}`, nil)
	ecCode(t, signup, http.StatusConflict, "email_taken")
	magic, err := testutil.RequestMagicLinkForTest(f.a, ctx, ecOldDomain)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := testutil.ConsumeMagicLinkForTest(f.a, ctx, magic); err == nil {
		t.Fatal("magic link claimed a reserved address")
	}
	ecMails(f)
	squatter := f.mkUser(t, "ec-squat@example.test")
	_, _, sc := ecSession(t, f, squatter)
	ecCode(t, ecAsk(t, f, sc, ecOldDomain), http.StatusAccepted, "")
	if n := len(ecMailTo(ecMails(f), ecOldDomain)); n != 0 {
		t.Fatalf("a reserved address got a confirm link: %d", n)
	}

	if err := f.a.UndoEmailChange(ctx, undo); err != nil {
		t.Fatal(err)
	}
	// The restored account must reset its password before it can be used again.
	r := f.do(t, http.MethodPost, "/auth/email-password/signin", `{"email":"`+ecOldDomain+`","password":"`+snPassword+`"}`, nil)
	ecCode(t, r, http.StatusForbidden, theauth.CodePasswordChangeRequired)

	g := newECFixture(t, nil)
	token = ecStart(t, g, g.user, ecNew)
	if _, err := g.a.ConfirmEmailChange(ctx, token); err != nil {
		t.Fatal(err)
	}
	undo = ecToken(t, ecMails(g), ecOldDomain, ecUndo)
	g.clock.advance(72*time.Hour + time.Minute)
	ecCode(t, ecPost(t, g, ecUndo, undo), http.StatusGone, "email_change_invalid")
	if ecEmail(t, g, g.user.ID) != ecNew {
		t.Fatal("expired undo restored the address")
	}
}

func TestEmailChangeOldNoticeDisabled(t *testing.T) {
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.EmailChange.DisableOldAddressNotice = true })
	_, _, c := ecSession(t, f, f.user)
	ecAsk(t, f, c, ecNew)
	mails := ecMails(f)
	if len(mails) != 1 {
		t.Fatalf("mails = %+v", mails)
	}
	res, err := f.a.ConfirmEmailChange(context.Background(), ecToken(t, mails, ecNew, ecConfirm))
	if err != nil || !res.UndoExpiresAt.IsZero() || res.UserID != f.user.ID || res.NewEmail != ecNew || res.OldEmail != ecOldDomain {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if mails = ecMails(f); len(mails) != 0 {
		t.Fatalf("old address mailed: %+v", mails)
	}
}

func TestEmailChangeManagedAndVetoedUsers(t *testing.T) {
	veto := errors.New("no")
	var deny atomic.Bool
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) {
		c.EmailChange.Allow = func(context.Context, *theauth.User) error {
			if deny.Load() {
				return veto
			}
			return nil
		}
	})
	ctx := context.Background()
	scim := f.mkUser(t, "ec-scim@example.test")
	if err := f.store.UpdateUserSCIM(ctx, theauth.User{ID: scim.ID, Email: scim.Email, ExternalID: "ext-9"}); err != nil {
		t.Fatal(err)
	}
	saml := f.mkUser(t, "ec-saml@example.test")
	org, err := f.store.InsertOrganization(ctx, theauth.Organization{ID: newULIDForTest(), Name: "o", Slug: "ec-org", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := f.store.InsertSAMLConnection(ctx, theauth.SAMLConnection{ID: newULIDForTest(), OrganizationID: org.ID, CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	link := func(u theauth.ULID) {
		if _, err := f.store.UpsertSAMLIdentity(ctx, theauth.SAMLIdentity{ID: newULIDForTest(), ConnectionID: conn.ID, UserID: u, NameID: u.String(), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	link(saml.ID)
	for _, u := range []theauth.User{scim, saml} {
		_, _, c := ecSession(t, f, u)
		ecCode(t, ecAsk(t, f, c, "ec-x@example.test"), http.StatusForbidden, theauth.CodeEmailChangeNotAllowed)
	}
	// A user who becomes managed after asking cannot confirm.
	token := ecStart(t, f, f.user, ecNew)
	link(f.user.ID)
	ecCode(t, ecPost(t, f, ecConfirm, token), http.StatusForbidden, theauth.CodeEmailChangeNotAllowed)

	plain := f.mkUser(t, "ec-plain@example.test")
	deny.Store(true)
	_, sess, _ := ecSession(t, f, plain)
	if err := f.a.RequestEmailChange(ctx, sess, "ec-y@example.test"); !errors.Is(err, veto) {
		t.Fatalf("veto = %v", err)
	}
}

func TestEmailChangeAllowManagedUsers(t *testing.T) {
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.EmailChange.AllowManagedUsers = true })
	if err := f.store.UpdateUserSCIM(context.Background(), theauth.User{ID: f.user.ID, Email: f.user.Email, ExternalID: "ext-1"}); err != nil {
		t.Fatal(err)
	}
	ecStart(t, f, f.user, ecNew)
}

func TestEmailChangeRequestRateLimit(t *testing.T) {
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.EmailChange.RequestRateLimitPerUser = 2 })
	other := f.mkUser(t, "ec-rl@example.test")
	_, _, c := ecSession(t, f, f.user)
	ecCode(t, ecAsk(t, f, c, "ec-1@example.test"), http.StatusAccepted, "")
	ecCode(t, ecAsk(t, f, c, "ec-2@example.test"), http.StatusAccepted, "")
	limited := ecAsk(t, f, c, "ec-3@example.test")
	ecCode(t, limited, http.StatusTooManyRequests, theauth.CodeRateLimited)
	if limited.header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	_, _, oc := ecSession(t, f, other)
	ecCode(t, ecAsk(t, f, oc, "ec-4@example.test"), http.StatusAccepted, "")
}

func TestEmailChangeDisabledAccountCannotConfirm(t *testing.T) {
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.AccountState = true })
	token := ecStart(t, f, f.user, ecNew)
	if err := f.a.DisableUser(context.Background(), f.user.ID); err != nil {
		t.Fatal(err)
	}
	ecCode(t, ecPost(t, f, ecConfirm, token), http.StatusGone, "email_change_invalid")
}

func TestEmailChangeOffChangesNothing(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) { c.SigninNotices = nil })
	_, sess, c := ecSession(t, f, f.user)
	for _, req := range [][2]string{{http.MethodPost, ecRequest}, {http.MethodGet, ecConfirm}, {http.MethodPost, ecConfirm}, {http.MethodGet, ecUndo}, {http.MethodPost, ecUndo}, {http.MethodPost, "/auth/email/change/undo/cancel"}} {
		if r := f.do(t, req[0], req[1], "", nil, c); r.status != http.StatusNotFound {
			t.Fatalf("%v = %d", req, r.status)
		}
	}
	ctx := context.Background()
	if err := f.a.RequestEmailChange(ctx, sess, ecNew); !errors.Is(err, theauth.ErrEmailChangeDisabled) {
		t.Fatalf("request = %v", err)
	}
	if _, err := f.a.ConfirmEmailChange(ctx, "x"); !errors.Is(err, theauth.ErrEmailChangeDisabled) {
		t.Fatalf("confirm = %v", err)
	}
	if _, err := f.a.CancelEmailChangeUndo(ctx, sess); !errors.Is(err, theauth.ErrEmailChangeDisabled) {
		t.Fatalf("cancel = %v", err)
	}
	if err := f.a.UndoEmailChange(ctx, "x"); !errors.Is(err, theauth.ErrEmailChangeDisabled) {
		t.Fatalf("undo = %v", err)
	}
}

func TestEmailChangeSharedSignals(t *testing.T) {
	for _, on := range []bool{false, true} {
		store := signals.NewMemoryStore()
		f := newECFixture(t, func(c *theauth.Config, _ *snSink) {
			c.AuthorizationServer = &theauth.AuthorizationServerConfig{
				Issuer: ssIssuer, DisableRotation: true,
				Resources: []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read"}}},
			}
			c.SharedSignals = &theauth.SharedSignalsConfig{
				Authenticate: func(*http.Request) (string, bool) { return "rcv", true },
				Store:        store, EmitFromAudit: on,
			}
		})
		r := chi.NewRouter()
		r.Handle("/ssf/*", f.a.SharedSignalsHandler())
		srv := httptest.NewServer(r)
		t.Cleanup(srv.Close)
		ssCall(t, srv, "POST", "/ssf/stream", "ssf-token", map[string]any{
			"delivery":         map[string]string{"method": signals.MethodPoll},
			"events_requested": []string{signals.EventIdentifierChanged},
		})
		token := ecStart(t, f, f.user, ecNew)
		if _, err := f.a.ConfirmEmailChange(context.Background(), token); err != nil {
			t.Fatal(err)
		}
		testutil.FlushEmailChangeForTest(f.a)
		streams, err := store.ListStreams(context.Background(), "")
		if err != nil || len(streams) != 1 {
			t.Fatalf("streams = %v %v", streams, err)
		}
		pending, err := store.Pending(context.Background(), streams[0].ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		if !on {
			if len(pending) != 0 {
				t.Fatalf("emitted without EmitFromAudit: %d", len(pending))
			}
			continue
		}
		if len(pending) != 1 {
			t.Fatalf("pending = %d, want 1", len(pending))
		}
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(pending[0].Token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{signals.EventIdentifierChanged, `"email":"` + ecOldDomain + `"`, `"new-value":"` + ecNew + `"`} {
			if !strings.Contains(string(payload), want) {
				t.Fatalf("SET lacks %s: %s", want, payload)
			}
		}
	}
}

func TestEmailChangeReservedAgainstOAuthSignup(t *testing.T) {
	mock := mockGitHubServer(t, "gho_ec", ecOldDomain, 82)
	f := newECFixture(t, func(c *theauth.Config, _ *snSink) {
		c.Providers = []theauth.Provider{ghprov.New(ghprov.Config{
			ClientID: "cid", ClientSecret: "csec",
			TokenURL: mock.URL + "/login/oauth/access_token", UserURL: mock.URL + "/user",
			EmailsURL: mock.URL + "/user/emails", AuthorizeURL: mock.URL + "/login/oauth/authorize",
		})}
	})
	token := ecStart(t, f, f.user, ecNew)
	if _, err := f.a.ConfirmEmailChange(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	start := f.do(t, http.MethodGet, "/auth/providers/github/start", "", nil)
	loc, err := url.Parse(start.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	r := f.do(t, http.MethodGet, "/auth/providers/github/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), "", nil, start.cookies["theauth_oauth_state"])
	if r.cookies["theauth_session"] != nil || r.status < 400 {
		t.Fatalf("oauth signup claimed a reserved address: %d %s", r.status, r.body)
	}
	if _, err := f.store.UserByEmail(context.Background(), ecOldDomain); err == nil {
		t.Fatal("an account was created for the reserved address")
	}
}

func TestEmailChangeUndoBlockedWhenAddressHeld(t *testing.T) {
	f := newECFixture(t, nil)
	ctx := context.Background()
	token := ecStart(t, f, f.user, ecNew)
	if _, err := f.a.ConfirmEmailChange(ctx, token); err != nil {
		t.Fatal(err)
	}
	undo := ecToken(t, ecMails(f), ecOldDomain, ecUndo)
	// A host or directory import bypasses the reservation; the unique address still wins.
	f.mkUser(t, ecOldDomain)
	ecCode(t, ecPost(t, f, ecUndo, undo), http.StatusGone, "email_change_invalid")
	if ecEmail(t, f, f.user.ID) != ecNew {
		t.Fatal("address moved")
	}
	f.waitAudit(t, "user.email_change_undo_blocked")
}
