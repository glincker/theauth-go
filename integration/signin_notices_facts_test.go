package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/pquerna/otp/totp"
)

// A host panel drives these with its own request metadata in the context; none of it belongs to
// the user who receives the notice.
func TestSigninNoticeOmitsOtherPeoplesRequestFacts(t *testing.T) {
	f := newSNFixture(t, nil)
	other := newULIDForTest()
	self := f.user.ID
	panel := func(actor *theauth.ULID) context.Context {
		return theauth.WithAuditMetadata(context.Background(), theauth.AuditMetadata{
			ActorUserID: actor, IP: "203.0.113.9", UserAgent: snUA,
		})
	}
	one := func(label string) theauth.SigninNotice {
		got := f.take()
		if len(got) != 1 {
			t.Fatalf("%s: notices = %+v", label, got)
		}
		return got[0]
	}
	bare := func(label string) {
		if n := one(label); n.IPPrefix != "" || n.UserAgent != "" || n.Location != "" {
			t.Fatalf("%s: request facts leaked: %+v", label, n)
		}
	}
	own := func(label string) {
		if n := one(label); n.IPPrefix != "203.0.113.0/24" || n.UserAgent != snUA {
			t.Fatalf("%s: own request facts missing: %+v", label, n)
		}
	}

	if err := f.a.ResetPasswordAdmin(panel(nil), f.user.Email, "a-brand-new-password-9"); err != nil {
		t.Fatal(err)
	}
	bare("admin reset from a host panel")

	notify := func(ctx context.Context, details map[string]string) {
		if err := f.a.NotifySecurityEvent(ctx, f.user.ID, theauth.NoticeEmailChanged, details); err != nil {
			t.Fatal(err)
		}
	}
	notify(panel(nil), map[string]string{"by": "admin"})
	bare("by admin")
	notify(panel(&other), nil)
	bare("audit actor is someone else")
	notify(panel(&self), nil)
	own("audit actor is the user")
	// Without a positive identity match the request may be anyone's.
	notify(panel(nil), nil)
	bare("no actor")
}

// Every self service flow over HTTP keeps the user's own request facts.
func TestSigninNoticeSelfServiceKeepsRequestFacts(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.TOTP = &theauth.TOTPConfig{Issuer: "sn"}
		c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "pk", RPOrigins: []string{"http://localhost"}}
	})
	own := func(label string, kind theauth.SigninNoticeKind) {
		n := f.expectKinds(t, label, kind)[0]
		if n.IPPrefix != "127.0.0.0/24" || n.UserAgent != snUA {
			t.Fatalf("%s: own request facts missing: %+v", label, n)
		}
	}
	sess := f.signin(t, f.user.Email).cookies["theauth_session"]
	f.take()

	sa := newSoftAuthenticator(t, "localhost", "http://localhost")
	if _, finish := f.register(t, sa, registerBegin, "", sess, nil); finish.status != http.StatusCreated {
		t.Fatalf("register: %d %s", finish.status, finish.body)
	}
	own("passkey add", theauth.NoticePasskeyAdded)
	creds, err := f.store.WebAuthnCredentialsByUserID(context.Background(), f.user.ID)
	if err != nil || len(creds) != 1 {
		t.Fatal(creds, err)
	}
	if r := f.do(t, http.MethodDelete, "/auth/webauthn/credentials/"+creds[0].ID.String(), "", nil, sess); r.status != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.status, r.body)
	}
	own("passkey removal", theauth.NoticePasskeyRemoved)

	begin := f.do(t, http.MethodPost, "/auth/totp/enroll/begin", "", nil, sess)
	var enroll struct {
		Secret       string `json:"secret"`
		EnrollmentID string `json:"enrollmentId"`
	}
	if err := json.Unmarshal([]byte(begin.body), &enroll); err != nil || enroll.Secret == "" {
		t.Fatalf("begin: %d %s", begin.status, begin.body)
	}
	code, err := totp.GenerateCode(enroll.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r := f.do(t, http.MethodPost, "/auth/totp/enroll/finish", `{"enrollmentId":"`+enroll.EnrollmentID+`","code":"`+code+`"}`, nil, sess); r.status != http.StatusOK {
		t.Fatalf("finish: %d %s", r.status, r.body)
	}
	own("totp enable", theauth.NoticeMFAEnabled)
	if r := f.do(t, http.MethodDelete, "/auth/totp", "", nil, sess); r.status != http.StatusNoContent {
		t.Fatalf("disable: %d %s", r.status, r.body)
	}
	own("totp disable", theauth.NoticeMFADisabled)

	chg := f.do(t, http.MethodPost, "/auth/password/change", `{"currentPassword":"`+snPassword+`","newPassword":"`+snPassword+`-2"}`, nil, sess)
	if chg.status != http.StatusNoContent {
		t.Fatalf("change: %d %s", chg.status, chg.body)
	}
	own("password change", theauth.NoticePasswordChanged)

	tok, err := testutil.RequestPasswordResetForTest(f.a, context.Background(), f.user.Email)
	if err != nil {
		t.Fatal(err)
	}
	// The reset route has no session: holding the mailed token is what identifies the user.
	if r := f.do(t, http.MethodPost, "/auth/email-password/reset", `{"token":"`+tok+`","newPassword":"`+snPassword+`-3"}`, nil); r.status != http.StatusOK {
		t.Fatalf("reset: %d %s", r.status, r.body)
	}
	own("password reset", theauth.NoticePasswordChanged)
}

func TestSigninNoticeDeviceIDsPerCookieIsCapped(t *testing.T) {
	mk := func(n int) error {
		a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost",
			SigninNotices: &theauth.SigninNoticesConfig{Secret: bytes.Repeat([]byte("s"), 32), DeviceIDsPerCookie: n}})
		if err == nil {
			a.Close()
		}
		return err
	}
	if err := mk(10); err != nil {
		t.Fatalf("10 ids: %v", err)
	}
	if err := mk(11); err == nil {
		t.Fatal("New accepted 11 device ids per cookie")
	}
}

// Close must not return, and the audit writer must not stop, under a send that outlived its timeout.
func TestSigninNoticeCloseWaitsForAbandonedSend(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices.SendTimeout = 20 * time.Millisecond
		c.SigninNotices.Notify = func(context.Context, theauth.SigninNotice) error { <-release; return nil }
	})
	t.Cleanup(free)
	f.signin(t, f.user.Email)
	f.pollAudit(t, "signin.notice_failed")
	closed := make(chan struct{})
	go func() { f.a.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a send was still running")
	case <-time.After(150 * time.Millisecond):
	}
	free()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after the send ended")
	}
}

// A channel that ignores its context must not keep Close from returning.
func TestSigninNoticeCloseTimeout(t *testing.T) {
	release := make(chan struct{})
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices.SendTimeout = 20 * time.Millisecond
		c.SigninNotices.CloseTimeout = 100 * time.Millisecond
		c.SigninNotices.Notify = func(context.Context, theauth.SigninNotice) error { <-release; return nil }
	})
	t.Cleanup(func() { close(release) })
	f.signin(t, f.user.Email)
	f.pollAudit(t, "signin.notice_failed")
	closed := make(chan struct{})
	start := time.Now()
	go func() { f.a.Close(); close(closed) }()
	select {
	case <-closed:
		if waited := time.Since(start); waited < 100*time.Millisecond {
			t.Fatalf("Close gave up after %v", waited)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close is still blocked on a send that ignores its context")
	}
	if _, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost",
		SigninNotices: &theauth.SigninNoticesConfig{Secret: bytes.Repeat([]byte("s"), 32), CloseTimeout: -1}}); err == nil {
		t.Fatal("New accepted a negative CloseTimeout")
	}
}
