package integration

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
)

// ecConfirmed changes the fixture user's address and returns the mail sent by the confirm.
func ecConfirmed(t *testing.T, f snFixture, u theauth.User, next string) (theauth.EmailChangeResult, []snMail) {
	t.Helper()
	token := ecStart(t, f, u, next)
	res, err := f.a.ConfirmEmailChange(context.Background(), token)
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	return res, ecMails(f)
}

// A typo or squatted address that nobody proved must never be handed a way back into the account.
func TestEmailChangeUnverifiedOldAddressGetsNothing(t *testing.T) {
	f := newECFixture(t, nil)
	u := f.mkUser(t, "ec-typo@example.test")
	_, _, c := ecSession(t, f, u)
	ecCode(t, ecAsk(t, f, c, ecNew), 202, "")
	mails := ecMails(f)
	if len(mails) != 1 || len(ecMailTo(mails, u.Email)) != 0 {
		t.Fatalf("request mails = %+v", mails)
	}
	res, err := f.a.ConfirmEmailChange(context.Background(), ecToken(t, mails, ecNew, ecConfirm))
	if err != nil || !res.UndoExpiresAt.IsZero() {
		t.Fatalf("confirm = %+v, %v", res, err)
	}
	if after := ecMails(f); len(after) != 0 {
		t.Fatalf("unverified old address was mailed: %+v", after)
	}
}

func TestEmailChangeUndoRestoresTheOldVerifiedState(t *testing.T) {
	f := newECFixture(t, nil)
	ctx := context.Background()
	was := *f.user.EmailVerifiedAt
	f.clock.advance(time.Minute)
	_, mails := ecConfirmed(t, f, f.user, ecNew)
	if err := f.a.UndoEmailChange(ctx, ecToken(t, mails, ecOldDomain, ecUndo)); err != nil {
		t.Fatal(err)
	}
	u, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil || u.EmailVerifiedAt == nil || !u.EmailVerifiedAt.Equal(was) {
		t.Fatalf("verified at = %v, want the earlier %v (%v)", u.EmailVerifiedAt, was, err)
	}
}

func ecPendingGone(t *testing.T, f snFixture, token string) {
	t.Helper()
	if _, err := f.store.EmailChangeByTokenHash(context.Background(), testutil.HashTokenForTest(token)); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("pending change survived recovery: %v", err)
	}
	ecCode(t, ecPost(t, f, ecConfirm, token), http.StatusGone, "email_change_invalid")
	if got := ecEmail(t, f, f.user.ID); got != ecOldDomain {
		t.Fatalf("address = %q", got)
	}
}

func TestEmailChangePendingDiesWithRecovery(t *testing.T) {
	ctx := context.Background()
	const next = "another-long-password-1"
	recoveries := map[string]func(t *testing.T, f snFixture){
		"revoke all sessions": func(t *testing.T, f snFixture) {
			if err := f.a.RevokeUserSessions(ctx, f.user.ID); err != nil {
				t.Fatal(err)
			}
		},
		"password change": func(t *testing.T, f snFixture) {
			_, sess, _ := ecSession(t, f, f.user)
			if _, err := f.a.ChangePassword(ctx, sess, snPassword, next); err != nil {
				t.Fatal(err)
			}
		},
		"password reset": func(t *testing.T, f snFixture) {
			reset, err := testutil.RequestPasswordResetForTest(f.a, ctx, ecOldDomain)
			if err != nil {
				t.Fatal(err)
			}
			if err := testutil.ResetPasswordForTest(f.a, ctx, reset, next); err != nil {
				t.Fatal(err)
			}
		},
		"admin password reset": func(t *testing.T, f snFixture) {
			if err := f.a.ResetPasswordAdmin(ctx, ecOldDomain, next); err != nil {
				t.Fatal(err)
			}
		},
		"forced password change": func(t *testing.T, f snFixture) {
			if err := f.a.SetMustChangePassword(ctx, f.user.ID, true); err != nil {
				t.Fatal(err)
			}
			if err := f.a.SetMustChangePassword(ctx, f.user.ID, false); err != nil {
				t.Fatal(err)
			}
		},
		"disable": func(t *testing.T, f snFixture) {
			if err := f.a.DisableUser(ctx, f.user.ID); err != nil {
				t.Fatal(err)
			}
			if err := f.a.EnableUser(ctx, f.user.ID); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, recover := range recoveries {
		t.Run(name, func(t *testing.T) {
			f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.AccountState = true })
			token := ecStart(t, f, f.user, ecNew)
			recover(t, f)
			ecPendingGone(t, f, token)
		})
	}
	t.Run("sign-in report", func(t *testing.T) {
		f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
			c.EmailChange = &theauth.EmailChangeConfig{}
		})
		f.user = ecVerify(t, f, f.user)
		f.signin(t, ecOldDomain)
		f.take()
		f.signin(t, ecOldDomain)
		report := reportToken(t, f.expectKinds(t, "second device", newDevice)[0])
		token := ecStart(t, f, f.user, ecNew)
		if r := f.report(t, report, nil); r.status != http.StatusOK {
			t.Fatalf("report: %d %s", r.status, r.body)
		}
		ecPendingGone(t, f, token)
	})
}

// A confirm link is only as good as the session that asked for it, whatever ended that session.
func TestEmailChangeConfirmNeedsTheRequestingSession(t *testing.T) {
	ctx := context.Background()
	start := func(t *testing.T, f snFixture) (theauth.Session, string) {
		t.Helper()
		_, sess, c := ecSession(t, f, f.user)
		ecCode(t, ecAsk(t, f, c, ecNew), http.StatusAccepted, "")
		return sess, ecToken(t, ecMails(f), ecNew, ecConfirm)
	}
	refused := func(t *testing.T, f snFixture, token string) {
		t.Helper()
		other, _, _ := ecSession(t, f, f.user)
		ecCode(t, ecPost(t, f, ecConfirm, token), http.StatusGone, "email_change_invalid")
		if ecEmail(t, f, f.user.ID) != ecOldDomain || !ecAlive(f, other) {
			t.Fatal("a refused confirm had effects")
		}
	}
	t.Run("signed out", func(t *testing.T) {
		f := newECFixture(t, nil)
		sess, token := start(t, f)
		if err := f.a.RevokeSession(ctx, sess.ID); err != nil {
			t.Fatal(err)
		}
		refused(t, f, token)
	})
	t.Run("expired", func(t *testing.T) {
		f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.SessionTTL = 10 * time.Minute })
		_, token := start(t, f)
		f.clock.advance(30 * time.Minute)
		refused(t, f, token)
	})
	t.Run("idle", func(t *testing.T) {
		f := newECFixture(t, func(c *theauth.Config, _ *snSink) { c.SessionIdleTimeout = 10 * time.Minute })
		_, token := start(t, f)
		f.clock.advance(30 * time.Minute)
		refused(t, f, token)
	})
}
