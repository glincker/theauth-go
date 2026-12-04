package integration

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

const ecCancel = "/auth/email/change/undo/cancel"

func newECCancelFixture(t *testing.T) snFixture {
	t.Helper()
	return newECFixture(t, func(c *theauth.Config, _ *snSink) { c.EmailChange.AllowUndoCancel = true })
}

// Off by default: whoever moved the account to their mailbox could otherwise withdraw the owner's undo.
func TestEmailChangeCancelUndoIsOffByDefault(t *testing.T) {
	f := newECFixture(t, nil)
	ctx := context.Background()
	_, mails := ecConfirmed(t, f, f.user, ecNew)
	undo := ecToken(t, mails, ecOldDomain, ecUndo)
	moved, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, c := ecSession(t, f, *moved)
	if r := f.do(t, http.MethodPost, ecCancel, "", nil, c); r.status != http.StatusNotFound {
		t.Fatalf("route mounted: %d %s", r.status, r.body)
	}
	if n, err := f.a.CancelEmailChangeUndo(ctx, sess); n != 0 || !errors.Is(err, theauth.ErrEmailChangeUndoCancelDisabled) {
		t.Fatalf("cancel = %d, %v", n, err)
	}
	if mails := ecMails(f); len(mails) != 0 {
		t.Fatalf("a refused cancel sent mail: %+v", mails)
	}
	if err := f.a.UndoEmailChange(ctx, undo); err != nil {
		t.Fatalf("undo: %v", err)
	}
}

// The holder of a cancelled link is told, even when old address notices were turned off since.
func TestEmailChangeCancelUndoTellsTheLinkHolder(t *testing.T) {
	f := newECCancelFixture(t)
	ctx := context.Background()
	_, mails := ecConfirmed(t, f, f.user, ecNew)
	undo := ecToken(t, mails, ecOldDomain, ecUndo)
	moved, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, c := ecSession(t, f, *moved)
	ecMails(f)
	if r := f.do(t, http.MethodPost, ecCancel, "", nil, c); r.status != http.StatusOK {
		t.Fatalf("cancel: %d %s", r.status, r.body)
	}
	sent := ecMails(f)
	if len(sent) != 1 || !strings.EqualFold(sent[0].to, ecOldDomain) {
		t.Fatalf("mail = %+v, want one to the old address", sent)
	}
	body := sent[0].body
	if !strings.Contains(body, "cancelled") || strings.Contains(body, "token=") || strings.Contains(body, undo) ||
		strings.Contains(body, ecNew) {
		t.Fatalf("body = %q", body)
	}
	if n, err := f.a.CancelEmailChangeUndo(ctx, sess); err != nil || n != 0 {
		t.Fatalf("second cancel = %d, %v", n, err)
	}
	if mails := ecMails(f); len(mails) != 0 {
		t.Fatalf("nothing was cancelled but mail went out: %+v", mails)
	}
}

func TestEmailChangeCancelUndo(t *testing.T) {
	f := newECCancelFixture(t)
	ctx := context.Background()
	_, mails := ecConfirmed(t, f, f.user, ecNew)
	undo := ecToken(t, mails, ecOldDomain, ecUndo)
	other := ecVerify(t, f, f.mkUser(t, "ec-cancel-other@example.test"))
	_, otherMails := ecConfirmed(t, f, other, "ec-cancel-other-new@example.test")
	otherUndo := ecToken(t, otherMails, other.Email, ecUndo)

	moved, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, _, c := ecSession(t, f, *moved)
	ecCode(t, f.do(t, http.MethodPost, ecCancel, "", nil), http.StatusUnauthorized, "")
	ecCode(t, f.do(t, http.MethodPost, ecCancel, "", map[string]string{"Origin": "https://evil.example"}, c), http.StatusForbidden, "csrf_origin_rejected")
	r := f.do(t, http.MethodPost, ecCancel, "", nil, c)
	if r.status != http.StatusOK || r.body != "{\"cancelled\":1}\n" {
		t.Fatalf("cancel: %d %q", r.status, r.body)
	}
	f.waitAudit(t, "user.email_change_undo_cancelled")
	ecCode(t, ecPost(t, f, ecUndo, undo), http.StatusGone, "email_change_invalid")
	if ecEmail(t, f, f.user.ID) != ecNew {
		t.Fatal("a cancelled undo still moved the address")
	}
	// The reservation goes with the link, and nobody else's record is touched.
	signup := f.do(t, http.MethodPost, "/auth/email-password/signup", `{"email":"`+ecOldDomain+`","password":"`+snPassword+`"}`, nil)
	if signup.status >= http.StatusBadRequest {
		t.Fatalf("signup after cancel: %d %s", signup.status, signup.body)
	}
	if err := f.a.UndoEmailChange(ctx, otherUndo); err != nil {
		t.Fatalf("another user's undo: %v", err)
	}
}

func TestEmailChangeCancelUndoNeedsRecentAuth(t *testing.T) {
	f := newECCancelFixture(t)
	ctx := context.Background()
	_, mails := ecConfirmed(t, f, f.user, ecNew)
	undo := ecToken(t, mails, ecOldDomain, ecUndo)
	moved, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, c := ecSession(t, f, *moved)
	f.clock.advance(11 * time.Minute)
	ecCode(t, f.do(t, http.MethodPost, ecCancel, "", nil, c), http.StatusForbidden, "auth.recent_auth_required")
	var te *theauth.TheAuthError
	if _, err := f.a.CancelEmailChangeUndo(ctx, sess); !errors.As(err, &te) || te.Code != theauth.CodeReauthRequired {
		t.Fatalf("stale session = %v", err)
	}
	if err := f.a.RevokeSession(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.CancelEmailChangeUndo(ctx, sess); !errors.Is(err, theauth.ErrSessionExpired) {
		t.Fatalf("revoked session = %v", err)
	}
	if err := f.a.UndoEmailChange(ctx, undo); err != nil {
		t.Fatalf("refused cancels spent the link: %v", err)
	}
}

// Only records leading to the current address are cancelled; an earlier change keeps its undo.
func TestEmailChangeCancelUndoIsScopedToTheCurrentAddress(t *testing.T) {
	f := newECCancelFixture(t)
	ctx := context.Background()
	_, mails := ecConfirmed(t, f, f.user, "ec-b@example.test")
	first := ecToken(t, mails, ecOldDomain, ecUndo)
	f.clock.advance(time.Minute)
	b, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, mails = ecConfirmed(t, f, *b, "ec-c@example.test")
	second := ecToken(t, mails, "ec-b@example.test", ecUndo)
	cur, err := f.store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _ := ecSession(t, f, *cur)
	if n, err := f.a.CancelEmailChangeUndo(ctx, sess); err != nil || n != 1 {
		t.Fatalf("cancel = %d, %v", n, err)
	}
	if err := f.a.UndoEmailChange(ctx, second); err == nil {
		t.Fatal("cancelled link still works")
	}
	if err := f.a.UndoEmailChange(ctx, first); err != nil {
		t.Fatalf("earlier link: %v", err)
	}
}

func TestEmailChangeReservedAgainstCreateUser(t *testing.T) {
	f := newECFixture(t, nil)
	ctx := context.Background()
	_, mails := ecConfirmed(t, f, f.user, ecNew)
	_, err := f.a.CreateUser(ctx, theauth.CreateUserInput{Email: "SN@Example.test"})
	if !errors.Is(err, theauth.ErrUserEmailConflict) {
		t.Fatalf("CreateUser on a held address = %v", err)
	}
	if err := f.a.UndoEmailChange(ctx, ecToken(t, mails, ecOldDomain, ecUndo)); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if u, err := f.a.CreateUser(ctx, theauth.CreateUserInput{Email: ecOldDomain}); err != nil || u.ID != f.user.ID {
		t.Fatalf("CreateUser after undo = %v, %v", u.ID, err)
	}
}
