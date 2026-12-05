package theauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/doctor"
	"github.com/glincker/theauth-go/v2/internal/emailchange"
	"github.com/glincker/theauth-go/v2/internal/emailnorm"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/signinnotice"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/signals"
	"github.com/go-chi/chi/v5"
)

// EmailChangeConfig turns on self serve email change: a signed in user asks for a new address,
// confirms it from that mailbox, and the previous address gets an undo link. Nil (the default)
// mounts no routes and changes nothing. Storage must implement EmailChangeStorage, and
// Config.EmailSender delivers the links. See docs/email-change.md.
type EmailChangeConfig struct {
	// TokenTTL is how long the confirm link sent to the new address works (default 1 hour).
	TokenTTL time.Duration
	// UndoTTL is how long the undo link sent to the previous address works (default 72 hours).
	// Until then the previous address cannot be used to create another account, and whoever reads
	// that mailbox can take the account back (see AllowUndoCancel).
	UndoTTL time.Duration
	// RecentAuth is the maximum age of the session's authentication for a request (default 10
	// minutes).
	RecentAuth time.Duration
	// DisableOldAddressNotice stops all mail to the previous address. It also removes undo, since
	// the undo link is only ever sent there. An unverified previous address never gets either.
	DisableOldAddressNotice bool
	// Allow vetoes a change by returning an error. It runs at request and at confirm time, after
	// the managed identity check.
	Allow func(ctx context.Context, u *User) error
	// AllowManagedUsers lets users whose address belongs to a SAML or SCIM directory change it.
	// By default they are refused.
	AllowManagedUsers bool
	// RequestRateLimitPerUser is how many requests one user may make per RequestRateWindow
	// (default 5).
	RequestRateLimitPerUser int
	// RequestRateWindow is the window of RequestRateLimitPerUser (default 1 hour).
	RequestRateWindow time.Duration
	// ConfirmRateLimitPerIP is the per-IP per-minute budget of the confirm and undo routes
	// (default 10).
	ConfirmRateLimitPerIP int
	// SendTimeout bounds one background delivery (default 10s).
	SendTimeout time.Duration
	// AllowUndoCancel lets a recently authenticated session withdraw undo links, through
	// CancelEmailChangeUndo and its route. Off by default, because someone who moved the account to
	// their own mailbox can authenticate again and remove the owner's way back.
	AllowUndoCancel bool
}

// EmailChangeResult describes a confirmed change.
type EmailChangeResult struct {
	UserID    ULID
	OldEmail  string
	NewEmail  string
	ChangedAt time.Time
	// UndoExpiresAt is zero when no undo link was issued.
	UndoExpiresAt time.Time
}

// Error codes of email change. They appear only when Config.EmailChange is set.
const (
	// CodeEmailChangeInvalid is returned, with status 410, for a link that is unknown, used,
	// expired or can no longer be applied.
	CodeEmailChangeInvalid = "email_change_invalid"
	// CodeEmailChangeNotAllowed is returned, with status 403, when the account may not change its address.
	CodeEmailChangeNotAllowed = "email_change_not_allowed"
	// CodeInvalidEmail is returned, with status 400, for a malformed address.
	CodeInvalidEmail = "invalid_email"
	// CodeEmailUnchanged is returned, with status 400, when the new address is the current one.
	CodeEmailUnchanged = "email_unchanged"
)

// ErrEmailChangeDisabled is returned by the email change methods when Config.EmailChange is nil.
var ErrEmailChangeDisabled = errors.New("theauth: email change is not enabled")

// ErrEmailChangeUndoCancelDisabled is returned by CancelEmailChangeUndo unless
// EmailChangeConfig.AllowUndoCancel is set.
var ErrEmailChangeUndoCancelDisabled = errors.New("theauth: cancelling email change undo is not enabled")

// Email change doctor finding IDs.
const (
	DoctorEmailChangeNoDelivery    = doctor.DoctorEmailChangeNoDelivery
	DoctorEmailChangeNoForcedReset = doctor.DoctorEmailChangeNoForcedReset
)

const (
	defaultEmailChangeTTL         = time.Hour
	defaultEmailUndoTTL           = 72 * time.Hour
	defaultEmailRecentAuth        = 10 * time.Minute
	defaultEmailRequestLimit      = 5
	defaultEmailRequestWindow     = time.Hour
	defaultEmailConfirmLimit      = 10
	defaultEmailSendTimeout       = 10 * time.Second
	emailChangeVia                = "email_change"
	maxEmailChangeTokenLen        = 256
	emailChangeRateKey            = "email_change:"
	emailChangeConfirmPath        = "/email/change/confirm"
	emailChangeUndoPath           = "/email/change/undo"
	emailChangeCancelPath         = "/email/change/undo/cancel"
	emailChangeRequestPath        = "/email/change"
	emailChangeDeliveryFailed     = "user.email_change_delivery_failed"
	emailChangeAuditRequested     = "user.email_change_requested"
	emailChangeAuditChanged       = "user.email_changed"
	emailChangeAuditUndone        = "user.email_change_undone"
	emailChangeAuditUndoBlocked   = "user.email_change_undo_blocked"
	emailChangeAuditUndoCancelled = "user.email_change_undo_cancelled"
)

type emailChangeExt struct {
	cfg     EmailChangeConfig
	store   EmailChangeStorage
	limiter *ratelimit.WindowLimiter
	mu      sync.Mutex
	closed  bool
	wg      sync.WaitGroup
}

// setupEmailChange validates Config.EmailChange.
func (a *TheAuth) setupEmailChange(cfg *Config) error {
	if cfg.EmailChange == nil {
		return nil
	}
	c := *cfg.EmailChange
	store, ok := cfg.storageRaw.(EmailChangeStorage)
	if !ok {
		return missingCapability("EmailChangeStorage (required by Config.EmailChange)")
	}
	if c.TokenTTL < 0 || c.UndoTTL < 0 || c.RecentAuth < 0 || c.RequestRateWindow < 0 || c.SendTimeout < 0 ||
		c.RequestRateLimitPerUser < 0 || c.ConfirmRateLimitPerIP < 0 {
		return errors.New("theauth: Config.EmailChange durations and limits must not be negative")
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&c.TokenTTL, defaultEmailChangeTTL}, {&c.UndoTTL, defaultEmailUndoTTL}, {&c.RecentAuth, defaultEmailRecentAuth},
		{&c.RequestRateWindow, defaultEmailRequestWindow}, {&c.SendTimeout, defaultEmailSendTimeout},
	} {
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	if c.RequestRateLimitPerUser == 0 {
		c.RequestRateLimitPerUser = defaultEmailRequestLimit
	}
	if c.ConfirmRateLimitPerIP == 0 {
		c.ConfirmRateLimitPerIP = defaultEmailConfirmLimit
	}
	a.emailChange = &emailChangeExt{
		cfg: c, store: store,
		limiter: ratelimit.NewWindowLimiter(ratelimit.Window{Requests: c.RequestRateLimitPerUser, Per: c.RequestRateWindow}, 0, nil),
	}
	return nil
}

func emailChangeInvalid() error {
	return NewError(CodeEmailChangeInvalid, "link is invalid, used or expired", nil)
}

// allowEmailChangeRequest spends one unit of the user's budget. A shared limiter failure fails open, like the
// other limits.
func (a *TheAuth) allowEmailChangeRequest(ctx context.Context, userID ULID) error {
	x := a.emailChange
	key := emailChangeRateKey + userID.String()
	ok, retry := true, time.Duration(0)
	if lim := a.stores.RateLimiter; lim != nil {
		d, err := lim.Allow(ctx, key, x.cfg.RequestRateLimitPerUser, x.cfg.RequestRateWindow)
		if err != nil {
			slog.Warn("theauth: rate limiter backend failed, allowing request", "rule", "email_change", "err", err.Error())
		} else {
			ok, retry = d.Allowed, d.RetryAfter
		}
	} else {
		ok, retry = x.limiter.Allow(key)
	}
	if ok {
		return nil
	}
	e := NewError(CodeRateLimited, "too many email change requests", nil)
	e.RetryAfter = max(retry, time.Second)
	return e
}

func (a *TheAuth) emailChangeAllowed(ctx context.Context, u *User) error {
	x := a.emailChange
	refuse := func(cause error) error {
		return NewError(CodeEmailChangeNotAllowed, "this account cannot change its email address", cause)
	}
	if !x.cfg.AllowManagedUsers {
		managed, err := x.store.EmailChangeIdentityManaged(ctx, u.ID)
		if err != nil {
			return fmt.Errorf("theauth: email change: managed identity: %w", err)
		}
		if managed {
			return refuse(nil)
		}
	}
	if x.cfg.Allow != nil {
		cp := *u
		if err := x.cfg.Allow(ctx, &cp); err != nil {
			return refuse(err)
		}
	}
	return nil
}

// emailReserved reports an address held back for a pending undo, so nobody can take it by signing
// up with it.
func (a *TheAuth) emailReserved(ctx context.Context, addr string) (bool, error) {
	return a.emailChange.store.EmailReservedForUndo(ctx, a.normalizeEmail(addr), ULID{}, a.sessionSvc.Now())
}

func (a *TheAuth) emailAddressHeld(ctx context.Context, addr string, userID ULID) (bool, error) {
	u, err := a.storage.UserByEmail(ctx, a.normalizeEmail(addr))
	if errors.Is(err, ErrStorageNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("theauth: email change: look up address: %w", err)
	}
	return u.ID != userID, nil
}

func (a *TheAuth) emailAddressFree(ctx context.Context, addr string, userID ULID) (bool, error) {
	held, err := a.emailAddressHeld(ctx, addr, userID)
	if err != nil || held {
		return false, err
	}
	reserved, err := a.emailChange.store.EmailReservedForUndo(ctx, a.normalizeEmail(addr), userID, a.sessionSvc.Now())
	if err != nil {
		return false, fmt.Errorf("theauth: email change: reservation: %w", err)
	}
	return !reserved, nil
}

// recentEmailSession is recentSession with EmailChangeConfig.RecentAuth.
func (a *TheAuth) recentEmailSession(ctx context.Context, sess Session) (*Session, error) {
	return a.recentSession(ctx, sess, a.emailChange.cfg.RecentAuth)
}

// CancelEmailChangeUndo withdraws the outstanding undo links of the changes that led to the session
// user's current address, and the reservation of the addresses they would restore. The session must
// have authenticated within EmailChangeConfig.RecentAuth. It returns how many links it cancelled,
// and mails each address that held one. It needs EmailChangeConfig.AllowUndoCancel.
func (a *TheAuth) CancelEmailChangeUndo(ctx context.Context, sess Session) (int, error) {
	x := a.emailChange
	if x == nil {
		return 0, ErrEmailChangeDisabled
	}
	if !x.cfg.AllowUndoCancel {
		return 0, ErrEmailChangeUndoCancelDisabled
	}
	cur, err := a.recentEmailSession(ctx, sess)
	if err != nil {
		return 0, err
	}
	user, err := a.storage.UserByID(ctx, cur.UserID)
	if err != nil {
		return 0, fmt.Errorf("theauth: email change: load user: %w", err)
	}
	removed, err := x.store.CancelEmailChangeUndos(ctx, user.ID, user.Email, a.sessionSvc.Now())
	if err != nil {
		return 0, fmt.Errorf("theauth: email change: cancel undo: %w", err)
	}
	if len(removed) > 0 {
		a.EmitAudit(ctx, emailChangeAuditUndoCancelled, TargetRef{Type: "user", ID: user.ID.String()}, map[string]any{
			"count": len(removed), "email_hash": HashEmailForAudit(user.Email),
		})
		a.tellUndoCancelled(ctx, user.ID, removed)
	}
	return len(removed), nil
}

// tellUndoCancelled mails every address that held a cancelled link, whatever the notice settings are
// now: it is the only party who can tell that someone else withdrew it.
func (a *TheAuth) tellUndoCancelled(ctx context.Context, userID ULID, removed []EmailChangeRecord) {
	told := map[string]bool{}
	for _, r := range removed {
		to := r.OldEmail
		key := strings.ToLower(to)
		if to == "" || told[key] {
			continue
		}
		told[key] = true
		a.dispatchEmailChange(ctx, func(bg context.Context) {
			subject, body := emailchange.UndoCancelledMail()
			a.sendEmailChange(bg, userID, "undo_cancelled", to, subject, body)
		})
	}
}

// RequestEmailChange starts a change of the session user's address. The session must have
// authenticated within EmailChangeConfig.RecentAuth. A confirm link goes to newEmail and, unless
// disabled, a notice without a link to the current address. A new request replaces the pending one.
// The answer is the same whether or not another account holds newEmail; in that case nothing is
// sent to it. Mail is delivered in the background.
func (a *TheAuth) RequestEmailChange(ctx context.Context, sess Session, newEmail string) error {
	x := a.emailChange
	if x == nil {
		return ErrEmailChangeDisabled
	}
	cur, err := a.recentEmailSession(ctx, sess)
	if err != nil {
		return err
	}
	now := a.sessionSvc.Now()
	if err := a.allowEmailChangeRequest(ctx, cur.UserID); err != nil {
		return err
	}
	addr := a.normalizeEmail(newEmail)
	if err := emailchange.Validate(addr); err != nil {
		return NewError(CodeInvalidEmail, "email address is not valid", nil)
	}
	user, err := a.storage.UserByID(ctx, cur.UserID)
	if err != nil {
		return fmt.Errorf("theauth: email change: load user: %w", err)
	}
	if strings.EqualFold(addr, a.normalizeEmail(user.Email)) {
		return NewError(CodeEmailUnchanged, "this is already the account's address", nil)
	}
	if err := a.emailChangeAllowed(ctx, user); err != nil {
		return err
	}
	token, err := crypto.NewToken()
	if err != nil {
		return fmt.Errorf("theauth: email change: token: %w", err)
	}
	// Nothing on this path looks at who holds addr, so a taken address costs the same as a free one.
	rec := EmailChangeRecord{
		ID: ulid.New(), UserID: user.ID, SessionID: cur.ID, Kind: EmailChangeKindConfirm, TokenHash: crypto.HashToken(token),
		OldEmail: user.Email, OldEmailVerifiedAt: user.EmailVerifiedAt, NewEmail: addr,
		CreatedAt: now, ExpiresAt: now.Add(x.cfg.TokenTTL),
	}
	if err := x.store.CreateEmailChange(ctx, rec); err != nil {
		return fmt.Errorf("theauth: email change: store: %w", err)
	}
	a.EmitAudit(ctx, emailChangeAuditRequested, TargetRef{Type: "user", ID: user.ID.String()},
		map[string]any{"new_email_hash": HashEmailForAudit(addr)})
	a.dispatchEmailChange(ctx, func(bg context.Context) { a.deliverEmailChangeRequest(bg, rec, token) })
	return nil
}

func (a *TheAuth) deliverEmailChangeRequest(ctx context.Context, rec EmailChangeRecord, token string) {
	x := a.emailChange
	if a.mailsOldAddress(rec.OldEmail, rec.OldEmailVerifiedAt) {
		subject, body := emailchange.RequestedMail()
		a.sendEmailChange(ctx, rec.UserID, "requested", rec.OldEmail, subject, body)
	}
	free, err := a.emailAddressFree(ctx, rec.NewEmail, rec.UserID)
	switch {
	case err != nil:
		slog.Warn("theauth: email change address check failed", "user_id", rec.UserID.String(), "err", err.Error())
	case free:
		subject, body := emailchange.VerifyMail(rec.OldEmail, a.emailChangeLink(emailChangeConfirmPath, token), x.cfg.TokenTTL)
		a.sendEmailChange(ctx, rec.UserID, "confirm", rec.NewEmail, subject, body)
	}
	if _, err := x.store.DeleteExpiredEmailChanges(ctx, a.sessionSvc.Now()); err != nil {
		slog.Warn("theauth: sweep email changes failed", "err", err.Error())
	}
}

// mailsOldAddress reports whether the previous address may be told about a change. An address
// nobody proved they own, such as a typo, must never receive a way back into the account.
func (a *TheAuth) mailsOldAddress(addr string, verifiedAt *time.Time) bool {
	return !a.emailChange.cfg.DisableOldAddressNotice && addr != "" && verifiedAt != nil
}

func (a *TheAuth) emailChangeLink(path, token string) string {
	return strings.TrimSuffix(a.baseURL, "/") + a.pathPrefix + path + "?token=" + token
}

// sendEmailChange mails one message. Sender errors are not logged: they often repeat the address or
// the link.
func (a *TheAuth) sendEmailChange(ctx context.Context, userID ULID, kind, to, subject, body string) {
	if err := a.emailSender.Send(ctx, to, subject, body); err != nil {
		slog.Warn("theauth: email change mail not delivered", "user_id", userID.String(), "kind", kind, "email_ref", emailnorm.LogRef(to))
		a.EmitAudit(context.WithoutCancel(ctx), emailChangeDeliveryFailed, TargetRef{Type: "user", ID: userID.String()}, map[string]any{"kind": kind})
	}
}

// dispatchEmailChange runs fn off the request path, bounded by SendTimeout.
func (a *TheAuth) dispatchEmailChange(ctx context.Context, fn func(context.Context)) {
	x := a.emailChange
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		slog.Warn("theauth: email change delivery dropped during shutdown")
		return
	}
	x.wg.Add(1)
	bg := context.WithoutCancel(ctx)
	go func() {
		defer x.wg.Done()
		dctx, cancel := context.WithTimeout(bg, x.cfg.SendTimeout)
		defer cancel()
		done := make(chan struct{})
		// A second goroutine lets the timeout hold even against a sender that ignores ctx.
		go func() {
			defer close(done)
			defer func() {
				if r := recover(); r != nil {
					slog.Error("theauth: email change delivery panicked")
				}
			}()
			fn(dctx)
		}()
		select {
		case <-done:
		case <-dctx.Done():
			slog.Warn("theauth: email change delivery timed out")
		}
	}()
}

// closeEmailChange stops new deliveries and waits for pending ones.
func (a *TheAuth) closeEmailChange() {
	x := a.emailChange
	if x == nil {
		return
	}
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()
	x.wg.Wait()
}

// liveEmailChange returns the unused, unexpired record of a kind behind token.
func (a *TheAuth) liveEmailChange(ctx context.Context, token, kind string) (*EmailChangeRecord, error) {
	if token == "" || len(token) > maxEmailChangeTokenLen {
		return nil, emailChangeInvalid()
	}
	rec, err := a.emailChange.store.EmailChangeByTokenHash(ctx, crypto.HashToken(token))
	if errors.Is(err, ErrStorageNotFound) {
		return nil, emailChangeInvalid()
	}
	if err != nil {
		return nil, fmt.Errorf("theauth: email change: load link: %w", err)
	}
	if rec.Kind != kind || rec.UsedAt != nil || !rec.ExpiresAt.After(a.sessionSvc.Now()) {
		return nil, emailChangeInvalid()
	}
	return rec, nil
}

func (a *TheAuth) emailChangeUser(ctx context.Context, userID ULID) (*User, error) {
	u, err := a.storage.UserByID(ctx, userID)
	if errors.Is(err, ErrStorageNotFound) {
		return nil, emailChangeInvalid()
	}
	if err != nil {
		return nil, fmt.Errorf("theauth: email change: load user: %w", err)
	}
	return u, nil
}

// emailChangeSessionLive refuses a confirm link once the session that asked for it has been
// revoked, has expired or gone idle, so ending that session also stops the change.
func (a *TheAuth) emailChangeSessionLive(ctx context.Context, sessionID, userID ULID) error {
	s, err := a.storage.SessionByID(ctx, sessionID)
	if errors.Is(err, ErrStorageNotFound) {
		return emailChangeInvalid()
	}
	if err != nil {
		return fmt.Errorf("theauth: email change: load session: %w", err)
	}
	now := a.sessionSvc.Now()
	if s.UserID != userID || s.RevokedAt != nil || !s.ExpiresAt.After(now) {
		return emailChangeInvalid()
	}
	last := s.LastSeenAt
	if last.IsZero() {
		last = s.CreatedAt
	}
	if a.sx.idle > 0 && now.Sub(last) >= a.sx.idle {
		return emailChangeInvalid()
	}
	if s.CredentialID != "" && a.sx.linksCfg != nil {
		if err := a.sx.linksCfg.CredentialChecker.CheckCredential(ctx, s.CredentialID); err != nil {
			if errors.Is(err, ErrCredentialRevoked) {
				return emailChangeInvalid()
			}
			return fmt.Errorf("theauth: email change: check credential: %w", err)
		}
	}
	return nil
}

// dropPendingEmailChange removes a change that was asked for but not confirmed, so recovering an
// account also stops it. It is a no-op when the feature is off.
func (a *TheAuth) dropPendingEmailChange(ctx context.Context, userID ULID) error {
	if a.emailChange == nil {
		return nil
	}
	if _, err := a.emailChange.store.DeletePendingEmailChanges(ctx, userID); err != nil {
		return fmt.Errorf("theauth: email change: drop pending change: %w", err)
	}
	return nil
}

// dropPendingAfterPassword is for paths where the password already changed and must not report
// failure. The confirm link is still refused because its session was revoked with the others.
func (a *TheAuth) dropPendingAfterPassword(ctx context.Context, userID ULID) {
	if err := a.dropPendingEmailChange(ctx, userID); err != nil {
		slog.Error("theauth: drop pending email change failed", "user_id", userID.String(), "err", err.Error())
	}
}

// endAllForEmailChange ends every remembered device, session and trusted device of the user.
func (a *TheAuth) endAllForEmailChange(ctx context.Context, userID ULID) error {
	// Devices go first so a refresh racing with this cannot mint a new session.
	errs := []error{a.endFamiliesForUser(ctx, userID, persist.ReasonRevoked)}
	errs = append(errs, a.storage.RevokeUserSessions(ctx, userID))
	if a.devices != nil {
		_, err := a.devices.RevokeAll(ctx, userID)
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("theauth: email change: revoke: %w", err)
	}
	return nil
}

// ConfirmEmailChange spends a confirm link: the user's address becomes the new one, marked
// verified, and every session, remembered device, trusted device, pending magic link and password
// reset token of the user ends. No session is issued, since the confirming browser may belong to
// another device. A previous address that was verified gets an undo link. The link is refused once
// the session that requested the change is revoked, expired or idle. A link that cannot be applied, including
// because the address was taken meanwhile, fails with CodeEmailChangeInvalid. If an error comes with
// a non zero result, the address did change but the final revocation pass failed.
func (a *TheAuth) ConfirmEmailChange(ctx context.Context, token string) (EmailChangeResult, error) {
	var res EmailChangeResult
	x := a.emailChange
	if x == nil {
		return res, ErrEmailChangeDisabled
	}
	// A client that goes away must not leave the change half applied.
	ctx = context.WithoutCancel(ctx)
	rec, err := a.liveEmailChange(ctx, token, EmailChangeKindConfirm)
	if err != nil {
		return res, err
	}
	user, err := a.emailChangeUser(ctx, rec.UserID)
	if err != nil {
		return res, err
	}
	if !strings.EqualFold(user.Email, rec.OldEmail) {
		return res, emailChangeInvalid()
	}
	if err := a.emailChangeSessionLive(ctx, rec.SessionID, user.ID); err != nil {
		return res, err
	}
	if a.acct != nil {
		if err := a.acct.CheckSignin(ctx, user.ID); err != nil {
			var blocked *TheAuthError
			if errors.As(err, &blocked) {
				return res, emailChangeInvalid()
			}
			return res, err
		}
	}
	if err := a.emailChangeAllowed(ctx, user); err != nil {
		return res, err
	}
	free, err := a.emailAddressFree(ctx, rec.NewEmail, user.ID)
	if err != nil {
		return res, err
	}
	if !free {
		return res, emailChangeInvalid()
	}
	// Revoking before the write means the address never moves beside sessions that survived. A
	// failure after the requesting session ended means asking for a new link.
	if err := a.endAllForEmailChange(ctx, user.ID); err != nil {
		return res, err
	}
	now := a.sessionSvc.Now()
	var undo *EmailChangeRecord
	var undoToken string
	if a.mailsOldAddress(rec.OldEmail, user.EmailVerifiedAt) {
		if undoToken, err = crypto.NewToken(); err != nil {
			return res, fmt.Errorf("theauth: email change: undo token: %w", err)
		}
		undo = &EmailChangeRecord{
			ID: ulid.New(), UserID: user.ID, Kind: EmailChangeKindUndo, TokenHash: crypto.HashToken(undoToken),
			OldEmail: rec.OldEmail, OldEmailVerifiedAt: user.EmailVerifiedAt, NewEmail: rec.NewEmail,
			RequestedAt: &rec.CreatedAt, CreatedAt: now, ExpiresAt: now.Add(x.cfg.UndoTTL),
		}
	}
	// The unique email constraint arbitrates any race for the address.
	if _, err := x.store.ApplyEmailChange(ctx, rec.TokenHash, now, undo); err != nil {
		if errors.Is(err, ErrStorageNotFound) || errors.Is(err, ErrEmailChangeAddressTaken) {
			return res, emailChangeInvalid()
		}
		return res, fmt.Errorf("theauth: email change: apply: %w", err)
	}
	res = EmailChangeResult{UserID: user.ID, OldEmail: rec.OldEmail, NewEmail: rec.NewEmail, ChangedAt: now}
	// Catches a sign-in that completed between the first pass and the write.
	rerr := a.endAllForEmailChange(ctx, user.ID)
	target := TargetRef{Type: "user", ID: user.ID.String()}
	a.EmitAudit(ctx, "session.revoked", target, map[string]any{"scope": "all", "via": emailChangeVia})
	a.EmitAudit(ctx, emailChangeAuditChanged, target, map[string]any{
		"old_email_hash": HashEmailForAudit(rec.OldEmail), "new_email_hash": HashEmailForAudit(rec.NewEmail),
	})
	a.emitIdentifierChanged(ctx, rec.OldEmail, rec.NewEmail)
	a.noticeEmailChanged(ctx, user.ID, nil)
	if undo != nil {
		res.UndoExpiresAt = undo.ExpiresAt
		subject, body := emailchange.UndoMail(rec.NewEmail, a.emailChangeLink(emailChangeUndoPath, undoToken), x.cfg.UndoTTL)
		a.dispatchEmailChange(ctx, func(bg context.Context) {
			a.sendEmailChange(bg, user.ID, "undo", rec.OldEmail, subject, body)
		})
	}
	return res, rerr
}

// UndoEmailChange spends an undo link: the previous address comes back, even after further changes,
// later undo links and the pending change are cancelled, every session and device ends again, and
// credentials added since the change was requested are removed (see docs/email-change.md).
// With Config.AccountState the account must also reset its password before the next sign-in. It
// fails with CodeEmailChangeInvalid when another account now holds the address.
func (a *TheAuth) UndoEmailChange(ctx context.Context, token string) error {
	x := a.emailChange
	if x == nil {
		return ErrEmailChangeDisabled
	}
	ctx = context.WithoutCancel(ctx)
	rec, err := a.liveEmailChange(ctx, token, EmailChangeKindUndo)
	if err != nil {
		return err
	}
	user, err := a.emailChangeUser(ctx, rec.UserID)
	if err != nil {
		return err
	}
	target := TargetRef{Type: "user", ID: user.ID.String()}
	blocked := func() error {
		a.EmitAudit(ctx, emailChangeAuditUndoBlocked, target, map[string]any{"restore_email_hash": HashEmailForAudit(rec.OldEmail)})
		return emailChangeInvalid()
	}
	held, err := a.emailAddressHeld(ctx, rec.OldEmail, user.ID)
	if err != nil {
		return err
	}
	if held {
		return blocked()
	}
	if err := a.endAllForEmailChange(ctx, user.ID); err != nil {
		return err
	}
	since := rec.CreatedAt
	if rec.RequestedAt != nil {
		since = *rec.RequestedAt
	}
	// Removed before the link is spent, so a failure here can be retried through it.
	removed := emailUndoRemoved{}
	if err := a.removeCredentialsSince(ctx, user.ID, since, removed); err != nil {
		return err
	}
	_, previous, err := x.store.RevertEmailChange(ctx, rec.TokenHash, a.sessionSvc.Now())
	switch {
	case errors.Is(err, ErrEmailChangeAddressTaken):
		return blocked()
	case errors.Is(err, ErrStorageNotFound):
		return emailChangeInvalid()
	case err != nil:
		return fmt.Errorf("theauth: email change: revert: %w", err)
	}
	var errs []error
	if a.acct != nil && a.acct.state != nil {
		errs = append(errs, a.SetMustChangePassword(ctx, user.ID, true))
	}
	errs = append(errs, a.endAllForEmailChange(ctx, user.ID))
	// Catches a credential added by a request that was already past authentication.
	errs = append(errs, a.removeCredentialsSince(ctx, user.ID, since, removed))
	a.EmitAudit(ctx, "session.revoked", target, map[string]any{"scope": "all", "via": emailChangeVia})
	undone := map[string]any{
		"restored_email_hash": HashEmailForAudit(rec.OldEmail), "removed_email_hash": HashEmailForAudit(previous),
	}
	for k, n := range removed {
		undone[k] = n
	}
	a.EmitAudit(ctx, emailChangeAuditUndone, target, undone)
	a.emitIdentifierChanged(ctx, previous, rec.OldEmail)
	a.noticeEmailChanged(ctx, user.ID, map[string]string{"via": "undo"})
	return errors.Join(errs...)
}

func (a *TheAuth) noticeEmailChanged(ctx context.Context, userID ULID, details map[string]string) {
	if err := a.NotifySecurityEvent(ctx, userID, NoticeEmailChanged, details); err != nil {
		slog.Warn("theauth: email change notice failed", "user_id", userID.String(), "err", err.Error())
	}
}

// emitIdentifierChanged tells shared signals receivers, which know users by address, that it moved.
func (a *TheAuth) emitIdentifierChanged(ctx context.Context, from, to string) {
	ss := a.signalsSvc
	if ss == nil || !ss.emit || from == "" {
		return
	}
	ev := signals.NewIdentifierChanged(signals.EmailSubject(from), to)
	a.dispatchEmailChange(ctx, func(bg context.Context) {
		if err := ss.tx.Emit(bg, ev); err != nil {
			slog.Warn("theauth: shared signals emit failed", "action", emailChangeAuditChanged, "error", err)
		}
	})
}

// emailUndoRemoved counts what an undo removed, keyed by the audit metadata name.
type emailUndoRemoved map[string]int

// removeCredentialsSince removes every way back into the account that appeared at or after since:
// whoever made the change being undone may have left one behind. Each kind runs even if another
// fails, and running it twice is harmless.
func (a *TheAuth) removeCredentialsSince(ctx context.Context, userID ULID, since time.Time, removed emailUndoRemoved) error {
	// Stores keep microseconds.
	since = since.Truncate(time.Microsecond)
	added := func(at time.Time) bool { return !at.Before(since) }
	err := errors.Join(
		a.removePasskeysSince(ctx, userID, added, removed),
		a.removeTOTPSince(ctx, userID, added, removed),
		a.removeIdentitiesSince(ctx, userID, added, removed),
		a.removeAPITokensSince(ctx, userID, added, removed),
		a.removeConnectedAppsSince(ctx, userID, added, removed),
	)
	if err != nil {
		return fmt.Errorf("theauth: email change: remove credentials: %w", err)
	}
	return nil
}

func (a *TheAuth) removePasskeysSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if _, ok := a.storageRaw.(WebAuthnStorage); !ok {
		return nil
	}
	creds, err := a.storage.WebAuthnCredentialsByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("list passkeys: %w", err)
	}
	var errs []error
	for _, c := range creds {
		if !added(c.CreatedAt) {
			continue
		}
		switch err := a.webauthnSvc.DeleteCredential(ctx, c.ID, userID); {
		case err == nil:
			removed["passkeys_removed"]++
		case !errors.Is(err, ErrStorageNotFound):
			errs = append(errs, fmt.Errorf("delete passkey: %w", err))
		}
	}
	return errors.Join(errs...)
}

// removeTOTPSince drops an authenticator enrolled since, with its recovery codes. Recovery codes of
// an older authenticator cannot be listed by age and may have been regenerated, so all of them go.
func (a *TheAuth) removeTOTPSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if _, ok := a.storageRaw.(TOTPStorage); !ok {
		return nil
	}
	sec, err := a.storage.TOTPSecretByUserID(ctx, userID)
	if errors.Is(err, ErrStorageNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load totp: %w", err)
	}
	switch {
	case sec.ConfirmedAt == nil:
		// A half finished enrollment grants nothing yet and may be the attacker's.
		if err := a.storage.DeleteTOTPSecret(ctx, userID); err != nil {
			return fmt.Errorf("delete pending totp: %w", err)
		}
	case added(*sec.ConfirmedAt) || added(sec.CreatedAt):
		if err := a.totpSvc.Delete(ctx, userID); err != nil {
			return fmt.Errorf("delete totp: %w", err)
		}
		removed["totp_removed"]++
	default:
		if rs, ok := a.storageRaw.(RecoveryCodeStorage); ok {
			if err := rs.ReplaceRecoveryCodes(ctx, userID, nil); err != nil {
				return fmt.Errorf("delete recovery codes: %w", err)
			}
		}
	}
	return nil
}

// removeIdentitiesSince unlinks every provider that gained an identity since. Storage unlinks by
// provider, so an older identity of the same provider goes with it.
func (a *TheAuth) removeIdentitiesSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if _, ok := a.storageRaw.(OAuthAccountStorage); !ok {
		return nil
	}
	accts, err := a.storage.OAuthAccountsByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("list linked identities: %w", err)
	}
	var providers []string
	rows := map[string]int{}
	for _, acct := range accts {
		rows[acct.Provider]++
		if added(acct.CreatedAt) && !slices.Contains(providers, acct.Provider) {
			providers = append(providers, acct.Provider)
		}
	}
	var errs []error
	for _, p := range providers {
		// Some stores remove one row per call.
		for range rows[p] {
			err := a.storage.DeleteOAuthAccountByProvider(ctx, userID, p)
			if errors.Is(err, ErrStorageNotFound) {
				break
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("unlink identity: %w", err))
				break
			}
		}
		removed["identities_unlinked"]++
		a.EmitAudit(ctx, "identity.unlinked", TargetRef{Type: "user", ID: userID.String()},
			map[string]any{"provider": p, "method": "oauth", "via": emailChangeVia})
	}
	return errors.Join(errs...)
}

func (a *TheAuth) removeAPITokensSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if a.apiTokens == nil {
		return nil
	}
	tokens, err := a.ListAPITokens(ctx, userID)
	if err != nil {
		return fmt.Errorf("list api tokens: %w", err)
	}
	var errs []error
	for _, t := range tokens {
		if t.RevokedAt != nil || !added(t.CreatedAt) {
			continue
		}
		if err := a.RevokeAPIToken(ctx, t.ID); err != nil {
			errs = append(errs, fmt.Errorf("revoke api token: %w", err))
			continue
		}
		removed["api_tokens_revoked"]++
	}
	return errors.Join(errs...)
}

// removeConnectedAppsSince revokes every client that got a new grant since. Grants are read from
// storage so ConnectedAppsConfig.MaxApps cannot hide any.
func (a *TheAuth) removeConnectedAppsSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if a.connected == nil {
		return nil
	}
	store, ok := a.storage.(ConnectedAppStorage)
	if !ok {
		return missingCapability("ConnectedAppStorage (required by Config.ConnectedApps)")
	}
	grants, err := store.ListUserOAuthGrants(ctx, userID, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("list oauth grants: %w", err)
	}
	var ids []string
	for _, g := range grants {
		if added(g.FirstIssuedAt) && !slices.Contains(ids, g.ClientID) {
			ids = append(ids, g.ClientID)
		}
	}
	var errs []error
	for _, id := range ids {
		switch _, err := a.RevokeConnectedApp(ctx, userID, id); {
		case err == nil:
			removed["connected_apps_revoked"]++
		case !errors.Is(err, ErrConnectedAppNotFound):
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// emailChangeBodyLimit caps the request bodies of the email change routes.
const emailChangeBodyLimit = 1 << 12

func (a *TheAuth) mountEmailChange(r chi.Router) {
	x := a.emailChange
	if x == nil {
		return
	}
	r.With(a.RateLimitByIP(a.rateLimitPerIP), a.RequireAuth()).Post(emailChangeRequestPath, a.handleEmailChangeRequest)
	if x.cfg.AllowUndoCancel {
		r.With(a.RateLimitByIP(a.rateLimitPerIP), a.RequireAuth()).Post(emailChangeCancelPath, a.handleEmailChangeCancelUndo)
	}
	limit := a.RateLimitByIP(x.cfg.ConfirmRateLimitPerIP)
	confirm := emailLinkRoute{
		kind: EmailChangeKindConfirm, page: emailchange.PageConfirm, done: emailchange.PageConfirmed,
		apply: func(ctx context.Context, token string) error {
			res, err := a.ConfirmEmailChange(ctx, token)
			if err != nil && !res.ChangedAt.IsZero() {
				slog.Error("theauth: email changed but revocation failed", "user_id", res.UserID.String(), "err", err.Error())
			}
			return err
		},
	}
	undo := emailLinkRoute{kind: EmailChangeKindUndo, page: emailchange.PageUndo, done: emailchange.PageUndone, apply: a.UndoEmailChange}
	for path, route := range map[string]emailLinkRoute{emailChangeConfirmPath: confirm, emailChangeUndoPath: undo} {
		r.With(limit).Get(path, a.handleEmailLinkPage(route))
		r.With(limit).Post(path, a.handleEmailLink(route))
	}
}

func (a *TheAuth) handleEmailChangeRequest(w http.ResponseWriter, r *http.Request) {
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, emailChangeBodyLimit)
	var body struct {
		NewEmail string `json:"newEmail"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		a.jsonError(w, r, http.StatusBadRequest, "invalid_request", "invalid body")
		return
	}
	if err := a.RequestEmailChange(r.Context(), *sess, body.NewEmail); err != nil {
		a.emailSessionFailure(w, r, sess.UserID, "request", err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (a *TheAuth) handleEmailChangeCancelUndo(w http.ResponseWriter, r *http.Request) {
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	n, err := a.CancelEmailChangeUndo(r.Context(), *sess)
	if err != nil {
		a.emailSessionFailure(w, r, sess.UserID, "cancel undo", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"cancelled": n})
}

// emailSessionFailure answers a failed call of a session route.
func (a *TheAuth) emailSessionFailure(w http.ResponseWriter, r *http.Request, userID ULID, op string, err error) {
	var te *TheAuthError
	switch {
	case errors.Is(err, ErrSessionExpired):
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	case errors.As(err, &te):
		switch te.Code {
		case CodeReauthRequired:
			// Same answer as RequireRecentAuth, so clients handle one shape.
			a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+a.pathPrefix+"/step-up", "")
			return
		case CodeRateLimited:
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(te.RetryAfter.Seconds()))))
			a.jsonError(w, r, http.StatusTooManyRequests, te.Code, te.Message)
			return
		case CodeInvalidEmail, CodeEmailUnchanged:
			a.jsonError(w, r, http.StatusBadRequest, te.Code, te.Message)
			return
		case CodeEmailChangeNotAllowed:
			a.jsonError(w, r, http.StatusForbidden, te.Code, te.Message)
			return
		}
	}
	slog.Error("theauth: email change failed", "op", op, "user_id", userID.String(), "err", err.Error())
	a.jsonError(w, r, http.StatusInternalServerError, "internal", "internal error")
}

// emailLinkRoute is one of the two emailed links: a page that changes nothing and a post that acts.
type emailLinkRoute struct {
	kind  string
	page  string
	done  string
	apply func(context.Context, string) error
}

// handleEmailLinkPage renders the confirm page. It changes nothing, so mail scanners that follow
// links cannot confirm or undo anything.
func (a *TheAuth) handleEmailLinkPage(route emailLinkRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		rec, err := a.liveEmailChange(r.Context(), token, route.kind)
		if err != nil {
			status, _, page, _ := emailLinkFailure(err)
			emailchange.WritePage(w, status, page, emailchange.PageData{})
			return
		}
		emailchange.WritePage(w, http.StatusOK, route.page, emailchange.PageData{
			Token: token, OldEmail: emailchange.Mask(rec.OldEmail), NewEmail: emailchange.Mask(rec.NewEmail),
		})
	}
}

// handleEmailLink answers a form post with a page and a JSON post with JSON.
func (a *TheAuth) handleEmailLink(route emailLinkRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, emailChangeBodyLimit)
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		asJSON := ct == "application/json"
		var token string
		if asJSON {
			var body struct {
				Token string `json:"token"`
			}
			if json.NewDecoder(r.Body).Decode(&body) == nil {
				token = body.Token
			}
		} else {
			token = r.PostFormValue("token")
		}
		err := route.apply(r.Context(), token)
		status, code, page, msg := http.StatusOK, "", route.done, ""
		if err != nil {
			status, code, page, msg = emailLinkFailure(err)
		}
		if !asJSON {
			emailchange.WritePage(w, status, page, emailchange.PageData{})
			return
		}
		signinnotice.SetPageHeaders(w.Header())
		if err == nil {
			writeJSON(w, status, map[string]bool{"ok": true})
			return
		}
		a.jsonError(w, r, status, code, msg)
	}
}

func emailLinkFailure(err error) (status int, code, page, message string) {
	var te *TheAuthError
	if errors.As(err, &te) {
		switch te.Code {
		case CodeEmailChangeInvalid:
			return http.StatusGone, te.Code, emailchange.PageInvalid, te.Message
		case CodeEmailChangeNotAllowed:
			return http.StatusForbidden, te.Code, emailchange.PageInvalid, te.Message
		}
	}
	slog.Error("theauth: email change link failed", "err", err.Error())
	return http.StatusInternalServerError, "internal", emailchange.PageError, "internal error"
}
