package emailchange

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
	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/emailnorm"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/signinnotice"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/kv"
	"github.com/go-chi/chi/v5"
)

// Error codes of email change.
const (
	CodeInvalid    = "email_change_invalid"
	CodeNotAllowed = "email_change_not_allowed"
	CodeBadEmail   = "invalid_email"
	CodeUnchanged  = "email_unchanged"
)

const (
	defaultTokenTTL      = time.Hour
	defaultUndoTTL       = 72 * time.Hour
	defaultRecentAuth    = 10 * time.Minute
	defaultRequestLimit  = 5
	defaultRequestWindow = time.Hour
	defaultConfirmLimit  = 10
	defaultSendTimeout   = 10 * time.Second
	via                  = "email_change"
	maxTokenLen          = 256
	rateKey              = "email_change:"
	confirmPath          = "/email/change/confirm"
	undoPath             = "/email/change/undo"
	cancelPath           = "/email/change/undo/cancel"
	requestPath          = "/email/change"
	auditDeliveryFailed  = "user.email_change_delivery_failed"
	auditRequested       = "user.email_change_requested"
	auditChanged         = "user.email_changed"
	auditUndone          = "user.email_change_undone"
	auditUndoBlocked     = "user.email_change_undo_blocked"
	auditUndoCancelled   = "user.email_change_undo_cancelled"
	bodyLimit            = 1 << 12
	kindConfirm          = models.EmailChangeKindConfirm
	kindUndo             = models.EmailChangeKindUndo
)

// Settings is the root EmailChangeConfig, field for field.
type Settings struct {
	TokenTTL                time.Duration
	UndoTTL                 time.Duration
	RecentAuth              time.Duration
	DisableOldAddressNotice bool
	Allow                   func(ctx context.Context, u *models.User) error
	AllowManagedUsers       bool
	RequestRateLimitPerUser int
	RequestRateWindow       time.Duration
	ConfirmRateLimitPerIP   int
	SendTimeout             time.Duration
	AllowUndoCancel         bool
}

// Result is the root EmailChangeResult, field for field.
type Result struct {
	UserID        models.ULID
	OldEmail      string
	NewEmail      string
	ChangedAt     time.Time
	UndoExpiresAt time.Time
}

// Store is the root EmailChangeStorage.
type Store interface {
	CreateEmailChange(ctx context.Context, r models.EmailChange) error
	DeletePendingEmailChanges(ctx context.Context, userID models.ULID) (int64, error)
	CancelEmailChangeUndos(ctx context.Context, userID models.ULID, newEmail string, at time.Time) ([]models.EmailChange, error)
	EmailChangeByTokenHash(ctx context.Context, tokenHash []byte) (*models.EmailChange, error)
	ApplyEmailChange(ctx context.Context, tokenHash []byte, at time.Time, undo *models.EmailChange) (*models.EmailChange, error)
	RevertEmailChange(ctx context.Context, tokenHash []byte, at time.Time) (r *models.EmailChange, previousEmail string, err error)
	EmailReservedForUndo(ctx context.Context, email string, except models.ULID, at time.Time) (bool, error)
	EmailChangeIdentityManaged(ctx context.Context, userID models.ULID) (bool, error)
	DeleteExpiredEmailChanges(ctx context.Context, before time.Time) (int64, error)
}

// Token is what an undo needs to know about one API token.
type Token struct {
	ID        models.ULID
	CreatedAt time.Time
	Revoked   bool
}

// Host is what the feature needs from the root package.
type Host interface {
	audit.Emitter
	Now() time.Time
	NormalizeEmail(raw string) string
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	UserByEmail(ctx context.Context, email string) (*models.User, error)
	SessionByID(ctx context.Context, id models.ULID) (*models.Session, error)
	RecentSession(ctx context.Context, sess models.Session, maxAge time.Duration) (*models.Session, error)
	SharedLimiter() kv.RateLimiter
	SendMail(ctx context.Context, to, subject, body string) error
	PathPrefix() string
	BaseURL() string
	// SessionIdle is the idle timeout of sessions, zero for none.
	SessionIdle() time.Duration
	// CheckCredential asks the session link checker; ok is false when none is configured.
	CheckCredential(ctx context.Context, credentialID string) (ok bool, err error)
	// CheckSignin applies the account state gate, nil when it is off.
	CheckSignin(ctx context.Context, userID models.ULID) error
	// HoldsAccount reports whether the request carries a full session of userID.
	HoldsAccount(ctx context.Context, userID models.ULID) bool
	// RemoveUnprovenCredentials drops the sign-in methods of a never verified account.
	RemoveUnprovenCredentials(ctx context.Context, userID models.ULID) error
	// RequirePasswordReset marks the account, a no-op without account state.
	RequirePasswordReset(ctx context.Context, userID models.ULID) error
	EndRememberedDevices(ctx context.Context, userID models.ULID, reason string) error
	RevokeUserSessions(ctx context.Context, userID models.ULID) error
	RevokeTrustedDevices(ctx context.Context, userID models.ULID) error
	// IdentifierChanged builds the shared signals event now and returns its sender, or ok false.
	IdentifierChanged(from, to string) (send func(context.Context) error, ok bool)
	NoticeEmailChanged(ctx context.Context, userID models.ULID, details map[string]string) error

	// What an undo removes. Each *Supported reports the storage capability or feature.
	PasskeysSupported() bool
	ListPasskeys(ctx context.Context, userID models.ULID) ([]models.WebAuthnCredential, error)
	DeletePasskey(ctx context.Context, id, userID models.ULID) error
	TOTPSupported() bool
	TOTPSecret(ctx context.Context, userID models.ULID) (*models.TOTPSecret, error)
	DeletePendingTOTP(ctx context.Context, userID models.ULID) error
	DeleteTOTP(ctx context.Context, userID models.ULID) error
	// ClearRecoveryCodes is a no-op without recovery code storage.
	ClearRecoveryCodes(ctx context.Context, userID models.ULID) error
	IdentitiesSupported() bool
	ListIdentities(ctx context.Context, userID models.ULID) ([]models.OAuthAccount, error)
	UnlinkProvider(ctx context.Context, userID models.ULID, provider string) error
	APITokensEnabled() bool
	ListAPITokens(ctx context.Context, userID models.ULID) ([]Token, error)
	RevokeAPIToken(ctx context.Context, id models.ULID) error
	ConnectedAppsEnabled() bool
	// ListUserOAuthGrants reports ok false when storage lacks the connected apps capability.
	ListUserOAuthGrants(ctx context.Context, userID models.ULID, now time.Time) (rows []models.OAuthGrantRow, ok bool, err error)
	RevokeConnectedApp(ctx context.Context, userID models.ULID, clientID string) error

	// HTTP.
	RateLimitByIP(perMinute int) func(http.Handler) http.Handler
	IPLimit() func(http.Handler) http.Handler
	RequireAuth() func(http.Handler) http.Handler
	OwnSignIn() func(http.Handler) http.Handler
	MayChangeCredentials(sess *models.Session) bool
	SessionFromContext(ctx context.Context) (*models.Session, bool)
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
	RecentAuthRequired(w http.ResponseWriter, r *http.Request)
}

// Service runs email change.
type Service struct {
	cfg     Settings
	store   Store
	host    Host
	limiter *ratelimit.WindowLimiter
	mu      sync.Mutex
	closed  bool
	wg      sync.WaitGroup
}

// New validates s and applies its defaults. The caller has checked the storage capability.
func New(s Settings, store Store, host Host) (*Service, error) {
	c := s
	if c.TokenTTL < 0 || c.UndoTTL < 0 || c.RecentAuth < 0 || c.RequestRateWindow < 0 || c.SendTimeout < 0 ||
		c.RequestRateLimitPerUser < 0 || c.ConfirmRateLimitPerIP < 0 {
		return nil, errors.New("theauth: Config.EmailChange durations and limits must not be negative")
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&c.TokenTTL, defaultTokenTTL}, {&c.UndoTTL, defaultUndoTTL}, {&c.RecentAuth, defaultRecentAuth},
		{&c.RequestRateWindow, defaultRequestWindow}, {&c.SendTimeout, defaultSendTimeout},
	} {
		if *d.v == 0 {
			*d.v = d.def
		}
	}
	if c.RequestRateLimitPerUser == 0 {
		c.RequestRateLimitPerUser = defaultRequestLimit
	}
	if c.ConfirmRateLimitPerIP == 0 {
		c.ConfirmRateLimitPerIP = defaultConfirmLimit
	}
	return &Service{
		cfg: c, store: store, host: host,
		limiter: ratelimit.NewWindowLimiter(ratelimit.Window{Requests: c.RequestRateLimitPerUser, Per: c.RequestRateWindow}, 0, nil),
	}, nil
}

// Flush waits for every pending delivery, for tests.
func (x *Service) Flush() { x.wg.Wait() }

func invalid() error {
	return models.NewError(CodeInvalid, "link is invalid, used or expired", nil)
}

// allowRequest spends one unit of the user's budget. A shared limiter failure fails open, like the
// other limits.
func (x *Service) allowRequest(ctx context.Context, userID models.ULID) error {
	key := rateKey + userID.String()
	ok, retry := true, time.Duration(0)
	if lim := x.host.SharedLimiter(); lim != nil {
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
	e := models.NewError(models.CodeRateLimited, "too many email change requests", nil)
	e.RetryAfter = max(retry, time.Second)
	return e
}

func (x *Service) allowed(ctx context.Context, u *models.User) error {
	refuse := func(cause error) error {
		return models.NewError(CodeNotAllowed, "this account cannot change its email address", cause)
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

// Reserved reports an address held back for a pending undo, so nobody can take it by signing up
// with it.
func (x *Service) Reserved(ctx context.Context, addr string) (bool, error) {
	return x.store.EmailReservedForUndo(ctx, x.host.NormalizeEmail(addr), models.ULID{}, x.host.Now())
}

func (x *Service) addressHeld(ctx context.Context, addr string, userID models.ULID) (bool, error) {
	u, err := x.host.UserByEmail(ctx, x.host.NormalizeEmail(addr))
	if errors.Is(err, models.ErrStorageNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("theauth: email change: look up address: %w", err)
	}
	return u.ID != userID, nil
}

func (x *Service) addressFree(ctx context.Context, addr string, userID models.ULID) (bool, error) {
	held, err := x.addressHeld(ctx, addr, userID)
	if err != nil || held {
		return false, err
	}
	reserved, err := x.store.EmailReservedForUndo(ctx, x.host.NormalizeEmail(addr), userID, x.host.Now())
	if err != nil {
		return false, fmt.Errorf("theauth: email change: reservation: %w", err)
	}
	return !reserved, nil
}

// ownRecentSession is recentSession for a change only the account holder may start.
func (x *Service) ownRecentSession(ctx context.Context, sess models.Session) (*models.Session, error) {
	cur, err := x.recentSession(ctx, sess)
	if err != nil {
		return nil, err
	}
	if !x.host.MayChangeCredentials(cur) {
		return nil, models.NewError(models.CodeReauthRequired, "sign in directly to change the email address", nil)
	}
	return cur, nil
}

// recentSession is RecentSession with Settings.RecentAuth.
func (x *Service) recentSession(ctx context.Context, sess models.Session) (*models.Session, error) {
	return x.host.RecentSession(ctx, sess, x.cfg.RecentAuth)
}

// ErrUndoCancelDisabled is returned by CancelUndo unless AllowUndoCancel is set.
var ErrUndoCancelDisabled = errors.New("theauth: cancelling email change undo is not enabled")

// CancelUndo withdraws the outstanding undo links of the changes that led to the session user's
// current address, and mails each address that held one.
func (x *Service) CancelUndo(ctx context.Context, sess models.Session) (int, error) {
	if !x.cfg.AllowUndoCancel {
		return 0, ErrUndoCancelDisabled
	}
	cur, err := x.ownRecentSession(ctx, sess)
	if err != nil {
		return 0, err
	}
	user, err := x.host.UserByID(ctx, cur.UserID)
	if err != nil {
		return 0, fmt.Errorf("theauth: email change: load user: %w", err)
	}
	removed, err := x.store.CancelEmailChangeUndos(ctx, user.ID, user.Email, x.host.Now())
	if err != nil {
		return 0, fmt.Errorf("theauth: email change: cancel undo: %w", err)
	}
	if len(removed) > 0 {
		x.host.EmitAudit(ctx, auditUndoCancelled, models.TargetRef{Type: "user", ID: user.ID.String()}, map[string]any{
			"count": len(removed), "email_hash": audit.HashEmailForAudit(user.Email),
		})
		x.tellUndoCancelled(ctx, user.ID, removed)
	}
	return len(removed), nil
}

// tellUndoCancelled mails every address that held a cancelled link, whatever the notice settings
// are now: it is the only party who can tell that someone else withdrew it.
func (x *Service) tellUndoCancelled(ctx context.Context, userID models.ULID, removed []models.EmailChange) {
	told := map[string]bool{}
	for _, r := range removed {
		to := r.OldEmail
		key := strings.ToLower(to)
		if to == "" || told[key] {
			continue
		}
		told[key] = true
		x.dispatch(ctx, func(bg context.Context) {
			subject, body := UndoCancelledMail()
			x.send(bg, userID, "undo_cancelled", to, subject, body)
		})
	}
}

// Request starts a change of the session user's address.
func (x *Service) Request(ctx context.Context, sess models.Session, newEmail string) error {
	cur, err := x.ownRecentSession(ctx, sess)
	if err != nil {
		return err
	}
	now := x.host.Now()
	if err := x.allowRequest(ctx, cur.UserID); err != nil {
		return err
	}
	addr := x.host.NormalizeEmail(newEmail)
	if err := Validate(addr); err != nil {
		return models.NewError(CodeBadEmail, "email address is not valid", nil)
	}
	user, err := x.host.UserByID(ctx, cur.UserID)
	if err != nil {
		return fmt.Errorf("theauth: email change: load user: %w", err)
	}
	if strings.EqualFold(addr, x.host.NormalizeEmail(user.Email)) {
		return models.NewError(CodeUnchanged, "this is already the account's address", nil)
	}
	if err := x.allowed(ctx, user); err != nil {
		return err
	}
	token, err := crypto.NewToken()
	if err != nil {
		return fmt.Errorf("theauth: email change: token: %w", err)
	}
	// Nothing on this path looks at who holds addr, so a taken address costs the same as a free one.
	rec := models.EmailChange{
		ID: ulid.New(), UserID: user.ID, SessionID: cur.ID, Kind: kindConfirm, TokenHash: crypto.HashToken(token),
		OldEmail: user.Email, OldEmailVerifiedAt: user.EmailVerifiedAt, NewEmail: addr,
		CreatedAt: now, ExpiresAt: now.Add(x.cfg.TokenTTL),
	}
	if err := x.store.CreateEmailChange(ctx, rec); err != nil {
		return fmt.Errorf("theauth: email change: store: %w", err)
	}
	x.host.EmitAudit(ctx, auditRequested, models.TargetRef{Type: "user", ID: user.ID.String()},
		map[string]any{"new_email_hash": audit.HashEmailForAudit(addr)})
	x.dispatch(ctx, func(bg context.Context) { x.deliverRequest(bg, rec, token) })
	return nil
}

func (x *Service) deliverRequest(ctx context.Context, rec models.EmailChange, token string) {
	if x.mailsOldAddress(rec.OldEmail, rec.OldEmailVerifiedAt) {
		subject, body := RequestedMail()
		x.send(ctx, rec.UserID, "requested", rec.OldEmail, subject, body)
	}
	free, err := x.addressFree(ctx, rec.NewEmail, rec.UserID)
	switch {
	case err != nil:
		slog.Warn("theauth: email change address check failed", "user_id", rec.UserID.String(), "err", err.Error())
	case free:
		subject, body := VerifyMail(rec.OldEmail, x.link(confirmPath, token), x.cfg.TokenTTL)
		x.send(ctx, rec.UserID, "confirm", rec.NewEmail, subject, body)
	}
	if _, err := x.store.DeleteExpiredEmailChanges(ctx, x.host.Now()); err != nil {
		slog.Warn("theauth: sweep email changes failed", "err", err.Error())
	}
}

// mailsOldAddress reports whether the previous address may be told about a change. An address
// nobody proved they own, such as a typo, must never receive a way back into the account.
func (x *Service) mailsOldAddress(addr string, verifiedAt *time.Time) bool {
	return !x.cfg.DisableOldAddressNotice && addr != "" && verifiedAt != nil
}

func (x *Service) link(path, token string) string {
	return strings.TrimSuffix(x.host.BaseURL(), "/") + x.host.PathPrefix() + path + "?token=" + token
}

// send mails one message. Sender errors are not logged: they often repeat the address or the link.
func (x *Service) send(ctx context.Context, userID models.ULID, kind, to, subject, body string) {
	if err := x.host.SendMail(ctx, to, subject, body); err != nil {
		slog.Warn("theauth: email change mail not delivered", "user_id", userID.String(), "kind", kind, "email_ref", emailnorm.LogRef(to))
		x.host.EmitAudit(context.WithoutCancel(ctx), auditDeliveryFailed, models.TargetRef{Type: "user", ID: userID.String()}, map[string]any{"kind": kind})
	}
}

// dispatch runs fn off the request path, bounded by SendTimeout.
func (x *Service) dispatch(ctx context.Context, fn func(context.Context)) {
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

// Close stops new deliveries and waits for pending ones.
func (x *Service) Close() {
	if x == nil {
		return
	}
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()
	x.wg.Wait()
}

// live returns the unused, unexpired record of a kind behind token.
func (x *Service) live(ctx context.Context, token, kind string) (*models.EmailChange, error) {
	if token == "" || len(token) > maxTokenLen {
		return nil, invalid()
	}
	rec, err := x.store.EmailChangeByTokenHash(ctx, crypto.HashToken(token))
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil, invalid()
	}
	if err != nil {
		return nil, fmt.Errorf("theauth: email change: load link: %w", err)
	}
	if rec.Kind != kind || rec.UsedAt != nil || !rec.ExpiresAt.After(x.host.Now()) {
		return nil, invalid()
	}
	return rec, nil
}

func (x *Service) user(ctx context.Context, userID models.ULID) (*models.User, error) {
	u, err := x.host.UserByID(ctx, userID)
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil, invalid()
	}
	if err != nil {
		return nil, fmt.Errorf("theauth: email change: load user: %w", err)
	}
	return u, nil
}

// sessionLive refuses a confirm link once the session that asked for it has been revoked, has
// expired or gone idle, so ending that session also stops the change.
func (x *Service) sessionLive(ctx context.Context, sessionID, userID models.ULID) error {
	s, err := x.host.SessionByID(ctx, sessionID)
	if errors.Is(err, models.ErrStorageNotFound) {
		return invalid()
	}
	if err != nil {
		return fmt.Errorf("theauth: email change: load session: %w", err)
	}
	now := x.host.Now()
	if s.UserID != userID || s.RevokedAt != nil || !s.ExpiresAt.After(now) {
		return invalid()
	}
	last := s.LastSeenAt
	if last.IsZero() {
		last = s.CreatedAt
	}
	if idle := x.host.SessionIdle(); idle > 0 && now.Sub(last) >= idle {
		return invalid()
	}
	if s.CredentialID != "" {
		if checked, err := x.host.CheckCredential(ctx, s.CredentialID); checked && err != nil {
			if errors.Is(err, models.ErrCredentialRevoked) {
				return invalid()
			}
			return fmt.Errorf("theauth: email change: check credential: %w", err)
		}
	}
	return nil
}

// DropPending removes a change that was asked for but not confirmed, so recovering an account also
// stops it. It is a no-op when x is nil.
func (x *Service) DropPending(ctx context.Context, userID models.ULID) error {
	if x == nil {
		return nil
	}
	if _, err := x.store.DeletePendingEmailChanges(ctx, userID); err != nil {
		return fmt.Errorf("theauth: email change: drop pending change: %w", err)
	}
	return nil
}

// endAll ends every remembered device, session and trusted device of the user.
func (x *Service) endAll(ctx context.Context, userID models.ULID) error {
	// Devices go first so a refresh racing with this cannot mint a new session.
	errs := []error{x.host.EndRememberedDevices(ctx, userID, persist.ReasonRevoked)}
	errs = append(errs, x.host.RevokeUserSessions(ctx, userID))
	errs = append(errs, x.host.RevokeTrustedDevices(ctx, userID))
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("theauth: email change: revoke: %w", err)
	}
	return nil
}

// Confirm spends a confirm link. If an error comes with a non zero result, the address did change
// but the final revocation pass failed.
func (x *Service) Confirm(ctx context.Context, token string) (Result, error) {
	var res Result
	// A client that goes away must not leave the change half applied.
	ctx = context.WithoutCancel(ctx)
	rec, err := x.live(ctx, token, kindConfirm)
	if err != nil {
		return res, err
	}
	user, err := x.user(ctx, rec.UserID)
	if err != nil {
		return res, err
	}
	if !strings.EqualFold(user.Email, rec.OldEmail) {
		return res, invalid()
	}
	if err := x.sessionLive(ctx, rec.SessionID, user.ID); err != nil {
		return res, err
	}
	if err := x.host.CheckSignin(ctx, user.ID); err != nil {
		var blocked *models.TheAuthError
		if errors.As(err, &blocked) {
			return res, invalid()
		}
		return res, err
	}
	if err := x.allowed(ctx, user); err != nil {
		return res, err
	}
	free, err := x.addressFree(ctx, rec.NewEmail, user.ID)
	if err != nil {
		return res, err
	}
	if !free {
		return res, invalid()
	}
	// Asked before the sessions end. Confirming the new address must not adopt what someone else set
	// up on a never verified account.
	drop := user.EmailVerifiedAt == nil && !x.host.HoldsAccount(ctx, user.ID)
	// Revoking before the write means the address never moves beside sessions that survived. A
	// failure after the requesting session ended means asking for a new link.
	if err := x.endAll(ctx, user.ID); err != nil {
		return res, err
	}
	if drop {
		if err := x.host.RemoveUnprovenCredentials(ctx, user.ID); err != nil {
			return res, fmt.Errorf("theauth: email change: remove credentials: %w", err)
		}
	}
	now := x.host.Now()
	var undo *models.EmailChange
	var undoToken string
	if x.mailsOldAddress(rec.OldEmail, user.EmailVerifiedAt) {
		if undoToken, err = crypto.NewToken(); err != nil {
			return res, fmt.Errorf("theauth: email change: undo token: %w", err)
		}
		undo = &models.EmailChange{
			ID: ulid.New(), UserID: user.ID, Kind: kindUndo, TokenHash: crypto.HashToken(undoToken),
			OldEmail: rec.OldEmail, OldEmailVerifiedAt: user.EmailVerifiedAt, NewEmail: rec.NewEmail,
			RequestedAt: &rec.CreatedAt, CreatedAt: now, ExpiresAt: now.Add(x.cfg.UndoTTL),
		}
	}
	// The unique email constraint arbitrates any race for the address.
	if _, err := x.store.ApplyEmailChange(ctx, rec.TokenHash, now, undo); err != nil {
		if errors.Is(err, models.ErrStorageNotFound) || errors.Is(err, models.ErrEmailChangeAddressTaken) {
			return res, invalid()
		}
		return res, fmt.Errorf("theauth: email change: apply: %w", err)
	}
	res = Result{UserID: user.ID, OldEmail: rec.OldEmail, NewEmail: rec.NewEmail, ChangedAt: now}
	// Catches a sign-in that completed between the first pass and the write.
	rerr := x.endAll(ctx, user.ID)
	target := models.TargetRef{Type: "user", ID: user.ID.String()}
	x.host.EmitAudit(ctx, "session.revoked", target, map[string]any{"scope": "all", "via": via})
	x.host.EmitAudit(ctx, auditChanged, target, map[string]any{
		"old_email_hash": audit.HashEmailForAudit(rec.OldEmail), "new_email_hash": audit.HashEmailForAudit(rec.NewEmail),
	})
	x.identifierChanged(ctx, rec.OldEmail, rec.NewEmail)
	x.noticeChanged(ctx, user.ID, nil)
	if undo != nil {
		res.UndoExpiresAt = undo.ExpiresAt
		subject, body := UndoMail(rec.NewEmail, x.link(undoPath, undoToken), x.cfg.UndoTTL)
		x.dispatch(ctx, func(bg context.Context) {
			x.send(bg, user.ID, "undo", rec.OldEmail, subject, body)
		})
	}
	return res, rerr
}

// Undo spends an undo link: the previous address comes back and credentials added since the change
// was requested are removed.
func (x *Service) Undo(ctx context.Context, token string) error {
	ctx = context.WithoutCancel(ctx)
	rec, err := x.live(ctx, token, kindUndo)
	if err != nil {
		return err
	}
	user, err := x.user(ctx, rec.UserID)
	if err != nil {
		return err
	}
	target := models.TargetRef{Type: "user", ID: user.ID.String()}
	blocked := func() error {
		x.host.EmitAudit(ctx, auditUndoBlocked, target, map[string]any{"restore_email_hash": audit.HashEmailForAudit(rec.OldEmail)})
		return invalid()
	}
	held, err := x.addressHeld(ctx, rec.OldEmail, user.ID)
	if err != nil {
		return err
	}
	if held {
		return blocked()
	}
	if err := x.endAll(ctx, user.ID); err != nil {
		return err
	}
	since := rec.CreatedAt
	if rec.RequestedAt != nil {
		since = *rec.RequestedAt
	}
	// Removed before the link is spent, so a failure here can be retried through it.
	removed := undoRemoved{}
	if err := x.removeCredentialsSince(ctx, user.ID, since, removed); err != nil {
		return err
	}
	_, previous, err := x.store.RevertEmailChange(ctx, rec.TokenHash, x.host.Now())
	switch {
	case errors.Is(err, models.ErrEmailChangeAddressTaken):
		return blocked()
	case errors.Is(err, models.ErrStorageNotFound):
		return invalid()
	case err != nil:
		return fmt.Errorf("theauth: email change: revert: %w", err)
	}
	var errs []error
	errs = append(errs, x.host.RequirePasswordReset(ctx, user.ID))
	errs = append(errs, x.endAll(ctx, user.ID))
	// Catches a credential added by a request that was already past authentication.
	errs = append(errs, x.removeCredentialsSince(ctx, user.ID, since, removed))
	x.host.EmitAudit(ctx, "session.revoked", target, map[string]any{"scope": "all", "via": via})
	undone := map[string]any{
		"restored_email_hash": audit.HashEmailForAudit(rec.OldEmail), "removed_email_hash": audit.HashEmailForAudit(previous),
	}
	for k, n := range removed {
		undone[k] = n
	}
	x.host.EmitAudit(ctx, auditUndone, target, undone)
	x.identifierChanged(ctx, previous, rec.OldEmail)
	x.noticeChanged(ctx, user.ID, map[string]string{"via": "undo"})
	return errors.Join(errs...)
}

func (x *Service) noticeChanged(ctx context.Context, userID models.ULID, details map[string]string) {
	if err := x.host.NoticeEmailChanged(ctx, userID, details); err != nil {
		slog.Warn("theauth: email change notice failed", "user_id", userID.String(), "err", err.Error())
	}
}

// identifierChanged tells shared signals receivers, which know users by address, that it moved.
func (x *Service) identifierChanged(ctx context.Context, from, to string) {
	if from == "" {
		return
	}
	send, ok := x.host.IdentifierChanged(from, to)
	if !ok {
		return
	}
	x.dispatch(ctx, func(bg context.Context) {
		if err := send(bg); err != nil {
			slog.Warn("theauth: shared signals emit failed", "action", auditChanged, "error", err)
		}
	})
}

// undoRemoved counts what an undo removed, keyed by the audit metadata name.
type undoRemoved map[string]int

// removeCredentialsSince removes every way back into the account that appeared at or after since:
// whoever made the change being undone may have left one behind. Each kind runs even if another
// fails, and running it twice is harmless.
func (x *Service) removeCredentialsSince(ctx context.Context, userID models.ULID, since time.Time, removed undoRemoved) error {
	// Stores keep microseconds.
	since = since.Truncate(time.Microsecond)
	added := func(at time.Time) bool { return !at.Before(since) }
	err := errors.Join(
		x.removePasskeysSince(ctx, userID, added, removed),
		x.removeTOTPSince(ctx, userID, added, removed),
		x.removeIdentitiesSince(ctx, userID, added, removed),
		x.removeAPITokensSince(ctx, userID, added, removed),
		x.removeConnectedAppsSince(ctx, userID, added, removed),
	)
	if err != nil {
		return fmt.Errorf("theauth: email change: remove credentials: %w", err)
	}
	return nil
}

func (x *Service) removePasskeysSince(ctx context.Context, userID models.ULID, added func(time.Time) bool, removed undoRemoved) error {
	if !x.host.PasskeysSupported() {
		return nil
	}
	creds, err := x.host.ListPasskeys(ctx, userID)
	if err != nil {
		return fmt.Errorf("list passkeys: %w", err)
	}
	var errs []error
	for _, c := range creds {
		if !added(c.CreatedAt) {
			continue
		}
		switch err := x.host.DeletePasskey(ctx, c.ID, userID); {
		case err == nil:
			removed["passkeys_removed"]++
		case !errors.Is(err, models.ErrStorageNotFound):
			errs = append(errs, fmt.Errorf("delete passkey: %w", err))
		}
	}
	return errors.Join(errs...)
}

// removeTOTPSince drops an authenticator enrolled since, with its recovery codes. Recovery codes of
// an older authenticator cannot be listed by age and may have been regenerated, so all of them go.
func (x *Service) removeTOTPSince(ctx context.Context, userID models.ULID, added func(time.Time) bool, removed undoRemoved) error {
	if !x.host.TOTPSupported() {
		return nil
	}
	sec, err := x.host.TOTPSecret(ctx, userID)
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load totp: %w", err)
	}
	switch {
	case sec.ConfirmedAt == nil:
		// A half finished enrollment grants nothing yet and may be the attacker's.
		if err := x.host.DeletePendingTOTP(ctx, userID); err != nil {
			return fmt.Errorf("delete pending totp: %w", err)
		}
	case added(*sec.ConfirmedAt) || added(sec.CreatedAt):
		if err := x.host.DeleteTOTP(ctx, userID); err != nil {
			return fmt.Errorf("delete totp: %w", err)
		}
		removed["totp_removed"]++
	default:
		if err := x.host.ClearRecoveryCodes(ctx, userID); err != nil {
			return fmt.Errorf("delete recovery codes: %w", err)
		}
	}
	return nil
}

// removeIdentitiesSince unlinks every provider that gained an identity since. Storage unlinks by
// provider, so an older identity of the same provider goes with it.
func (x *Service) removeIdentitiesSince(ctx context.Context, userID models.ULID, added func(time.Time) bool, removed undoRemoved) error {
	if !x.host.IdentitiesSupported() {
		return nil
	}
	accts, err := x.host.ListIdentities(ctx, userID)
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
			err := x.host.UnlinkProvider(ctx, userID, p)
			if errors.Is(err, models.ErrStorageNotFound) {
				break
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("unlink identity: %w", err))
				break
			}
		}
		removed["identities_unlinked"]++
		x.host.EmitAudit(ctx, "identity.unlinked", models.TargetRef{Type: "user", ID: userID.String()},
			map[string]any{"provider": p, "method": "oauth", "via": via})
	}
	return errors.Join(errs...)
}

func (x *Service) removeAPITokensSince(ctx context.Context, userID models.ULID, added func(time.Time) bool, removed undoRemoved) error {
	if !x.host.APITokensEnabled() {
		return nil
	}
	tokens, err := x.host.ListAPITokens(ctx, userID)
	if err != nil {
		return fmt.Errorf("list api tokens: %w", err)
	}
	var errs []error
	for _, t := range tokens {
		if t.Revoked || !added(t.CreatedAt) {
			continue
		}
		if err := x.host.RevokeAPIToken(ctx, t.ID); err != nil {
			errs = append(errs, fmt.Errorf("revoke api token: %w", err))
			continue
		}
		removed["api_tokens_revoked"]++
	}
	return errors.Join(errs...)
}

// removeConnectedAppsSince revokes every client that got a new grant since. Grants are read from
// storage so ConnectedAppsConfig.MaxApps cannot hide any.
func (x *Service) removeConnectedAppsSince(ctx context.Context, userID models.ULID, added func(time.Time) bool, removed undoRemoved) error {
	if !x.host.ConnectedAppsEnabled() {
		return nil
	}
	grants, ok, err := x.host.ListUserOAuthGrants(ctx, userID, time.Now().UTC())
	if !ok {
		return fmt.Errorf("%w: %s", models.ErrStorageMissingCapability, "ConnectedAppStorage (required by Config.ConnectedApps)")
	}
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
		switch err := x.host.RevokeConnectedApp(ctx, userID, id); {
		case err == nil:
			removed["connected_apps_revoked"]++
		case !errors.Is(err, models.ErrConnectedAppNotFound):
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Mount wires the routes.
func (x *Service) Mount(r chi.Router) {
	h := x.host
	r.With(h.IPLimit(), h.RequireAuth(), h.OwnSignIn()).Post(requestPath, x.handleRequest)
	if x.cfg.AllowUndoCancel {
		r.With(h.IPLimit(), h.RequireAuth(), h.OwnSignIn()).Post(cancelPath, x.handleCancelUndo)
	}
	limit := h.RateLimitByIP(x.cfg.ConfirmRateLimitPerIP)
	confirm := linkRoute{
		kind: kindConfirm, page: PageConfirm, done: PageConfirmed,
		apply: func(ctx context.Context, token string) error {
			res, err := x.Confirm(ctx, token)
			if err != nil && !res.ChangedAt.IsZero() {
				slog.Error("theauth: email changed but revocation failed", "user_id", res.UserID.String(), "err", err.Error())
			}
			return err
		},
	}
	undo := linkRoute{kind: kindUndo, page: PageUndo, done: PageUndone, apply: x.Undo}
	for path, route := range map[string]linkRoute{confirmPath: confirm, undoPath: undo} {
		r.With(limit).Get(path, x.handleLinkPage(route))
		r.With(limit).Post(path, x.handleLink(route))
	}
}

func (x *Service) handleRequest(w http.ResponseWriter, r *http.Request) {
	sess, ok := x.host.SessionFromContext(r.Context())
	if !ok {
		x.host.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	var body struct {
		NewEmail string `json:"newEmail"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		x.host.WriteError(w, r, http.StatusBadRequest, "invalid_request", "invalid body")
		return
	}
	if err := x.Request(r.Context(), *sess, body.NewEmail); err != nil {
		x.sessionFailure(w, r, sess.UserID, "request", err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (x *Service) handleCancelUndo(w http.ResponseWriter, r *http.Request) {
	sess, ok := x.host.SessionFromContext(r.Context())
	if !ok {
		x.host.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	n, err := x.CancelUndo(r.Context(), *sess)
	if err != nil {
		x.sessionFailure(w, r, sess.UserID, "cancel undo", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int{"cancelled": n})
}

// sessionFailure answers a failed call of a session route.
func (x *Service) sessionFailure(w http.ResponseWriter, r *http.Request, userID models.ULID, op string, err error) {
	var te *models.TheAuthError
	switch {
	case errors.Is(err, models.ErrSessionExpired):
		x.host.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	case errors.As(err, &te):
		switch te.Code {
		case models.CodeReauthRequired:
			// Same answer as RequireRecentAuth, so clients handle one shape.
			x.host.RecentAuthRequired(w, r)
			return
		case models.CodeRateLimited:
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(te.RetryAfter.Seconds()))))
			x.host.WriteError(w, r, http.StatusTooManyRequests, te.Code, te.Message)
			return
		case CodeBadEmail, CodeUnchanged:
			x.host.WriteError(w, r, http.StatusBadRequest, te.Code, te.Message)
			return
		case CodeNotAllowed:
			x.host.WriteError(w, r, http.StatusForbidden, te.Code, te.Message)
			return
		}
	}
	slog.Error("theauth: email change failed", "op", op, "user_id", userID.String(), "err", err.Error())
	x.host.WriteError(w, r, http.StatusInternalServerError, "internal", "internal error")
}

// linkRoute is one of the two emailed links: a page that changes nothing and a post that acts.
type linkRoute struct {
	kind  string
	page  string
	done  string
	apply func(context.Context, string) error
}

// handleLinkPage renders the confirm page. It changes nothing, so mail scanners that follow links
// cannot confirm or undo anything.
func (x *Service) handleLinkPage(route linkRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		rec, err := x.live(r.Context(), token, route.kind)
		if err != nil {
			status, _, page, _ := linkFailure(err)
			WritePage(w, status, page, PageData{})
			return
		}
		WritePage(w, http.StatusOK, route.page, PageData{
			Token: token, OldEmail: Mask(rec.OldEmail), NewEmail: Mask(rec.NewEmail),
		})
	}
}

// handleLink answers a form post with a page and a JSON post with JSON.
func (x *Service) handleLink(route linkRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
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
			status, code, page, msg = linkFailure(err)
		}
		if !asJSON {
			WritePage(w, status, page, PageData{})
			return
		}
		signinnotice.SetPageHeaders(w.Header())
		if err == nil {
			httpx.WriteJSON(w, status, map[string]bool{"ok": true})
			return
		}
		x.host.WriteError(w, r, status, code, msg)
	}
}

func linkFailure(err error) (status int, code, page, message string) {
	var te *models.TheAuthError
	if errors.As(err, &te) {
		switch te.Code {
		case CodeInvalid:
			return http.StatusGone, te.Code, PageInvalid, te.Message
		case CodeNotAllowed:
			return http.StatusForbidden, te.Code, PageInvalid, te.Message
		}
	}
	slog.Error("theauth: email change link failed", "err", err.Error())
	return http.StatusInternalServerError, "internal", PageError, "internal error"
}
