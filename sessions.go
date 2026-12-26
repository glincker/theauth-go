package theauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	oauthhandlers "github.com/glincker/theauth-go/v2/internal/oauth/handlers"
	"github.com/glincker/theauth-go/v2/internal/password"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/session"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	webauthnhandlers "github.com/glincker/theauth-go/v2/internal/webauthn/handlers"
	"github.com/go-chi/chi/v5"
)

// CredentialChecker reports whether the upstream credential a session is tied to is still valid. It
// must return ErrCredentialRevoked when the credential is revoked, expired or unknown; other errors
// fail the session check closed.
type CredentialChecker interface {
	CheckCredential(ctx context.Context, credentialID string) error
}

// CredentialCheckerFunc adapts a function to CredentialChecker.
type CredentialCheckerFunc func(ctx context.Context, credentialID string) error

// CheckCredential calls f.
func (f CredentialCheckerFunc) CheckCredential(ctx context.Context, credentialID string) error {
	return f(ctx, credentialID)
}

// SessionLinksConfig enables programmatic session links.
type SessionLinksConfig struct {
	TTL time.Duration
	// CredentialChecker is consulted when a link is minted, when it is exchanged, and on every use of
	// a session that carries a CredentialID. Required.
	CredentialChecker CredentialChecker
}

const (
	StepUpMethodPassword = "password"
	StepUpMethodTOTP     = "totp"
	StepUpMethodPasskey  = "passkey"
)

// SessionInfo is the end-user view of one session.
type SessionInfo struct {
	ID          ULID      `json:"id"`
	DeviceLabel string    `json:"deviceLabel"`
	IPPrefix    string    `json:"ipPrefix,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	LastSeenAt  time.Time `json:"lastSeenAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Current     bool      `json:"current"`
}

// StepUpInput carries the proof for StepUp: Password, TOTP Code, or a passkey Challenge and Assertion.
type StepUpInput struct {
	Method    string
	Password  string
	Code      string
	Challenge string
	Assertion []byte
}

type sessionExt struct {
	mgmt      SessionManagementStorage
	links     SessionLinkStorage
	linksCfg  *SessionLinksConfig
	stepUpTTL time.Duration
	idle      time.Duration
	touch     time.Duration
}

func applySessionDefaults(cfg *Config) {
	if cfg.SessionTouchInterval == 0 {
		cfg.SessionTouchInterval = time.Minute
	}
	if cfg.StepUpTTL == 0 {
		cfg.StepUpTTL = 5 * time.Minute
	}
	if cfg.SessionLinks != nil && cfg.SessionLinks.TTL == 0 {
		cfg.SessionLinks.TTL = 2 * time.Minute
	}
}

func newSessionExt(cfg *Config) (*sessionExt, error) {
	x := &sessionExt{
		stepUpTTL: cfg.StepUpTTL,
		idle:      cfg.SessionIdleTimeout,
		touch:     cfg.SessionTouchInterval,
		linksCfg:  cfg.SessionLinks,
	}
	x.mgmt, _ = cfg.storageRaw.(SessionManagementStorage)
	x.links, _ = cfg.storageRaw.(SessionLinkStorage)
	if cfg.SessionIdleTimeout < 0 {
		return nil, errors.New("theauth: Config.SessionIdleTimeout must not be negative")
	}
	if cfg.SessionIdleTimeout > 0 {
		if x.mgmt == nil {
			return nil, fmt.Errorf("%w: Config.SessionIdleTimeout requires SessionManagementStorage", ErrStorageMissingCapability)
		}
		if cfg.SessionTouchInterval <= 0 || cfg.SessionTouchInterval >= cfg.SessionIdleTimeout {
			return nil, errors.New("theauth: Config.SessionTouchInterval must be positive and shorter than SessionIdleTimeout")
		}
	}
	if cfg.SessionLinks != nil {
		if x.mgmt == nil {
			return nil, fmt.Errorf("%w: Config.SessionLinks requires SessionManagementStorage", ErrStorageMissingCapability)
		}
		if x.links == nil {
			return nil, fmt.Errorf("%w: Config.SessionLinks requires SessionLinkStorage", ErrStorageMissingCapability)
		}
		if cfg.SessionLinks.CredentialChecker == nil {
			return nil, errors.New("theauth: Config.SessionLinks.CredentialChecker is required")
		}
	}
	return x, nil
}

func (x *sessionExt) install(svc *session.Service) {
	p := session.Policy{IdleTimeout: x.idle}
	if x.mgmt != nil && x.touch > 0 {
		p.Toucher = x.mgmt
		p.TouchInterval = x.touch
	}
	if x.linksCfg != nil {
		p.Credentials = x.linksCfg.CredentialChecker
	}
	svc.SetPolicy(p)
}

// ListSessions returns the user's live sessions, newest first, with currentID marked. Pending-2FA
// and idle sessions are omitted.
func (a *TheAuth) ListSessions(ctx context.Context, userID, currentID ULID) ([]SessionInfo, error) {
	if a.sx.mgmt == nil {
		return nil, missingCapability("SessionManagementStorage")
	}
	rows, err := a.sx.mgmt.ListUserSessions(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("theauth: list sessions: %w", err)
	}
	now := time.Now()
	out := make([]SessionInfo, 0, len(rows))
	for _, s := range rows {
		if s.AuthLevel != "" && s.AuthLevel != AuthLevelFull {
			continue
		}
		last := s.LastSeenAt
		if last.IsZero() {
			last = s.CreatedAt
		}
		if a.sx.idle > 0 && now.Sub(last) >= a.sx.idle {
			continue
		}
		out = append(out, SessionInfo{
			ID:          s.ID,
			DeviceLabel: session.DeviceLabel(s.UserAgent),
			IPPrefix:    session.IPPrefix(s.IP),
			CreatedAt:   s.CreatedAt,
			LastSeenAt:  last,
			ExpiresAt:   s.ExpiresAt,
			Current:     s.ID == currentID,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// RevokeOwnedSession revokes one session after confirming it belongs to userID. Another user's
// session returns ErrStorageNotFound, so ids cannot be probed.
func (a *TheAuth) RevokeOwnedSession(ctx context.Context, userID, sessionID ULID) error {
	s, err := a.storage.SessionByID(ctx, sessionID)
	if err != nil {
		return fmt.Errorf("theauth: load session: %w", err)
	}
	if s.UserID != userID {
		return fmt.Errorf("theauth: load session: %w", ErrStorageNotFound)
	}
	ferr := a.endFamilyForSession(ctx, sessionID, persist.ReasonRevoked)
	if err := a.storage.RevokeSession(ctx, sessionID); err != nil {
		return errors.Join(ferr, fmt.Errorf("theauth: revoke session: %w", err))
	}
	a.EmitAudit(ctx, "session.revoked", TargetRef{Type: "session", ID: sessionID.String()}, nil)
	if ferr != nil {
		return fmt.Errorf("theauth: end remembered device: %w", ferr)
	}
	return nil
}

// RevokeOtherSessions revokes every live session of userID except keep, and returns how many it revoked.
func (a *TheAuth) RevokeOtherSessions(ctx context.Context, userID, keep ULID) (int, error) {
	if a.sx.mgmt == nil {
		return 0, missingCapability("SessionManagementStorage")
	}
	var ferr error
	if a.persist != nil {
		_, ferr = a.persist.Svc.RevokeUser(ctx, userID, keep, persist.ReasonRevoked)
	}
	n, err := a.sx.mgmt.RevokeOtherUserSessions(ctx, userID, keep)
	if err != nil {
		return 0, errors.Join(ferr, fmt.Errorf("theauth: revoke other sessions: %w", err))
	}
	a.EmitAudit(ctx, "session.revoked_others", TargetRef{Type: "user", ID: userID.String()}, map[string]any{"count": n})
	if ferr != nil {
		return n, fmt.Errorf("theauth: end other remembered devices: %w", ferr)
	}
	return n, nil
}

// RevokeSessionsByCredential revokes every live session tied to credentialID, for cutting sessions
// when an upstream credential is revoked. Sessions are also re-checked lazily on use.
func (a *TheAuth) RevokeSessionsByCredential(ctx context.Context, credentialID string) (int, error) {
	if a.sx.mgmt == nil {
		return 0, missingCapability("SessionManagementStorage")
	}
	n, err := a.sx.mgmt.RevokeSessionsByCredential(ctx, credentialID)
	if err != nil {
		return 0, fmt.Errorf("theauth: revoke sessions by credential: %w", err)
	}
	return n, nil
}

// RotateSession issues a fresh token for the same user, UA and IP and revokes the old one. Use it
// after a privilege change. A session bound to a credential, or from a link and not stepped up,
// keeps its CredentialID and expires no later than before; an expired one gets ErrSessionExpired.
func (a *TheAuth) RotateSession(ctx context.Context, old Session) (string, Session, error) {
	user, err := a.storage.UserByID(ctx, old.UserID)
	if err != nil {
		return "", Session{}, fmt.Errorf("theauth: rotate session: load user: %w", err)
	}
	// Rotation replaces a session one for one, so it must not trip the concurrent session cap. The
	// replacement keeps the old record and authentication time.
	rctx := session.WithoutLimits(ctx)
	if len(old.AuthMethods) > 0 {
		rctx = models.WithAuthRecord(rctx, old.AuthTime, old.AuthMethods...)
	}
	// A remembered session keeps its device: the family moves to the replacement instead of a
	// second family starting.
	remembered := false
	if a.persist != nil {
		if _, ferr := a.persist.Svc.BySession(ctx, old.ID); ferr == nil {
			remembered, rctx = true, withoutRemember(rctx)
		}
	}
	opts := session.IssueOptions{UserAgent: old.UserAgent, IP: old.IP}
	if old.CredentialID != "" || linkIssued(&old) {
		opts.CredentialID, opts.TTL = old.CredentialID, old.ExpiresAt.Sub(a.sessionSvc.Now())
		if opts.TTL <= 0 {
			return "", Session{}, fmt.Errorf("theauth: rotate session: %w", ErrSessionExpired)
		}
		rctx = withoutRemember(rctx)
	}
	tok, ns, err := a.sessionSvc.IssueWith(rctx, *user, opts)
	if err != nil {
		return "", Session{}, fmt.Errorf("theauth: rotate session: issue: %w", err)
	}
	if linkIssued(&old) {
		if err := a.markLinkIssued(ctx, &ns); err != nil {
			return "", Session{}, fmt.Errorf("theauth: rotate session: %w", err)
		}
	}
	if remembered {
		if err := a.persist.Svc.Rebind(ctx, old.ID, ns.ID); err != nil {
			_ = a.storage.RevokeSession(ctx, ns.ID)
			return "", Session{}, fmt.Errorf("theauth: rotate session: %w", err)
		}
	}
	if err := a.storage.RevokeSession(ctx, old.ID); err != nil {
		_ = a.storage.RevokeSession(ctx, ns.ID)
		return "", Session{}, fmt.Errorf("theauth: rotate session: revoke old: %w", err)
	}
	return tok, ns, nil
}

// ChangePassword verifies the current password, sets the new one, revokes all sessions and returns
// a fresh token.
func (a *TheAuth) ChangePassword(ctx context.Context, cur Session, currentPassword, newPassword string) (string, error) {
	hash, err := a.storage.UserPasswordHashByID(ctx, cur.UserID)
	if err != nil {
		return "", fmt.Errorf("theauth: change password: load hash: %w", err)
	}
	ok := false
	if hash != "" {
		if ok, _, err = password.VerifyCredential(currentPassword, hash, a.allowLegacyBcrypt); err != nil {
			return "", fmt.Errorf("theauth: change password: verify: %w", err)
		}
	}
	if !ok {
		return "", NewError(CodeInvalidCredentials, "current password is incorrect", nil)
	}
	if len(newPassword) < password.MinPasswordLength {
		return "", NewError(CodeWeakPassword, fmt.Sprintf("password must be at least %d characters", password.MinPasswordLength), nil)
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return "", fmt.Errorf("theauth: change password: hash: %w", err)
	}
	if err := a.storage.SetUserPassword(ctx, cur.UserID, newHash); err != nil {
		return "", fmt.Errorf("theauth: change password: store: %w", err)
	}
	a.passwordChanged(ctx, cur.UserID)
	a.dropPendingAfterPassword(ctx, cur.UserID)
	ferr := a.endFamiliesForUser(ctx, cur.UserID, persist.ReasonPassword)
	if err := a.storage.RevokeUserSessions(ctx, cur.UserID); err != nil {
		return "", errors.Join(ferr, fmt.Errorf("theauth: change password: revoke sessions: %w", err))
	}
	user, err := a.storage.UserByID(ctx, cur.UserID)
	if err != nil {
		return "", errors.Join(ferr, fmt.Errorf("theauth: change password: load user: %w", err))
	}
	if ferr != nil {
		// The password did change, so its events still fire; no replacement session is issued.
		a.EmitAudit(ctx, "password.changed", TargetRef{Type: "user", ID: cur.UserID.String()}, nil)
		a.fireOnPasswordChange(ctx, user)
		return "", fmt.Errorf("theauth: change password: end remembered devices: %w", ferr)
	}
	// The replacement session is not remembered: a password change ends every device.
	tok, _, err := a.issueSession(withoutRemember(models.WithAuthMethods(ctx, AMRPassword)), *user, cur.UserAgent, cur.IP)
	if err != nil {
		return "", fmt.Errorf("theauth: change password: issue session: %w", err)
	}
	a.EmitAudit(ctx, "password.changed", TargetRef{Type: "user", ID: cur.UserID.String()}, nil)
	a.fireOnPasswordChange(ctx, user)
	return tok, nil
}

// StepUp verifies a second proof of identity for the session's user and elevates the session for
// Config.StepUpTTL.
func (a *TheAuth) StepUp(ctx context.Context, sess *Session, in StepUpInput) (time.Time, error) {
	if a.sx.mgmt == nil {
		return time.Time{}, missingCapability("SessionManagementStorage")
	}
	probe, err := a.verifyStepUp(ctx, sess, in)
	if err != nil {
		return time.Time{}, err
	}
	until := time.Now().Add(a.sx.stepUpTTL)
	if err := a.sx.mgmt.SetSessionElevatedUntil(ctx, sess.ID, &until); err != nil {
		return time.Time{}, fmt.Errorf("theauth: step-up: elevate session: %w", err)
	}
	if err := a.recordStepUpMethods(ctx, sess, in.Method, probe); err != nil {
		return time.Time{}, err
	}
	a.EmitAudit(ctx, "session.step_up", TargetRef{Type: "session", ID: sess.ID.String()}, map[string]any{"method": in.Method})
	return until, nil
}

func stepUpAMR(method string, probe []string) []string {
	switch method {
	case StepUpMethodTOTP:
		return []string{AMROTP}
	case StepUpMethodPasskey:
		if len(probe) > 0 {
			return probe
		}
		return nil
	default:
		return []string{AMRPassword}
	}
}

// recordStepUpMethods appends the completed step-up to the session record and bumps AuthTime. "mfa"
// is added only when the session already has a record of an earlier factor; a legacy session with
// no record gets exactly what was proved.
func (a *TheAuth) recordStepUpMethods(ctx context.Context, sess *Session, method string, probe []string) error {
	if _, ok := a.storage.(SessionAuthStorage); !ok {
		return nil
	}
	add := stepUpAMR(method, probe)
	if len(add) == 0 {
		return nil
	}
	if len(sess.AuthMethods) > 0 && !sess.HasMethod(add[0]) {
		add = append(append([]string(nil), add...), AMRMFA)
	}
	if err := a.RecordSessionAuth(ctx, sess, add...); err != nil {
		return fmt.Errorf("theauth: step-up: record methods: %w", err)
	}
	return nil
}

// RecordSessionAuth appends authentication methods (RFC 8176 values) to the session's record and
// advances AuthTime to now, atomically. Use it from a host-owned second factor. It returns
// ErrStorageMissingCapability without SessionAuthStorage.
func (a *TheAuth) RecordSessionAuth(ctx context.Context, sess *Session, methods ...string) error {
	if _, ok := a.storage.(SessionAuthStorage); !ok {
		return missingCapability("SessionAuthStorage")
	}
	got, at, err := a.sessionSvc.Append(ctx, sess.ID, time.Now(), methods...)
	if err != nil {
		return fmt.Errorf("theauth: record session auth: %w", err)
	}
	if got != nil {
		sess.AuthMethods = got
		sess.AuthTime = at
	}
	return nil
}

var errStepUpMethod = NewError(CodeInvalidCredentials, "unsupported or unavailable step-up method", nil)

func (a *TheAuth) verifyStepUp(ctx context.Context, sess *Session, in StepUpInput) ([]string, error) {
	switch in.Method {
	case StepUpMethodPassword:
		hash, err := a.storage.UserPasswordHashByID(ctx, sess.UserID)
		if err != nil {
			return nil, fmt.Errorf("theauth: step-up: load hash: %w", err)
		}
		ok := false
		if hash != "" {
			var newHash string
			if ok, newHash, err = password.VerifyCredential(in.Password, hash, a.allowLegacyBcrypt); err != nil {
				return nil, fmt.Errorf("theauth: step-up: verify password: %w", err)
			}
			if newHash != "" {
				password.UpgradeAndNotify(ctx, a.storage.SetUserPassword, a.onLegacyHash, sess.UserID, newHash)
			}
		}
		if !ok {
			return nil, NewError(CodeInvalidCredentials, "incorrect password", nil)
		}
		return nil, nil
	case StepUpMethodTOTP:
		if a.totpCfg == nil {
			return nil, errStepUpMethod
		}
		return nil, a.totpSvc.CheckCode(ctx, sess.ID, sess.UserID, in.Code)
	case StepUpMethodPasskey:
		if a.webauthnCfg == nil {
			return nil, errStepUpMethod
		}
		_, issued, err := a.webauthnSvc.FinishLogin(session.WithoutLimits(ctx), in.Challenge, bytes.NewReader(in.Assertion), sess.UserAgent, sess.IP)
		if err != nil {
			return nil, err
		}
		if rerr := a.storage.RevokeSession(ctx, issued.ID); rerr != nil {
			slog.Warn("theauth: revoke step-up probe session failed", "session_id", issued.ID.String(), "err", rerr.Error())
		}
		if issued.UserID != sess.UserID {
			return nil, NewError(CodeInvalidCredentials, "passkey belongs to a different user", nil)
		}
		return issued.AuthMethods, nil
	}
	return nil, errStepUpMethod
}

// linkIssued reports a session link's session that has not stepped up since.
func linkIssued(s *Session) bool {
	return s.ElevatedUntil != nil && s.ElevatedUntil.Equal(models.NoInteractiveAuth)
}

// mayChangeCredentials is false for a session bound to an upstream credential, or issued from a
// link and not stepped up since, unless the host opted in.
func (a *TheAuth) mayChangeCredentials(s *Session) bool {
	return a.allowLinkCredentials || s == nil || (s.CredentialID == "" && !linkIssued(s))
}

// requestMayChangeCredentials is mayChangeCredentials for the session RequireAuth attached.
func (a *TheAuth) requestMayChangeCredentials(r *http.Request) bool {
	sess, ok := SessionFromContext(r.Context())
	return !ok || a.mayChangeCredentials(sess)
}

// ownSignInForWrites refuses a delegated session on anything but a read. Mount it after RequireAuth.
func (a *TheAuth) ownSignInForWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !a.requestMayChangeCredentials(r) {
			a.problem(w, r, http.StatusForbidden, "auth.interactive_session_required", "Sign in directly to make this change", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAuthForWrites is RequireAuth followed by ownSignInForWrites.
func (a *TheAuth) requireAuthForWrites() func(http.Handler) http.Handler {
	auth := a.RequireAuth()
	return func(next http.Handler) http.Handler { return auth(a.ownSignInForWrites(next)) }
}

// markLinkIssued persists the linkIssued marker and revokes the session if it cannot.
func (a *TheAuth) markLinkIssued(ctx context.Context, sess *Session) error {
	until := models.NoInteractiveAuth
	if err := a.sx.mgmt.SetSessionElevatedUntil(ctx, sess.ID, &until); err != nil {
		return errors.Join(fmt.Errorf("mark link session: %w", err), a.storage.RevokeSession(ctx, sess.ID))
	}
	sess.ElevatedUntil = &until
	return nil
}

// lastAuthAt is when the session's user last proved identity. Sessions tied to a credential or
// issued from a link never count their creation.
func (a *TheAuth) lastAuthAt(s *Session) time.Time {
	t := s.AuthTime
	if s.CredentialID == "" && !linkIssued(s) && s.CreatedAt.After(t) {
		t = s.CreatedAt
	}
	// The link marker is not a step-up, so it yields no time of its own.
	if s.ElevatedUntil != nil && !linkIssued(s) {
		if e := s.ElevatedUntil.Add(-a.sx.stepUpTTL); e.After(t) {
			t = e
		}
	}
	return t
}

// recentSession reloads the caller's session and requires it to be live, fully authenticated and
// authenticated no longer than maxAge ago.
func (a *TheAuth) recentSession(ctx context.Context, sess Session, maxAge time.Duration) (*Session, error) {
	cur, err := a.storage.SessionByID(ctx, sess.ID)
	if errors.Is(err, ErrStorageNotFound) {
		return nil, ErrSessionExpired
	}
	if err != nil {
		return nil, fmt.Errorf("theauth: load session: %w", err)
	}
	now := a.sessionSvc.Now()
	if cur.UserID != sess.UserID || cur.RevokedAt != nil || !cur.ExpiresAt.After(now) ||
		(cur.AuthLevel != "" && cur.AuthLevel != AuthLevelFull) {
		return nil, ErrSessionExpired
	}
	if now.Sub(a.lastAuthAt(cur)) > maxAge {
		return nil, NewError(CodeReauthRequired, "recent authentication required", nil)
	}
	return cur, nil
}

// RequireRecentAuth rejects with 403 auth.recent_auth_required unless the session logged in or
// stepped up within maxAge.
func (a *TheAuth) RequireRecentAuth(maxAge time.Duration) func(http.Handler) http.Handler {
	auth := a.RequireAuth()
	return func(next http.Handler) http.Handler {
		return auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, _ := SessionFromContext(r.Context())
			if sess == nil || time.Since(a.lastAuthAt(sess)) > maxAge {
				a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+a.pathPrefix+"/step-up", "")
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// WatchSession re-validates sessionToken every interval and cancels the returned context, with the
// reason as cause, once it stops validating. It fails closed on errors. Checks do not count as user
// activity.
func (a *TheAuth) WatchSession(ctx context.Context, sessionToken string, interval time.Duration) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	if interval <= 0 {
		cancel(errors.New("theauth: WatchSession interval must be positive"))
		return ctx, cancel
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, _, err := a.sessionSvc.Check(ctx, sessionToken); err != nil {
					cancel(fmt.Errorf("theauth: session no longer valid: %w", err))
					return
				}
			}
		}
	}()
	return ctx, cancel
}

// WatchSessionMiddleware wraps a streaming handler so the request context is cancelled when the
// caller's session stops validating (see WatchSession).
func (a *TheAuth) WatchSessionMiddleware(interval time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie(a.cookieName)
			if err != nil || c.Value == "" {
				next.ServeHTTP(w, r)
				return
			}
			ctx, cancel := a.WatchSession(r.Context(), c.Value, interval)
			defer cancel(nil)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// MintSessionLinkInput describes a session link to mint.
type MintSessionLinkInput struct {
	UserID ULID
	// CredentialID binds the session to an upstream credential that is re-checked on every use. Empty
	// mints an unbound link.
	CredentialID string
	TTL          time.Duration
	SessionTTL   time.Duration
}

// MintSessionLink mints a single-use token that ConsumeSessionLink exchanges for a session. Only
// its hash is stored.
func (a *TheAuth) MintSessionLink(ctx context.Context, in MintSessionLinkInput) (string, SessionLink, error) {
	if a.sx.linksCfg == nil {
		return "", SessionLink{}, errors.New("theauth: session links are not enabled")
	}
	if _, err := a.storage.UserByID(ctx, in.UserID); err != nil {
		return "", SessionLink{}, fmt.Errorf("theauth: mint session link: load user: %w", err)
	}
	if in.CredentialID != "" {
		if err := a.sx.linksCfg.CredentialChecker.CheckCredential(ctx, in.CredentialID); err != nil {
			return "", SessionLink{}, fmt.Errorf("theauth: mint session link: check credential: %w", err)
		}
	}
	tok, err := crypto.NewToken()
	if err != nil {
		return "", SessionLink{}, fmt.Errorf("theauth: mint session link: token: %w", err)
	}
	ttl := a.sx.linksCfg.TTL
	if in.TTL > 0 {
		ttl = in.TTL
	}
	now := time.Now()
	link := SessionLink{
		ID:           ulid.New(),
		UserID:       in.UserID,
		TokenHash:    crypto.HashToken(tok),
		CredentialID: in.CredentialID,
		SessionTTL:   in.SessionTTL,
		CreatedAt:    now,
		ExpiresAt:    now.Add(ttl),
	}
	if err := a.sx.links.CreateSessionLink(ctx, link); err != nil {
		return "", SessionLink{}, fmt.Errorf("theauth: mint session link: store: %w", err)
	}
	a.EmitAudit(ctx, "session.link.minted", TargetRef{Type: "user", ID: in.UserID.String()}, map[string]any{"credential_bound": in.CredentialID != ""})
	return tok, link, nil
}

// ConsumeSessionLink exchanges a link token for a session token. Every failure returns ErrSessionLinkInvalid.
func (a *TheAuth) ConsumeSessionLink(ctx context.Context, token, userAgent, ip string) (string, Session, error) {
	if a.sx.linksCfg == nil {
		return "", Session{}, ErrSessionLinkInvalid
	}
	link, err := a.sx.links.ConsumeSessionLink(ctx, crypto.HashToken(token), time.Now())
	if errors.Is(err, ErrStorageNotFound) {
		return "", Session{}, ErrSessionLinkInvalid
	}
	if err != nil {
		return "", Session{}, fmt.Errorf("theauth: consume session link: %w", err)
	}
	if link.CredentialID != "" {
		if err := a.sx.linksCfg.CredentialChecker.CheckCredential(ctx, link.CredentialID); err != nil {
			if errors.Is(err, ErrCredentialRevoked) {
				return "", Session{}, ErrSessionLinkInvalid
			}
			return "", Session{}, fmt.Errorf("theauth: consume session link: check credential: %w", err)
		}
	}
	user, err := a.storage.UserByID(ctx, link.UserID)
	if err != nil {
		return "", Session{}, ErrSessionLinkInvalid
	}
	// Session links are not interactive sign-ins, so no auth record or AuthTime is written.
	// Token-minted sessions are never remembered, whatever the caller's context says.
	tok, sess, err := a.sessionSvc.IssueWith(withoutRemember(models.WithAuthRecord(ctx, time.Time{})), *user, session.IssueOptions{
		UserAgent: userAgent, IP: ip, CredentialID: link.CredentialID, TTL: link.SessionTTL,
	})
	if err != nil {
		return "", Session{}, fmt.Errorf("theauth: consume session link: issue session: %w", err)
	}
	if err := a.markLinkIssued(ctx, &sess); err != nil {
		return "", Session{}, fmt.Errorf("theauth: consume session link: %w", err)
	}
	a.EmitAudit(ctx, "session.link.consumed", TargetRef{Type: "session", ID: sess.ID.String()}, nil)
	return tok, sess, nil
}

const sessionBodyLimit = 1 << 16

func (a *TheAuth) mountSessionManagement(r chi.Router, ipLimit func(http.Handler) http.Handler) {
	auth := a.RequireAuth()
	if a.sx.mgmt != nil {
		r.With(auth).Get("/sessions", a.handleSessionList)
		r.With(auth).Delete("/sessions/{id}", a.handleSessionRevokeByID)
		r.With(auth).Post("/sessions/revoke-others", a.handleSessionRevokeOthers)
		r.With(auth, ipLimit).Post("/step-up", a.handleStepUp)
		if a.webauthnCfg != nil {
			r.With(auth, ipLimit).Post("/step-up/passkey/begin", a.handleStepUpPasskeyBegin)
		}
	}
	r.With(auth, ipLimit).Post("/password/change", a.handlePasswordChange)
	a.mountTrustedDevices(r)
	if a.sx.linksCfg != nil {
		r.With(ipLimit).Post("/session-link/consume", a.handleSessionLinkConsume)
	}
}

func (a *TheAuth) setSessionCookie(w http.ResponseWriter, token string) {
	a.cookiePolicy.Set(w, a.cookieName, token, "/", time.Now().Add(a.sessionTTL))
}

func (a *TheAuth) clearSessionCookie(w http.ResponseWriter) {
	a.cookiePolicy.Clear(w, a.cookieName, "/")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeSessionBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, sessionBodyLimit)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "invalid request body")
		return false
	}
	return true
}

func (a *TheAuth) handleSessionList(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	list, err := a.ListSessions(r.Context(), sess.UserID, sess.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": list})
}

func (a *TheAuth) handleSessionRevokeByID(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	id, err := httpx.ParseULIDParam(chi.URLParam(r, "id"))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	if err := a.RevokeOwnedSession(r.Context(), sess.UserID, id); err != nil {
		if errors.Is(err, ErrStorageNotFound) {
			writeJSONError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if id == sess.ID {
		a.clearSessionCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *TheAuth) handleSessionRevokeOthers(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	n, err := a.RevokeOtherSessions(r.Context(), sess.UserID, sess.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"revoked": n})
}

func (a *TheAuth) handleStepUp(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	var body struct {
		Method    string          `json:"method"`
		Password  string          `json:"password"`
		Code      string          `json:"code"`
		Challenge string          `json:"challenge"`
		Assertion json.RawMessage `json:"assertion"`
	}
	if !decodeSessionBody(w, r, &body) {
		return
	}
	until, err := a.StepUp(r.Context(), sess, StepUpInput{
		Method: body.Method, Password: body.Password, Code: body.Code,
		Challenge: body.Challenge, Assertion: body.Assertion,
	})
	if err != nil {
		if errors.Is(err, ErrStorageMissingCapability) {
			writeJSONError(w, http.StatusNotImplemented, "not_implemented", "step-up is not supported by this storage")
			return
		}
		errToHTTP(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"elevatedUntil": until})
}

func (a *TheAuth) handleStepUpPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	assertion, challenge, err := a.webauthnSvc.BeginLogin(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"options": assertion, "challenge": challenge})
}

func (a *TheAuth) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	var body struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if !decodeSessionBody(w, r, &body) {
		return
	}
	tok, err := a.ChangePassword(r.Context(), *sess, body.CurrentPassword, body.NewPassword)
	if err != nil {
		errToHTTP(w, err)
		return
	}
	a.setSessionCookie(w, tok)
	a.clearRememberCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *TheAuth) handleSessionLinkConsume(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if !decodeSessionBody(w, r, &body) {
		return
	}
	if body.Token == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "token required")
		return
	}
	tok, _, err := a.ConsumeSessionLink(r.Context(), body.Token, r.UserAgent(), extractClientIPTrusting(r, a.trustedProxies))
	if err != nil {
		if errors.Is(err, ErrSessionLinkInvalid) {
			writeJSONError(w, http.StatusUnauthorized, "session_link_invalid", "invalid or expired session link")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	a.setSessionCookie(w, tok)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// PersistentSessionsConfig turns on persistent sessions ("keep me signed in"): a sign-in that asks
// for it gets a long-lived remember cookie next to the normal session cookie. When the session
// dies, POST {PathPrefix}/session/refresh trades the remember cookie for a new session and a
// rotated remember cookie. Nil (the default) leaves every existing behaviour unchanged.
//
// Experimental: may change in a minor release. See docs/STABILITY-AND-SECURITY.md.
type PersistentSessionsConfig struct {
	// Secret derives rotated tokens so parallel refreshes get identical cookies. At least 32 bytes,
	// shared by every instance. Required.
	Secret []byte
	// PreviousSecrets are still accepted for tokens rotated before a secret change.
	PreviousSecrets [][]byte
	// IdleTimeout ends a device unused for this long (default 30 days). It must exceed SessionTTL,
	// because only a refresh extends it.
	IdleTimeout time.Duration
	// AbsoluteLifetime ends a device this long after its original sign-in (default 90 days).
	AbsoluteLifetime time.Duration
	// Grace is how long the previous token still returns the same successor (default 30s, at most 5m).
	Grace time.Duration
	// CookieName is the remember cookie (default "theauth_remember").
	CookieName string
	// RefreshRateLimitPerIP is the per-IP per-minute budget of the refresh endpoint (default 60). It
	// is separate from RateLimitPerIP because every open tab may refresh when a session ends.
	RefreshRateLimitPerIP int
	// AllowSAML lets SAML sign-ins be remembered. Off by default: the identity provider owns the
	// lifetime of an SSO session.
	AllowSAML bool
	// Eligible can refuse remember for a session, for example demo, kiosk or SSO accounts.
	Eligible func(ctx context.Context, in RememberEligibility) bool
	// Limits can shorten IdleTimeout and AbsoluteLifetime per user or organization; longer values
	// are ignored. It runs at sign-in and on every refresh.
	Limits func(ctx context.Context, in RememberLimitsInput) RememberLimits
	// Check runs on every refresh after the built-in user checks. An error denies the refresh
	// without revoking anything.
	Check func(ctx context.Context, in RefreshCheckInput) (RefreshDecision, error)
	// OnReuse is called after a reused token revoked its family, for example to notify the user.
	OnReuse func(ctx context.Context, fam SessionFamily)
}

// RememberEligibility describes a session about to be remembered.
type RememberEligibility struct {
	UserID  ULID
	Session Session
	// Method is the sign-in method: password, mfa, passkey, magic_link, oauth, saml, signup or
	// programmatic.
	Method string
}

// RememberLimitsInput identifies whose limits PersistentSessionsConfig.Limits returns.
type RememberLimitsInput struct {
	UserID ULID
	Method string
}

// RememberLimits are per-user limits. Zero keeps the configured value.
type RememberLimits struct {
	IdleTimeout      time.Duration
	AbsoluteLifetime time.Duration
}

// RefreshCheckInput is what the refresh veto hook sees.
type RefreshCheckInput struct {
	User   User
	Family SessionFamily
}

// RefreshDecision is the result of PersistentSessionsConfig.Check.
type RefreshDecision int

const (
	// RefreshAllow lets the refresh proceed.
	RefreshAllow RefreshDecision = iota
	// RefreshDeny refuses this refresh and keeps the device.
	RefreshDeny
	// RefreshRevoke refuses and ends the device and its session.
	RefreshRevoke
)

// SessionFamily is one remembered device sign-in.
type SessionFamily struct {
	ID ULID `json:"id"`
	// SessionID is the session of the current generation; it may have expired.
	SessionID ULID `json:"sessionId"`
	// Live reports whether that session can still authenticate requests.
	Live bool `json:"live"`
	// Persistent is false once remember was turned off for the device.
	Persistent  bool   `json:"persistent"`
	Current     bool   `json:"current"`
	Method      string `json:"method"`
	Label       string `json:"label,omitempty"`
	DeviceLabel string `json:"deviceLabel"`
	UserAgent   string `json:"userAgent"`
	IP          string `json:"-"`
	IPPrefix    string `json:"ipPrefix,omitempty"`
	// SignedInAt is the original sign-in; refreshes never move it.
	SignedInAt       time.Time `json:"signedInAt"`
	LastUsedAt       time.Time `json:"lastUsedAt"`
	IdleDeadline     time.Time `json:"idleDeadline"`
	AbsoluteDeadline time.Time `json:"absoluteDeadline"`
}

// RefreshInput is a refresh request.
type RefreshInput struct {
	RememberToken string
	// SessionToken is the current session cookie, if any. A live session of the same device makes
	// the refresh a no-op.
	SessionToken string
	UserAgent    string
	IP           string
}

// RefreshResult is a successful refresh. When Rotated is false the caller already holds a live
// session and keeps its cookies; the token fields are empty.
type RefreshResult struct {
	Rotated           bool
	SessionToken      string
	Session           Session
	RememberToken     string
	RememberExpiresAt time.Time
	Family            SessionFamily
}

// Error codes of persistent sessions. They appear only when Config.PersistentSessions is set.
const (
	CodeSessionExpired     = persist.CodeSessionExpired
	CodeRememberInvalid    = persist.CodeRememberInvalid
	CodeRememberExpired    = persist.CodeRememberExpired
	CodeRememberReused     = persist.CodeRememberReused
	CodeRefreshDenied      = persist.CodeRefreshDenied
	CodeRefreshUnavailable = persist.CodeRefreshUnavailable
)

// Refresh errors. Match them with errors.Is.
var (
	ErrRememberInvalid            = persist.ErrInvalid
	ErrRememberExpired            = persist.ErrExpired
	ErrRememberReused             = persist.ErrReused
	ErrRefreshDenied              = persist.ErrDenied
	ErrRefreshUnavailable         = persist.ErrUnavailable
	ErrPersistentSessionsDisabled = errors.New("theauth: persistent sessions are not enabled")
)

// setupPersistentSessions validates Config.PersistentSessions and installs the session hooks.
func (a *TheAuth) setupPersistentSessions(cfg *Config) error {
	if cfg.PersistentSessions == nil {
		return nil
	}
	c := *cfg.PersistentSessions
	store, ok := cfg.storageRaw.(PersistentSessionStorage)
	if !ok {
		return missingCapability("PersistentSessionStorage (required by Config.PersistentSessions)")
	}
	s := persist.Settings{
		Secret: c.Secret, PreviousSecrets: c.PreviousSecrets, IdleTimeout: c.IdleTimeout, AbsoluteLifetime: c.AbsoluteLifetime,
		Grace: c.Grace, CookieName: c.CookieName, RefreshRateLimitPerIP: c.RefreshRateLimitPerIP, AllowSAML: c.AllowSAML,
	}
	if fn := c.Eligible; fn != nil {
		s.Eligible = func(ctx context.Context, sess Session, method string) bool {
			return fn(ctx, RememberEligibility{UserID: sess.UserID, Session: sess, Method: method})
		}
	}
	if fn := c.Limits; fn != nil {
		s.Limits = func(ctx context.Context, userID ULID, method string) (time.Duration, time.Duration) {
			l := fn(ctx, RememberLimitsInput{UserID: userID, Method: method})
			return l.IdleTimeout, l.AbsoluteLifetime
		}
	}
	if fn := c.Check; fn != nil {
		s.Check = func(ctx context.Context, u *models.User, f models.SessionFamily) (persist.Decision, error) {
			d, err := fn(ctx, RefreshCheckInput{User: *u, Family: familyView(f)})
			return persist.Decision(d), err
		}
	}
	if fn := c.OnReuse; fn != nil {
		s.OnReuse = func(ctx context.Context, f models.SessionFamily) { fn(ctx, familyView(f)) }
	}
	web, err := persist.NewWeb(s, persist.Env{
		SessionTTL: a.sessionTTL, SessionIdle: a.sx.idle, SessionCookie: a.cookieName,
		OAuthStateCookie: oauthhandlers.StateCookieName, PasskeyCookie: webauthnhandlers.ChallengeCookieName,
		CookiePolicy: a.cookiePolicy, PathPrefix: a.pathPrefix,
		Account: a.refreshAccountCheck, Cap: a.refreshCap,
	}, store, a.storage, persistHost{a})
	if err != nil {
		return err
	}
	a.persist = web
	a.sessionSvc.SetHooks(web.OnIssue, web.Svc.SessionUsed)
	return nil
}

// persistHost is the unexported adapter internal/persist reaches the root through.
type persistHost struct{ a *TheAuth }

func (h persistHost) EmitAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	h.a.EmitAudit(ctx, action, target, md)
}
func (h persistHost) Now() time.Time                   { return h.a.sessionSvc.Now() }
func (h persistHost) NormalizeEmail(raw string) string { return h.a.normalizeEmail(raw) }
func (h persistHost) UserByID(ctx context.Context, id ULID) (*User, error) {
	return h.a.storage.UserByID(ctx, id)
}
func (h persistHost) SessionByID(ctx context.Context, id ULID) (*Session, error) {
	return h.a.storage.SessionByID(ctx, id)
}
func (h persistHost) RevokeSession(ctx context.Context, id ULID) error {
	return h.a.storage.RevokeSession(ctx, id)
}
func (h persistHost) CheckSession(ctx context.Context, token string) (*Session, error) {
	sess, _, err := h.a.sessionSvc.Check(ctx, token)
	return sess, err
}
func (h persistHost) ValidateSession(ctx context.Context, token string) (*Session, *User, error) {
	return h.a.validateSession(ctx, token)
}
func (h persistHost) SessionIdle() time.Duration           { return h.a.sx.idle }
func (h persistHost) SessionTTL() time.Duration            { return h.a.sessionTTL }
func (h persistHost) CookiePolicy() httpsec.CookiePolicy   { return h.a.cookiePolicy }
func (h persistHost) SessionCookie() string                { return h.a.cookieName }
func (h persistHost) PathPrefix() string                   { return h.a.pathPrefix }
func (h persistHost) ClientIP(r *http.Request) string      { return h.a.clientIPOf(r) }
func (h persistHost) SecureCookie() bool                   { return h.a.secureCookie }
func (h persistHost) TransportSecure(r *http.Request) bool { return h.a.transportSecure(r) }
func (h persistHost) StrictOriginAllowed(r *http.Request) bool {
	return httpsec.StrictOriginAllowed(r, h.a.baseURL, h.a.trustedOrigins)
}
func (h persistHost) ClearSessionCookie(w http.ResponseWriter) { h.a.clearSessionCookie(w) }
func (h persistHost) RateLimitByIP(n int) func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(n)
}
func (h persistHost) RequireAuth() func(http.Handler) http.Handler { return h.a.RequireAuth() }
func (h persistHost) SessionFromContext(ctx context.Context) (*Session, bool) {
	return SessionFromContext(ctx)
}
func (h persistHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}
func (h persistHost) DecodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeSessionBody(w, r, dst)
}
func (h persistHost) FamilyViews(list []persist.FamilyState) any { return familyViews(list) }

func familyViews(list []persist.FamilyState) []SessionFamily {
	out := make([]SessionFamily, 0, len(list))
	for _, st := range list {
		v := familyView(st.Family)
		v.Live, v.Current = st.Live, st.Current
		out = append(out, v)
	}
	return out
}

// refreshAccountCheck maps the account gate: disabled or must-change accounts end the device,
// anything else is a transient failure that denies without revoking.
func (a *TheAuth) refreshAccountCheck(ctx context.Context, userID ULID) (bool, error) {
	err := a.sessionSvc.CheckAccount(ctx, userID)
	if err == nil {
		return false, nil
	}
	var te *TheAuthError
	if errors.As(err, &te) && (te.Code == CodeAccountDisabled || te.Code == CodePasswordChangeRequired) {
		return true, err
	}
	return false, err
}

// familyFirstRevoker ends a session's remembered device before the session, for revocations made
// through the session service such as cap eviction.
type familyFirstRevoker struct{ a *TheAuth }

func (r familyFirstRevoker) RevokeSession(ctx context.Context, id ULID) error {
	ferr := r.a.endFamilyForSession(ctx, id, persist.ReasonRevoked)
	return errors.Join(ferr, r.a.storage.RevokeSession(ctx, id))
}

// refreshCap runs the concurrent session cap for a session a refresh is about to mint. The session
// it replaces does not count.
func (a *TheAuth) refreshCap(ctx context.Context, userID, replacing ULID) (bool, error) {
	err := a.sessionSvc.EnforceCap(ctx, userID, replacing)
	if err == nil {
		return false, nil
	}
	var te *TheAuthError
	return errors.As(err, &te) && te.Code == CodeSessionLimit, err
}

func familyView(f models.SessionFamily) SessionFamily {
	return SessionFamily{
		ID: f.ID, SessionID: f.SessionID, Persistent: f.ForgottenAt == nil, Method: f.Method,
		Label: f.Label, DeviceLabel: session.DeviceLabel(f.UserAgent), UserAgent: f.UserAgent,
		IP: f.IP, IPPrefix: session.IPPrefix(f.IP), SignedInAt: f.CreatedAt, LastUsedAt: f.LastUsedAt,
		IdleDeadline: persist.IdleDeadline(f), AbsoluteDeadline: f.ExpiresAt,
	}
}

// WithRemember marks ctx so the next full session issued under it is remembered (or not). Use it
// around a custom sign-in, then read the token with RememberFromContext.
func WithRemember(ctx context.Context, remember bool) context.Context {
	return persist.WithRemember(ctx, remember)
}

// RememberFromContext returns the remember token minted under a WithRemember context, if any.
// Send it with SetRememberCookie.
func RememberFromContext(ctx context.Context) (token string, expires time.Time, ok bool) {
	return persist.RememberFromContext(ctx)
}

// WithRememberMethod is WithRemember that also records the sign-in method shown in the device
// list, for custom flows such as an email code.
func WithRememberMethod(ctx context.Context, remember bool, method string) context.Context {
	return persist.WithRememberMethod(ctx, remember, method)
}

func withoutRemember(ctx context.Context) context.Context { return persist.WithoutRemember(ctx) }

func (a *TheAuth) persistErr() error {
	if a.persist == nil {
		return ErrPersistentSessionsDisabled
	}
	return nil
}

// RefreshSession trades a remember token for a session. It rechecks the user and the Check hook,
// rotates the token and detects reuse. Prefer the POST {PathPrefix}/session/refresh route or
// RefreshFromRequest, which also set the cookies.
func (a *TheAuth) RefreshSession(ctx context.Context, in RefreshInput) (RefreshResult, error) {
	if err := a.persistErr(); err != nil {
		return RefreshResult{}, err
	}
	res, err := a.persist.Refresh(ctx, persist.RefreshInput{
		RememberToken: in.RememberToken, SessionToken: in.SessionToken, UserAgent: in.UserAgent, IP: in.IP,
	})
	if err != nil {
		return RefreshResult{}, err
	}
	out := RefreshResult{
		Rotated: res.Rotated, SessionToken: res.SessionToken, Session: res.Session, RememberToken: res.RememberToken,
		RememberExpiresAt: res.RememberExpiresAt, Family: familyView(res.Family),
	}
	out.Family.Live, out.Family.Current = res.Live, res.Current
	return out, nil
}

// SetPersistentSessionLimits changes the default idle timeout and absolute lifetime at runtime.
// Existing devices keep shorter limits they already have.
func (a *TheAuth) SetPersistentSessionLimits(idle, absolute time.Duration) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.SetLimits(idle, absolute)
}

// ListSessionFamilies returns the user's remembered devices, newest first, including dormant ones
// whose session has ended. currentSessionID marks the caller's own device.
func (a *TheAuth) ListSessionFamilies(ctx context.Context, userID, currentSessionID ULID) ([]SessionFamily, error) {
	if err := a.persistErr(); err != nil {
		return nil, err
	}
	list, err := a.persist.List(ctx, userID, currentSessionID)
	if err != nil {
		return nil, err
	}
	return familyViews(list), nil
}

// RenameSessionFamily sets the label of one of the user's devices. Another user's id returns
// ErrStorageNotFound.
func (a *TheAuth) RenameSessionFamily(ctx context.Context, userID, familyID ULID, label string) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.Rename(ctx, userID, familyID, label)
}

// RevokeSessionFamily ends one of the user's devices and its session. Another user's id returns
// ErrStorageNotFound.
func (a *TheAuth) RevokeSessionFamily(ctx context.Context, userID, familyID ULID) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.Revoke(ctx, userID, familyID)
}

// RevokeOtherSessionFamilies ends every device of the user except the one holding keepSessionID.
func (a *TheAuth) RevokeOtherSessionFamilies(ctx context.Context, userID, keepSessionID ULID) (int, error) {
	if err := a.persistErr(); err != nil {
		return 0, err
	}
	return a.persist.Svc.RevokeUser(ctx, userID, keepSessionID, persist.ReasonRevoked)
}

// ForgetSessionFamily turns remember off for one device: its current session keeps working until
// it ends, then the device must sign in again.
func (a *TheAuth) ForgetSessionFamily(ctx context.Context, userID, familyID ULID) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.Svc.Forget(ctx, userID, familyID)
}

// RevokeSessionFamilyBySession ends the device whose current session is sessionID, if any.
func (a *TheAuth) RevokeSessionFamilyBySession(ctx context.Context, sessionID ULID) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.Svc.RevokeBySession(ctx, sessionID, persist.ReasonRevoked)
}

// endFamiliesForUser is the cascade used by every user-wide revocation. It is a no-op when the
// feature is off.
func (a *TheAuth) endFamiliesForUser(ctx context.Context, userID ULID, reason string) error {
	return a.persist.EndUser(ctx, userID, reason)
}

func (a *TheAuth) endFamilyForSession(ctx context.Context, sessionID ULID, reason string) error {
	return a.persist.EndSession(ctx, sessionID, reason)
}

// persistFromAudit ends remembered devices after revocations reported through EmitAudit.
func (a *TheAuth) persistFromAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	a.persist.FromAudit(ctx, action, target, md)
}

// requestRememberToken returns the remember cookie of r, if any.
func (a *TheAuth) requestRememberToken(r *http.Request) string { return a.persist.RequestToken(r) }

// SetRememberCookie writes the remember cookie for a token from RememberFromContext or
// RefreshSession. It is a no-op when persistent sessions are off.
func (a *TheAuth) SetRememberCookie(w http.ResponseWriter, token string, expires time.Time) {
	a.persist.SetCookie(w, token, expires)
}

func (a *TheAuth) clearRememberCookie(w http.ResponseWriter) { a.persist.ClearCookie(w) }

// mountRemembered mounts sign-in routes, wrapped by the remember layer only when the feature is on
// so a disabled install keeps its exact routing.
func (a *TheAuth) mountRemembered(r chi.Router, method string, mount func(chi.Router)) {
	a.persist.MountRemembered(r, method, mount)
}

func (a *TheAuth) mountPersistentSessions(r chi.Router) { a.persist.Mount(r) }

// transportSecure reports whether r itself arrived over https (directly or via a trusted proxy).
func (a *TheAuth) transportSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return len(a.trustedProxies) > 0 && ratelimit.RemoteIsTrusted(ratelimit.RemoteAddrHost(r), a.trustedProxies) &&
		strings.EqualFold(strings.TrimSpace(firstToken(r.Header.Get("X-Forwarded-Proto"))), "https")
}

// RefreshFromRequest is the server-side refresh for a page gate: it returns the request's live
// session, or refreshes it from the remember cookie and writes the new cookies to w. Unsafe methods
// must pass the strict origin check. It never runs from API middleware on its own.
func (a *TheAuth) RefreshFromRequest(w http.ResponseWriter, r *http.Request) (*Session, *User, error) {
	if err := a.persistErr(); err != nil {
		return nil, nil, err
	}
	return a.persist.FromRequest(w, r)
}

// logoutRemember ends the device named by the remember cookie before RequireAuth runs, so logout
// works after the session died. With no live session it answers 204 itself.
func (a *TheAuth) logoutRemember(next http.Handler) http.Handler { return a.persist.Logout(next) }
