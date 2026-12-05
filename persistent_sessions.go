package theauth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	oauthhandlers "github.com/glincker/theauth-go/v2/internal/oauth/handlers"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/session"
	webauthnhandlers "github.com/glincker/theauth-go/v2/internal/webauthn/handlers"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
)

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
	CodeSessionExpired     = "session_expired"
	CodeRememberInvalid    = "remember_invalid"
	CodeRememberExpired    = "remember_expired"
	CodeRememberReused     = "remember_reused"
	CodeRefreshDenied      = "refresh_denied"
	CodeRefreshUnavailable = "refresh_unavailable"
)

// Refresh errors. Match them with errors.Is.
var (
	ErrRememberInvalid             = persist.ErrInvalid
	ErrRememberExpired             = persist.ErrExpired
	ErrRememberReused              = persist.ErrReused
	ErrRefreshDenied               = persist.ErrDenied
	ErrRefreshUnavailable          = persist.ErrUnavailable
	ErrPersistentSessionsDisabled  = errors.New("theauth: persistent sessions are not enabled")
	errPersistentSecretTooShort    = errors.New("theauth: PersistentSessions.Secret must be at least 32 bytes")
	errSessionFamilyLabel          = errors.New("theauth: session family label must be at most 100 bytes")
	errPersistentLimitsNotPositive = errors.New("theauth: PersistentSessions idle timeout and absolute lifetime must be positive")
	errPersistentIdleTooShort      = errors.New("theauth: PersistentSessions idle timeout must be longer than SessionTTL")
)

const (
	defaultRememberIdle     = 30 * 24 * time.Hour
	defaultRememberAbsolute = 90 * 24 * time.Hour
	defaultRememberGrace    = 30 * time.Second
	maxRememberGrace        = 5 * time.Minute
	defaultRememberCookie   = "theauth_remember"
	rememberIntentTTL       = 10 * time.Minute
	defaultRefreshRateLimit = 60
)

type persistExt struct {
	svc    *persist.Service
	cfg    PersistentSessionsConfig
	cookie string
	intent string
}

func applyPersistentDefaults(c *PersistentSessionsConfig) {
	if c.IdleTimeout == 0 {
		c.IdleTimeout = defaultRememberIdle
	}
	if c.AbsoluteLifetime == 0 {
		c.AbsoluteLifetime = defaultRememberAbsolute
	}
	if c.Grace == 0 {
		c.Grace = defaultRememberGrace
	}
	if c.CookieName == "" {
		c.CookieName = defaultRememberCookie
	}
}

// setupPersistentSessions validates Config.PersistentSessions and installs the session hooks.
func (a *TheAuth) setupPersistentSessions(cfg *Config) error {
	if cfg.PersistentSessions == nil {
		return nil
	}
	c := *cfg.PersistentSessions
	applyPersistentDefaults(&c)
	store, ok := cfg.storageRaw.(PersistentSessionStorage)
	if !ok {
		return missingCapability("PersistentSessionStorage (required by Config.PersistentSessions)")
	}
	if len(c.Secret) < 32 {
		return errPersistentSecretTooShort
	}
	for _, s := range c.PreviousSecrets {
		if len(s) < 32 {
			return errPersistentSecretTooShort
		}
	}
	if c.IdleTimeout < 0 || c.AbsoluteLifetime < 0 {
		return errPersistentLimitsNotPositive
	}
	if c.IdleTimeout <= a.sessionTTL {
		return errPersistentIdleTooShort
	}
	if c.Grace < 0 || c.Grace > maxRememberGrace {
		return fmt.Errorf("theauth: PersistentSessions.Grace must be between 0 and %s", maxRememberGrace)
	}
	if c.CookieName == a.cookieName {
		return errors.New("theauth: PersistentSessions.CookieName must differ from the session cookie name")
	}
	if err := a.cookiePolicy.Validate(c.CookieName, "/"); err != nil {
		return fmt.Errorf("theauth: PersistentSessions.CookieName: %w", err)
	}
	pcfg := persist.Config{
		Secret: c.Secret, Previous: c.PreviousSecrets,
		Idle: c.IdleTimeout, Absolute: c.AbsoluteLifetime, Grace: c.Grace,
		SessionTTL: a.sessionTTL, SessionIdle: a.sx.idle,
		Account: a.refreshAccountCheck,
		Cap:     a.refreshCap,
		Audit:   a.persistAudit,
	}
	if c.Limits != nil {
		pcfg.Limits = func(ctx context.Context, userID ULID, method string) (time.Duration, time.Duration) {
			l := c.Limits(ctx, RememberLimitsInput{UserID: userID, Method: method})
			return l.IdleTimeout, l.AbsoluteLifetime
		}
	}
	if c.Check != nil {
		pcfg.Check = func(ctx context.Context, u *models.User, f models.SessionFamily) (persist.Decision, error) {
			d, err := c.Check(ctx, RefreshCheckInput{User: *u, Family: familyView(f)})
			return persist.Decision(d), err
		}
	}
	if c.OnReuse != nil {
		pcfg.OnReuse = func(ctx context.Context, f models.SessionFamily) { c.OnReuse(ctx, familyView(f)) }
	}
	a.persist = &persistExt{
		svc: persist.New(store, a.storage, pcfg), cfg: c,
		cookie: c.CookieName, intent: intentCookieName(c.CookieName),
	}
	if err := a.cookiePolicy.Validate(a.persist.intent, a.intentPath()); err != nil {
		return fmt.Errorf("theauth: PersistentSessions.CookieName: intent cookie: %w", err)
	}
	a.sessionSvc.SetHooks(a.rememberOnIssue, a.persist.svc.SessionUsed)
	return nil
}

// intentCookieName derives the intent cookie, which is scoped to the auth path and so cannot carry
// the __Host- prefix of a remember cookie.
func intentCookieName(remember string) string {
	if rest, ok := strings.CutPrefix(remember, httpsec.HostPrefix); ok {
		return httpsec.SecurePrefix + rest + "_intent"
	}
	return remember + "_intent"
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

func (a *TheAuth) persistAudit(ctx context.Context, action string, f models.SessionFamily, md map[string]any) {
	if md == nil {
		md = map[string]any{}
	}
	md["user_id"] = f.UserID.String()
	md["session_id"] = f.SessionID.String()
	a.EmitAudit(ctx, action, TargetRef{Type: "session_family", ID: f.ID.String()}, md)
}

func familyView(f models.SessionFamily) SessionFamily {
	return SessionFamily{
		ID: f.ID, SessionID: f.SessionID, Persistent: f.ForgottenAt == nil, Method: f.Method,
		Label: f.Label, DeviceLabel: session.DeviceLabel(f.UserAgent), UserAgent: f.UserAgent,
		IP: f.IP, IPPrefix: session.IPPrefix(f.IP), SignedInAt: f.CreatedAt, LastUsedAt: f.LastUsedAt,
		IdleDeadline: persist.IdleDeadline(f), AbsoluteDeadline: f.ExpiresAt,
	}
}

// rememberHolder carries the remember choice of one sign-in through the context and receives the
// remember token when the session is issued.
type rememberHolder struct {
	mu sync.Mutex
	// issued is set when any full session was issued under this holder.
	issued  bool
	want    bool
	method  string
	token   string
	expires time.Time
	// emailDigest limits a magic link intent to the address that asked for it.
	emailDigest string
}

type rememberKey struct{}

// WithRemember marks ctx so the next full session issued under it is remembered (or not). Use it
// around a custom sign-in, then read the token with RememberFromContext.
func WithRemember(ctx context.Context, remember bool) context.Context {
	if h, ok := ctx.Value(rememberKey{}).(*rememberHolder); ok && h != nil {
		h.mu.Lock()
		h.want, h.emailDigest = remember, ""
		h.mu.Unlock()
		return ctx
	}
	return context.WithValue(ctx, rememberKey{}, &rememberHolder{want: remember})
}

// RememberFromContext returns the remember token minted under a WithRemember context, if any.
// Send it with SetRememberCookie.
func RememberFromContext(ctx context.Context) (token string, expires time.Time, ok bool) {
	h, _ := ctx.Value(rememberKey{}).(*rememberHolder)
	if h == nil {
		return "", time.Time{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.token, h.expires, h.token != ""
}

// WithRememberMethod is WithRemember that also records the sign-in method shown in the device
// list, for custom flows such as an email code.
func WithRememberMethod(ctx context.Context, remember bool, method string) context.Context {
	ctx = WithRemember(ctx, remember)
	h, _ := ctx.Value(rememberKey{}).(*rememberHolder)
	h.mu.Lock()
	h.method = method
	h.mu.Unlock()
	return ctx
}

func withoutRemember(ctx context.Context) context.Context {
	return context.WithValue(ctx, rememberKey{}, (*rememberHolder)(nil))
}

// rememberOnIssue starts a family for a full session issued under a remembering context.
func (a *TheAuth) rememberOnIssue(ctx context.Context, sess models.Session) {
	h, _ := ctx.Value(rememberKey{}).(*rememberHolder)
	if h == nil || a.persist == nil {
		return
	}
	h.mu.Lock()
	h.issued = true
	want, method, digest := h.want, h.method, h.emailDigest
	h.mu.Unlock()
	if !want || sess.CredentialID != "" || (digest != "" && !a.intentEmailMatches(ctx, sess, digest)) {
		return
	}
	if method == "" {
		method = methodFromAMR(sess.AuthMethods)
	}
	if method == "saml" && !a.persist.cfg.AllowSAML {
		return
	}
	if fn := a.persist.cfg.Eligible; fn != nil && !fn(ctx, RememberEligibility{UserID: sess.UserID, Session: sess, Method: method}) {
		return
	}
	tok, fam, err := a.persist.svc.Create(ctx, sess, method)
	if err != nil {
		// The sign-in already succeeded; it continues without remember.
		slog.Warn("theauth: remember this sign-in failed", "user_id", sess.UserID.String(), "err", err.Error())
		return
	}
	h.mu.Lock()
	h.token, h.expires = tok, persist.RememberExpiry(fam)
	h.mu.Unlock()
}

func methodFromAMR(amr []string) string {
	has := func(v string) bool {
		for _, m := range amr {
			if m == v {
				return true
			}
		}
		return false
	}
	switch {
	case has(AMRMFA) || has(AMROTP):
		return "mfa"
	case has("hwk") || has("swk") || has("user"):
		return "passkey"
	case has(AMRPassword):
		return "password"
	}
	return "programmatic"
}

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
	// A live session in the same request wins: refreshing would replace it, and a remember token
	// of another user (an earlier sign-in on this browser) must never switch accounts.
	if in.SessionToken != "" {
		if sess, _, err := a.sessionSvc.Check(ctx, in.SessionToken); err == nil && (sess.AuthLevel == "" || sess.AuthLevel == AuthLevelFull) {
			fam, err := a.persist.svc.Verify(ctx, in.RememberToken)
			if err != nil {
				return RefreshResult{}, err
			}
			// A dead device is reported as invalid even beside a live session, so its cookie goes.
			if fam.UserID != sess.UserID || !a.persist.svc.Usable(*fam) {
				return RefreshResult{}, ErrRememberInvalid
			}
			if fam.SessionID != sess.ID {
				return RefreshResult{Session: *sess, Family: familyView(*fam)}, nil
			}
		}
	}
	res, err := a.persist.svc.Refresh(ctx, persist.RefreshInput{
		RememberToken: in.RememberToken, SessionToken: in.SessionToken, UserAgent: in.UserAgent, IP: in.IP,
	})
	if err != nil {
		return RefreshResult{}, err
	}
	out := RefreshResult{Rotated: res.Rotated, Session: res.Session, Family: familyView(res.Family), RememberExpiresAt: res.RememberExpiry}
	out.Family.Live, out.Family.Current = true, true
	if res.Rotated {
		out.SessionToken, out.RememberToken = res.SessionToken, res.RememberToken
	}
	return out, nil
}

// SetPersistentSessionLimits changes the default idle timeout and absolute lifetime at runtime.
// Existing devices keep shorter limits they already have.
func (a *TheAuth) SetPersistentSessionLimits(idle, absolute time.Duration) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	if idle <= 0 || absolute <= 0 {
		return errPersistentLimitsNotPositive
	}
	if idle <= a.sessionTTL {
		return errPersistentIdleTooShort
	}
	a.persist.svc.SetLimits(idle, absolute)
	return nil
}

// ListSessionFamilies returns the user's remembered devices, newest first, including dormant ones
// whose session has ended. currentSessionID marks the caller's own device.
func (a *TheAuth) ListSessionFamilies(ctx context.Context, userID, currentSessionID ULID) ([]SessionFamily, error) {
	if err := a.persistErr(); err != nil {
		return nil, err
	}
	rows, err := a.persist.svc.List(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("theauth: list session families: %w", err)
	}
	now := a.sessionSvc.Now()
	out := make([]SessionFamily, 0, len(rows))
	for _, f := range rows {
		v := familyView(f)
		if s, err := a.storage.SessionByID(ctx, f.SessionID); err == nil && s.RevokedAt == nil && !s.Expired(now) {
			v.Live = a.sx.idle <= 0 || now.Sub(s.LastSeenAt) < a.sx.idle
		}
		if f.ForgottenAt != nil && !v.Live {
			continue
		}
		v.Current = f.SessionID == currentSessionID
		out = append(out, v)
	}
	return out, nil
}

// RenameSessionFamily sets the label of one of the user's devices. Another user's id returns
// ErrStorageNotFound.
func (a *TheAuth) RenameSessionFamily(ctx context.Context, userID, familyID ULID, label string) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	if len(label) > 100 {
		return errSessionFamilyLabel
	}
	return a.persist.svc.Rename(ctx, userID, familyID, label)
}

// RevokeSessionFamily ends one of the user's devices and its session. Another user's id returns
// ErrStorageNotFound.
func (a *TheAuth) RevokeSessionFamily(ctx context.Context, userID, familyID ULID) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	if _, err := a.persist.svc.Owned(ctx, userID, familyID); err != nil {
		return err
	}
	return a.persist.svc.RevokeFamily(ctx, familyID, persist.ReasonRevoked)
}

// RevokeOtherSessionFamilies ends every device of the user except the one holding keepSessionID.
func (a *TheAuth) RevokeOtherSessionFamilies(ctx context.Context, userID, keepSessionID ULID) (int, error) {
	if err := a.persistErr(); err != nil {
		return 0, err
	}
	return a.persist.svc.RevokeUser(ctx, userID, keepSessionID, persist.ReasonRevoked)
}

// ForgetSessionFamily turns remember off for one device: its current session keeps working until
// it ends, then the device must sign in again.
func (a *TheAuth) ForgetSessionFamily(ctx context.Context, userID, familyID ULID) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.svc.Forget(ctx, userID, familyID)
}

// RevokeSessionFamilyBySession ends the device whose current session is sessionID, if any.
func (a *TheAuth) RevokeSessionFamilyBySession(ctx context.Context, sessionID ULID) error {
	if err := a.persistErr(); err != nil {
		return err
	}
	return a.persist.svc.RevokeBySession(ctx, sessionID, persist.ReasonRevoked)
}

// endFamiliesForUser is the cascade used by every user-wide revocation. It is a no-op when the
// feature is off.
func (a *TheAuth) endFamiliesForUser(ctx context.Context, userID ULID, reason string) error {
	if a.persist == nil {
		return nil
	}
	_, err := a.persist.svc.RevokeUser(ctx, userID, ULID{}, reason)
	return err
}

func (a *TheAuth) endFamilyForSession(ctx context.Context, sessionID ULID, reason string) error {
	if a.persist == nil {
		return nil
	}
	return a.persist.svc.RevokeBySession(ctx, sessionID, reason)
}

// persistFromAudit catches revocations made inside internal packages, which report them through
// EmitAudit: user-wide events end every device, session events end that session's device.
func (a *TheAuth) persistFromAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	if a.persist == nil {
		return
	}
	id, err := oklogulid.ParseStrict(target.ID)
	if err != nil {
		return
	}
	var cerr error
	switch {
	case target.Type == "user" && userWideRevocation[action]:
		cerr = a.endFamiliesForUser(ctx, id, action)
	case target.Type == "user" && action == "account.merged" && md["merged_into"] != nil:
		// The merged away account keeps no devices.
		cerr = a.endFamiliesForUser(ctx, id, action)
	case target.Type == "user" && sessionScopedRevocation[action]:
		cerr = a.persist.svc.Reconcile(ctx, id)
	case target.Type == "session" && (action == "session.revoked" || action == "user.logout"):
		cerr = a.endFamilyForSession(ctx, id, persist.ReasonRevoked)
	}
	if cerr != nil {
		slog.Error("theauth: end remembered devices failed", "action", action, "err", cerr.Error())
	}
}

var userWideRevocation = map[string]bool{
	"session.revoked": true, "password.changed": true, "password.reset.completed": true,
	"password.admin_reset": true, "password.change_required": true, "account.disabled": true,
	"account.deleted": true, "totp.disabled": true, "scim.user.deactivated": true,
}

// sessionScopedRevocation lists events after which only some of the user's sessions were revoked;
// the devices behind exactly those sessions end.
var sessionScopedRevocation = map[string]bool{"scim.user.org_deactivated": true, "account.merged": true}

// requestRememberToken returns the remember cookie of r, if any.
func (a *TheAuth) requestRememberToken(r *http.Request) string {
	if a.persist == nil {
		return ""
	}
	c, err := r.Cookie(a.persist.cookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// Flow kinds an intent cookie can be bound to.
const (
	flowOAuth     = "oauth"
	flowPasskey   = "passkey"
	flowMFA       = "mfa"
	flowMagicLink = "magic_link"
)

// rememberStage places a sign-in route in its flow. start routes begin a flow and drop any earlier
// intent; cont routes may pick up the intent of their own flow. Other routes do neither.
func rememberStage(method, path string) (kind string, start, cont bool) {
	has := func(s string) bool { return strings.HasSuffix(path, s) }
	switch method {
	case "password":
		return flowMFA, has("/signin") || has("/signup"), false
	case "magic_link":
		return flowMagicLink, !has("/verify"), has("/verify")
	case "oauth":
		return flowOAuth, has("/start"), has("/callback")
	case "passkey":
		return flowPasskey, has("/login/begin"), has("/login/finish")
	case "mfa":
		return flowMFA, false, has("/totp/verify") || has("/totp/recovery")
	case "saml":
		// The ACS post is cross-site and never carries the intent, so SAML sets none.
		return "", has("/login"), false
	}
	return "", false, false
}

// flowCookie names the cookie that ties the later steps of a flow to the browser's first one.
func (a *TheAuth) flowCookie(kind string) string {
	switch kind {
	case flowOAuth:
		return oauthhandlers.StateCookieName
	case flowPasskey:
		return webauthnhandlers.ChallengeCookieName
	case flowMFA:
		return a.cookieName
	}
	return ""
}

// startBinding is the value the flow that w just started is tied to, or "" when none exists.
func (a *TheAuth) startBinding(kind, email string, h http.Header) string {
	if kind == flowMagicLink {
		return email
	}
	name := a.flowCookie(kind)
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if name != "" && c.Name == name && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

func (a *TheAuth) intentSign(parts ...string) string {
	m := hmac.New(sha256.New, a.persist.cfg.Secret)
	m.Write([]byte("theauth.persist.v2|" + strings.Join(parts, "|")))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *TheAuth) bindDigest(kind, value string) string { return a.intentSign("bind", kind, value) }

// The intent cookie carries the remember choice to a later step of the same flow. It is signed,
// short-lived, bound to that flow and holds no credential.
func (a *TheAuth) setIntentCookie(w http.ResponseWriter, kind, binding string) {
	exp := time.Now().Add(rememberIntentTTL)
	s, d := strconv.FormatInt(exp.Unix(), 10), a.bindDigest(kind, binding)
	v := strings.Join([]string{s, kind, d, a.intentSign("intent", s, kind, d)}, ".")
	a.rememberCookiePolicy().Set(w, a.persist.intent, v, a.intentPath(), exp)
}

func (a *TheAuth) clearIntentCookie(w http.ResponseWriter) {
	a.rememberCookiePolicy().Clear(w, a.persist.intent, a.intentPath())
}

func (a *TheAuth) hasIntentCookie(r *http.Request) bool {
	_, err := r.Cookie(a.persist.intent)
	return err == nil
}

// intentFor reports whether r carries a live intent for this flow. A magic link has no browser
// side binding, so its email digest is returned and checked against the user who signs in.
func (a *TheAuth) intentFor(r *http.Request, kind string) (emailDigest string, ok bool) {
	c, err := r.Cookie(a.persist.intent)
	if err != nil {
		return "", false
	}
	p := strings.Split(c.Value, ".")
	if len(p) != 4 || p[1] != kind || !hmac.Equal([]byte(p[3]), []byte(a.intentSign("intent", p[0], p[1], p[2]))) {
		return "", false
	}
	if n, err := strconv.ParseInt(p[0], 10, 64); err != nil || time.Now().Unix() >= n {
		return "", false
	}
	if kind == flowMagicLink {
		return p[2], true
	}
	fc, err := r.Cookie(a.flowCookie(kind))
	if err != nil || !hmac.Equal([]byte(p[2]), []byte(a.bindDigest(kind, fc.Value))) {
		return "", false
	}
	return "", true
}

// intentEmailMatches checks a magic link intent against the user the session belongs to.
func (a *TheAuth) intentEmailMatches(ctx context.Context, sess models.Session, digest string) bool {
	u, err := a.storage.UserByID(ctx, sess.UserID)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(digest), []byte(a.bindDigest(flowMagicLink, a.normalizeEmail(u.Email))))
}

// peekBody buffers the start of the request body and restores it for the handler.
func peekBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil, false
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, rememberPeekLimit+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	return buf, err == nil && len(buf) <= rememberPeekLimit
}

// requestedEmail reads the address of a magic link request the way its handler does.
func (a *TheAuth) requestedEmail(r *http.Request) string {
	buf, ok := peekBody(r)
	if !ok {
		return ""
	}
	var body struct {
		Email string `json:"email"`
	}
	if json.NewDecoder(bytes.NewReader(buf)).Decode(&body) != nil {
		if q, err := url.ParseQuery(string(buf)); err == nil {
			body.Email = q.Get("email")
		}
	}
	addr, err := mail.ParseAddress(a.normalizeEmail(body.Email))
	if err != nil {
		return ""
	}
	return a.normalizeEmail(addr.Address)
}

// rememberPeekLimit bounds how much of a sign-in body is buffered to read the remember field.
const rememberPeekLimit = 1 << 16

func (a *TheAuth) rememberCookiePolicy() httpsec.CookiePolicy {
	p := a.cookiePolicy
	p.SameSite, p.Partitioned = http.SameSiteLaxMode, false
	return p
}

// SetRememberCookie writes the remember cookie for a token from RememberFromContext or
// RefreshSession. It is a no-op when persistent sessions are off.
func (a *TheAuth) SetRememberCookie(w http.ResponseWriter, token string, expires time.Time) {
	if a.persist == nil || token == "" {
		return
	}
	a.rememberCookiePolicy().Set(w, a.persist.cookie, token, "/", expires)
}

func (a *TheAuth) clearRememberCookie(w http.ResponseWriter) {
	if a.persist == nil {
		return
	}
	a.rememberCookiePolicy().Clear(w, a.persist.cookie, "/")
}

func (a *TheAuth) intentPath() string {
	if a.pathPrefix == "" {
		return "/"
	}
	return a.pathPrefix
}

func parseRememberValue(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true, true
	case "0", "false", "off", "no":
		return false, true
	}
	return false, false
}

// rememberPreference reads an explicit remember choice from the query or the body, restoring the
// body for the handler. The field is "remember"; "rememberMe" is accepted too.
func rememberPreference(r *http.Request) (want, explicit bool) {
	for _, k := range []string{"remember", "rememberMe"} {
		if v := r.URL.Query().Get(k); v != "" {
			if b, ok := parseRememberValue(v); ok {
				return b, true
			}
		}
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" && ct != "application/x-www-form-urlencoded" {
		return false, false
	}
	buf, ok := peekBody(r)
	if !ok {
		return false, false
	}
	if ct == "application/x-www-form-urlencoded" {
		q, err := url.ParseQuery(string(buf))
		if err != nil {
			return false, false
		}
		for _, k := range []string{"remember", "rememberMe"} {
			if b, ok := parseRememberValue(q.Get(k)); ok {
				return b, true
			}
		}
		return false, false
	}
	var body struct {
		Remember   *bool `json:"remember"`
		RememberMe *bool `json:"rememberMe"`
	}
	if json.Unmarshal(buf, &body) != nil {
		return false, false
	}
	switch {
	case body.Remember != nil:
		return *body.Remember, true
	case body.RememberMe != nil:
		return *body.RememberMe, true
	}
	return false, false
}

// rememberRoutes wraps a group of sign-in routes. It resolves the remember choice, lets the issued
// session pick it up from the context, and adds the remember or intent cookie to the response.
func (a *TheAuth) rememberRoutes(method string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			want, explicit := rememberPreference(r)
			kind, start, cont := rememberStage(method, r.URL.Path)
			var emailDigest string
			if !explicit && cont {
				emailDigest, want = a.intentFor(r, kind)
			}
			var email string
			if kind == flowMagicLink && start && explicit && want {
				email = a.requestedEmail(r)
			}
			m := method
			if m == "password" && strings.HasSuffix(r.URL.Path, "/signup") {
				m = "signup"
			}
			h := &rememberHolder{want: want, method: m, emailDigest: emailDigest}
			rw := &rememberWriter{
				ResponseWriter: w, a: a, h: h, r: r, prior: a.requestRememberToken(r),
				explicit: explicit, kind: kind, start: start, email: email,
			}
			ctx := withRememberHolder(r.Context(), h)
			next.ServeHTTP(rw, r.WithContext(ctx))
			rw.finish(http.StatusOK)
		})
	}
}

func withRememberHolder(ctx context.Context, h *rememberHolder) context.Context {
	return context.WithValue(ctx, rememberKey{}, h)
}

type rememberWriter struct {
	http.ResponseWriter
	a        *TheAuth
	h        *rememberHolder
	r        *http.Request
	explicit bool
	done     bool
	// kind, start and email place the request in its sign-in flow, see rememberStage.
	kind  string
	start bool
	email string
	// prior is the remember cookie the browser already held; a new sign-in replaces that device.
	prior string
}

func (w *rememberWriter) finish(status int) {
	if w.done {
		return
	}
	w.done = true
	w.h.mu.Lock()
	tok, exp, want, issued := w.h.token, w.h.expires, w.h.want, w.h.issued
	w.h.mu.Unlock()
	if issued && w.prior != "" && w.prior != tok {
		if fam, err := w.a.persist.svc.Verify(w.r.Context(), w.prior); err == nil {
			if err := w.a.persist.svc.RevokeFamily(w.r.Context(), fam.ID, persist.ReasonReplaced); err != nil {
				slog.Warn("theauth: end replaced remembered device failed", "err", err.Error())
			}
		}
		if tok == "" {
			w.a.clearRememberCookie(w.ResponseWriter)
		}
	}
	w.settleIntent(status, tok, exp, want, issued)
}

// settleIntent writes the remember cookie, or sets or drops the intent for the flow.
func (w *rememberWriter) settleIntent(status int, tok string, exp time.Time, want, issued bool) {
	had := w.a.hasIntentCookie(w.r)
	if tok != "" {
		w.a.SetRememberCookie(w.ResponseWriter, tok, exp)
		if had {
			w.a.clearIntentCookie(w.ResponseWriter)
		}
		return
	}
	if w.start && w.explicit && want && !issued && status < http.StatusBadRequest {
		if b := w.a.startBinding(w.kind, w.email, w.Header()); b != "" {
			w.a.setIntentCookie(w.ResponseWriter, w.kind, b)
			return
		}
	}
	if had && (w.start || issued || (w.explicit && !want)) {
		w.a.clearIntentCookie(w.ResponseWriter)
	}
}

func (w *rememberWriter) WriteHeader(code int) {
	w.finish(code)
	w.ResponseWriter.WriteHeader(code)
}

func (w *rememberWriter) Write(b []byte) (int, error) {
	w.finish(http.StatusOK)
	return w.ResponseWriter.Write(b)
}

func (w *rememberWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// mountRemembered mounts sign-in routes, wrapped by rememberRoutes only when the feature is on so
// a disabled install keeps its exact routing.
func (a *TheAuth) mountRemembered(r chi.Router, method string, mount func(chi.Router)) {
	if a.persist == nil {
		mount(r)
		return
	}
	r.Group(func(r chi.Router) {
		r.Use(a.rememberRoutes(method))
		mount(r)
	})
}

func (a *TheAuth) mountPersistentSessions(r chi.Router) {
	if a.persist == nil {
		return
	}
	limit := a.persist.cfg.RefreshRateLimitPerIP
	if limit <= 0 {
		limit = defaultRefreshRateLimit
	}
	r.With(a.RateLimitByIP(limit)).Post("/session/refresh", a.handleSessionRefresh)
	auth := a.RequireAuth()
	r.With(auth).Get("/session-families", a.handleFamilyList)
	r.With(auth).Patch("/session-families/{id}", a.handleFamilyRename)
	r.With(auth).Delete("/session-families/{id}", a.handleFamilyRevoke)
	r.With(auth).Post("/session-families/{id}/forget", a.handleFamilyForget)
}

// transportSecure reports whether r itself arrived over https (directly or via a trusted proxy).
func (a *TheAuth) transportSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return len(a.trustedProxies) > 0 && ratelimit.RemoteIsTrusted(ratelimit.RemoteAddrHost(r), a.trustedProxies) &&
		strings.EqualFold(strings.TrimSpace(firstToken(r.Header.Get("X-Forwarded-Proto"))), "https")
}

// refreshGuard applies the CSRF and transport rules of the refresh endpoint. The origin check is
// stricter than the general one and ignores DisableCSRFProtection, because a remember cookie alone
// is enough to mint a session.
func (a *TheAuth) refreshGuard(w http.ResponseWriter, r *http.Request) bool {
	if !httpsec.StrictOriginAllowed(r, a.baseURL, a.trustedOrigins) {
		a.jsonError(w, r, http.StatusForbidden, "csrf_origin_rejected", "request origin is not trusted")
		return false
	}
	if a.secureCookie && !a.transportSecure(r) {
		a.jsonError(w, r, http.StatusForbidden, "insecure_transport", "refresh requires https")
		return false
	}
	return true
}

func (a *TheAuth) handleSessionRefresh(w http.ResponseWriter, r *http.Request) {
	if !a.refreshGuard(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	res, err := a.refreshFromCookies(w, r)
	if err != nil {
		a.writeRefreshError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "rotated": res.Rotated,
		"sessionExpiresAt": res.Session.ExpiresAt, "rememberExpiresAt": res.RememberExpiresAt,
	})
}

// refreshFromCookies runs a refresh from the request cookies and writes the new cookies.
func (a *TheAuth) refreshFromCookies(w http.ResponseWriter, r *http.Request) (RefreshResult, error) {
	tok := a.requestRememberToken(r)
	if tok == "" {
		return RefreshResult{}, ErrRememberInvalid
	}
	var sessTok string
	if c, err := r.Cookie(a.cookieName); err == nil {
		sessTok = c.Value
	}
	res, err := a.RefreshSession(r.Context(), RefreshInput{
		RememberToken: tok, SessionToken: sessTok, UserAgent: r.UserAgent(), IP: a.clientIPOf(r),
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrRememberInvalid), errors.Is(err, ErrRememberExpired):
			a.clearRememberCookie(w)
		case errors.Is(err, ErrRememberReused):
			a.clearRememberCookie(w)
			a.clearSessionCookie(w)
		}
		return RefreshResult{}, err
	}
	if res.Rotated {
		a.cookiePolicy.Set(w, a.cookieName, res.SessionToken, "/", res.Session.ExpiresAt)
		a.SetRememberCookie(w, res.RememberToken, res.RememberExpiresAt)
	}
	return res, nil
}

func (a *TheAuth) writeRefreshError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrRememberInvalid):
		a.jsonError(w, r, http.StatusUnauthorized, CodeRememberInvalid, "remember token is not valid")
	case errors.Is(err, ErrRememberExpired):
		a.jsonError(w, r, http.StatusUnauthorized, CodeRememberExpired, "remember token expired")
	case errors.Is(err, ErrRememberReused):
		a.jsonError(w, r, http.StatusUnauthorized, CodeRememberReused, "remember token was reused, sign in again")
	case errors.Is(err, ErrRefreshDenied):
		a.jsonError(w, r, http.StatusForbidden, CodeRefreshDenied, "refresh denied")
	default:
		w.Header().Set("Retry-After", "1")
		a.jsonError(w, r, http.StatusServiceUnavailable, CodeRefreshUnavailable, "refresh temporarily unavailable")
	}
}

// RefreshFromRequest is the server-side refresh for a page gate: it returns the request's live
// session, or refreshes it from the remember cookie and writes the new cookies to w. Unsafe methods
// must pass the strict origin check. It never runs from API middleware on its own.
func (a *TheAuth) RefreshFromRequest(w http.ResponseWriter, r *http.Request) (*Session, *User, error) {
	if err := a.persistErr(); err != nil {
		return nil, nil, err
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// A cross-site navigation may carry the Lax remember cookie; it must not rotate tokens.
		switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
		case "", "none", "same-origin":
		default:
			if c, err := r.Cookie(a.cookieName); err == nil && c.Value != "" {
				if s, u, err := a.validateSession(r.Context(), c.Value); err == nil && (s.AuthLevel == "" || s.AuthLevel == AuthLevelFull) {
					return s, u, nil
				}
			}
			return nil, nil, ErrRefreshDenied
		}
	default:
		if !httpsec.StrictOriginAllowed(r, a.baseURL, a.trustedOrigins) {
			return nil, nil, ErrRefreshDenied
		}
	}
	if c, err := r.Cookie(a.cookieName); err == nil && c.Value != "" {
		if s, u, err := a.validateSession(r.Context(), c.Value); err == nil && (s.AuthLevel == "" || s.AuthLevel == AuthLevelFull) {
			return s, u, nil
		}
	}
	if a.secureCookie && !a.transportSecure(r) {
		return nil, nil, ErrRefreshDenied
	}
	res, err := a.refreshFromCookies(w, r)
	if err != nil {
		return nil, nil, err
	}
	u, err := a.storage.UserByID(r.Context(), res.Session.UserID)
	if err != nil {
		return nil, nil, errors.Join(ErrRefreshUnavailable, err)
	}
	s := res.Session
	return &s, u, nil
}

// logoutRemember ends the device named by the remember cookie before RequireAuth runs, so logout
// works after the session died. With no live session it answers 204 itself.
func (a *TheAuth) logoutRemember(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok := a.requestRememberToken(r); tok != "" {
			if fam, err := a.persist.svc.Verify(r.Context(), tok); err == nil {
				if err := a.persist.svc.RevokeFamily(r.Context(), fam.ID, persist.ReasonLogout); err != nil {
					a.failLogout(w, r, err)
					return
				}
				a.EmitAudit(r.Context(), "user.logout", TargetRef{Type: "session_family", ID: fam.ID.String()}, nil)
			}
			a.clearRememberCookie(w)
		}
		c, err := r.Cookie(a.cookieName)
		if err != nil || c.Value == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if _, _, err := a.validateSession(r.Context(), c.Value); err != nil {
			a.clearSessionCookie(w)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// failLogout still ends the cookie session when the device could not be ended, and keeps the
// remember cookie so the logout can be retried.
func (a *TheAuth) failLogout(w http.ResponseWriter, r *http.Request, cause error) {
	slog.Error("theauth: end remembered device at logout failed", "err", cause.Error())
	if c, err := r.Cookie(a.cookieName); err == nil && c.Value != "" {
		if s, _, err := a.validateSession(r.Context(), c.Value); err == nil {
			if err := a.storage.RevokeSession(r.Context(), s.ID); err != nil {
				slog.Error("theauth: revoke session at logout failed", "err", err.Error())
			} else {
				a.EmitAudit(r.Context(), "user.logout", TargetRef{Type: "session", ID: s.ID.String()}, nil)
				a.clearSessionCookie(w)
			}
		}
	}
	httpx.Error(w, http.StatusInternalServerError, "internal error")
}

func (a *TheAuth) handleFamilyList(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	list, err := a.ListSessionFamilies(r.Context(), sess.UserID, sess.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": list})
}

func (a *TheAuth) familyParam(w http.ResponseWriter, r *http.Request) (ULID, bool) {
	id, err := httpx.ParseULIDParam(chi.URLParam(r, "id"))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "not_found", "device not found")
		return ULID{}, false
	}
	return id, true
}

func (a *TheAuth) familyResult(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrStorageNotFound):
		writeJSONError(w, http.StatusNotFound, "not_found", "device not found")
	case errors.Is(err, errSessionFamilyLabel):
		writeJSONError(w, http.StatusBadRequest, "invalid_body", err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal", "internal error")
	}
	return false
}

func (a *TheAuth) handleFamilyRename(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	id, ok := a.familyParam(w, r)
	if !ok {
		return
	}
	var body struct {
		Label string `json:"label"`
	}
	if !decodeSessionBody(w, r, &body) {
		return
	}
	if a.familyResult(w, a.RenameSessionFamily(r.Context(), sess.UserID, id, strings.TrimSpace(body.Label))) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *TheAuth) handleFamilyRevoke(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	id, ok := a.familyParam(w, r)
	if !ok {
		return
	}
	fam, err := a.persist.svc.Owned(r.Context(), sess.UserID, id)
	if !a.familyResult(w, err) {
		return
	}
	if !a.familyResult(w, a.RevokeSessionFamily(r.Context(), sess.UserID, id)) {
		return
	}
	if fam.SessionID == sess.ID {
		a.clearSessionCookie(w)
		a.clearRememberCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *TheAuth) handleFamilyForget(w http.ResponseWriter, r *http.Request) {
	sess, _ := SessionFromContext(r.Context())
	id, ok := a.familyParam(w, r)
	if !ok {
		return
	}
	fam, err := a.persist.svc.Owned(r.Context(), sess.UserID, id)
	if !a.familyResult(w, err) {
		return
	}
	if !a.familyResult(w, a.ForgetSessionFamily(r.Context(), sess.UserID, id)) {
		return
	}
	if fam.SessionID == sess.ID {
		a.clearRememberCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}
