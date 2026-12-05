package persist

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

	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
)

// Error codes of persistent sessions.
const (
	CodeSessionExpired     = "session_expired"
	CodeRememberInvalid    = "remember_invalid"
	CodeRememberExpired    = "remember_expired"
	CodeRememberReused     = "remember_reused"
	CodeRefreshDenied      = "refresh_denied"
	CodeRefreshUnavailable = "refresh_unavailable"
)

// Configuration errors the root package re-exports or matches.
var (
	ErrSecretTooShort    = errors.New("theauth: PersistentSessions.Secret must be at least 32 bytes")
	ErrLabelTooLong      = errors.New("theauth: session family label must be at most 100 bytes")
	ErrLimitsNotPositive = errors.New("theauth: PersistentSessions idle timeout and absolute lifetime must be positive")
	ErrIdleTooShort      = errors.New("theauth: PersistentSessions idle timeout must be longer than SessionTTL")
)

const (
	defaultRememberIdle     = 30 * 24 * time.Hour
	defaultRememberAbsolute = 90 * 24 * time.Hour
	defaultRememberGrace    = 30 * time.Second
	maxRememberGrace        = 5 * time.Minute
	defaultRememberCookie   = "theauth_remember"
	rememberIntentTTL       = 10 * time.Minute
	defaultRefreshRateLimit = 60
	// rememberPeekLimit bounds how much of a sign-in body is buffered to read the remember field.
	rememberPeekLimit = 1 << 16
)

// Flow kinds an intent cookie can be bound to.
const (
	flowOAuth     = "oauth"
	flowPasskey   = "passkey"
	flowMFA       = "mfa"
	flowMagicLink = "magic_link"
)

// Settings is the root PersistentSessionsConfig with its hooks translated to internal types.
type Settings struct {
	Secret                []byte
	PreviousSecrets       [][]byte
	IdleTimeout           time.Duration
	AbsoluteLifetime      time.Duration
	Grace                 time.Duration
	CookieName            string
	RefreshRateLimitPerIP int
	AllowSAML             bool
	Eligible              func(ctx context.Context, sess models.Session, method string) bool
	Limits                Limits
	Check                 func(ctx context.Context, user *models.User, fam models.SessionFamily) (Decision, error)
	OnReuse               func(ctx context.Context, fam models.SessionFamily)
}

// Env is what validation needs to know about the session configuration.
type Env struct {
	SessionTTL  time.Duration
	SessionIdle time.Duration
	// SessionCookie is the session cookie name; the flow cookies tie later sign-in steps to the first.
	SessionCookie    string
	OAuthStateCookie string
	PasskeyCookie    string
	CookiePolicy     httpsec.CookiePolicy
	PathPrefix       string
	// Account and Cap classify the account gate and the session cap, see Config.
	Account func(ctx context.Context, userID models.ULID) (revoke bool, err error)
	Cap     func(ctx context.Context, userID, replacing models.ULID) (deny bool, err error)
}

// Host is what the web layer needs from the root package.
type Host interface {
	audit.Emitter
	Now() time.Time
	NormalizeEmail(raw string) string
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	SessionByID(ctx context.Context, id models.ULID) (*models.Session, error)
	RevokeSession(ctx context.Context, id models.ULID) error
	// CheckSession is the session service check, without side effects on the request.
	CheckSession(ctx context.Context, token string) (*models.Session, error)
	ValidateSession(ctx context.Context, token string) (*models.Session, *models.User, error)
	SessionIdle() time.Duration
	SessionTTL() time.Duration
	CookiePolicy() httpsec.CookiePolicy
	SessionCookie() string
	PathPrefix() string
	ClientIP(r *http.Request) string
	StrictOriginAllowed(r *http.Request) bool
	SecureCookie() bool
	TransportSecure(r *http.Request) bool
	ClearSessionCookie(w http.ResponseWriter)
	RateLimitByIP(perMinute int) func(http.Handler) http.Handler
	RequireAuth() func(http.Handler) http.Handler
	SessionFromContext(ctx context.Context) (*models.Session, bool)
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
	DecodeBody(w http.ResponseWriter, r *http.Request, dst any) bool
	// FamilyViews turns listed devices into the root SessionFamily list for JSON.
	FamilyViews(list []FamilyState) any
}

// Web is persistent sessions: the service plus remember cookies, intents and routes.
type Web struct {
	Svc *Service
	// Cookie and Intent are the remember and intent cookie names.
	Cookie string
	Intent string
	cfg    Settings
	env    Env
	host   Host
}

// NewWeb validates s, applies its defaults and builds the service. The caller has checked the
// storage capability.
func NewWeb(s Settings, env Env, store Store, sessions Sessions, host Host) (*Web, error) {
	c := s
	c.IdleTimeout, c.AbsoluteLifetime = Lifetimes(c.IdleTimeout, c.AbsoluteLifetime)
	if c.Grace == 0 {
		c.Grace = defaultRememberGrace
	}
	if c.CookieName == "" {
		c.CookieName = defaultRememberCookie
	}
	if len(c.Secret) < 32 {
		return nil, ErrSecretTooShort
	}
	for _, p := range c.PreviousSecrets {
		if len(p) < 32 {
			return nil, ErrSecretTooShort
		}
	}
	if c.IdleTimeout < 0 || c.AbsoluteLifetime < 0 {
		return nil, ErrLimitsNotPositive
	}
	if c.IdleTimeout <= env.SessionTTL {
		return nil, ErrIdleTooShort
	}
	if c.Grace < 0 || c.Grace > maxRememberGrace {
		return nil, fmt.Errorf("theauth: PersistentSessions.Grace must be between 0 and %s", maxRememberGrace)
	}
	if c.CookieName == env.SessionCookie {
		return nil, errors.New("theauth: PersistentSessions.CookieName must differ from the session cookie name")
	}
	if err := env.CookiePolicy.Validate(c.CookieName, "/"); err != nil {
		return nil, fmt.Errorf("theauth: PersistentSessions.CookieName: %w", err)
	}
	w := &Web{cfg: c, env: env, host: host, Cookie: c.CookieName, Intent: IntentCookieName(c.CookieName)}
	w.Svc = New(store, sessions, Config{
		Secret: c.Secret, Previous: c.PreviousSecrets,
		Idle: c.IdleTimeout, Absolute: c.AbsoluteLifetime, Grace: c.Grace,
		SessionTTL: env.SessionTTL, SessionIdle: env.SessionIdle,
		Account: env.Account, Cap: env.Cap, Audit: w.audit,
		Limits: c.Limits, Check: c.Check, OnReuse: c.OnReuse,
	})
	if err := env.CookiePolicy.Validate(w.Intent, intentPath(env.PathPrefix)); err != nil {
		return nil, fmt.Errorf("theauth: PersistentSessions.CookieName: intent cookie: %w", err)
	}
	return w, nil
}

// Lifetimes applies the defaults of the idle timeout and the absolute lifetime.
func Lifetimes(idle, absolute time.Duration) (time.Duration, time.Duration) {
	if idle == 0 {
		idle = defaultRememberIdle
	}
	if absolute == 0 {
		absolute = defaultRememberAbsolute
	}
	return idle, absolute
}

func (w *Web) audit(ctx context.Context, action string, f models.SessionFamily, md map[string]any) {
	if md == nil {
		md = map[string]any{}
	}
	md["user_id"] = f.UserID.String()
	md["session_id"] = f.SessionID.String()
	w.host.EmitAudit(ctx, action, models.TargetRef{Type: "session_family", ID: f.ID.String()}, md)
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

// WithRemember marks ctx so the next full session issued under it is remembered (or not).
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
func RememberFromContext(ctx context.Context) (token string, expires time.Time, ok bool) {
	h, _ := ctx.Value(rememberKey{}).(*rememberHolder)
	if h == nil {
		return "", time.Time{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.token, h.expires, h.token != ""
}

// WithRememberMethod is WithRemember that also records the sign-in method.
func WithRememberMethod(ctx context.Context, remember bool, method string) context.Context {
	ctx = WithRemember(ctx, remember)
	h, _ := ctx.Value(rememberKey{}).(*rememberHolder)
	h.mu.Lock()
	h.method = method
	h.mu.Unlock()
	return ctx
}

// WithoutRemember hides any remember choice from sessions issued under ctx.
func WithoutRemember(ctx context.Context) context.Context {
	return context.WithValue(ctx, rememberKey{}, (*rememberHolder)(nil))
}

// OnIssue starts a family for a full session issued under a remembering context. It is the session
// service's issue hook.
func (w *Web) OnIssue(ctx context.Context, sess models.Session) {
	h, _ := ctx.Value(rememberKey{}).(*rememberHolder)
	if h == nil || w == nil {
		return
	}
	h.mu.Lock()
	h.issued = true
	want, method, digest := h.want, h.method, h.emailDigest
	h.mu.Unlock()
	if !want || sess.CredentialID != "" || (digest != "" && !w.intentEmailMatches(ctx, sess, digest)) {
		return
	}
	if method == "" {
		method = methodFromAMR(sess.AuthMethods)
	}
	if method == "saml" && !w.cfg.AllowSAML {
		return
	}
	if fn := w.cfg.Eligible; fn != nil && !fn(ctx, sess, method) {
		return
	}
	tok, fam, err := w.Svc.Create(ctx, sess, method)
	if err != nil {
		// The sign-in already succeeded; it continues without remember.
		slog.Warn("theauth: remember this sign-in failed", "user_id", sess.UserID.String(), "err", err.Error())
		return
	}
	h.mu.Lock()
	h.token, h.expires = tok, RememberExpiry(fam)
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
	case has(models.AMRMFA) || has(models.AMROTP):
		return "mfa"
	case has("hwk") || has("swk") || has("user"):
		return "passkey"
	case has(models.AMRPassword):
		return "password"
	}
	return "programmatic"
}

// Refreshed is a successful refresh. Live and Current describe Family as the root view shows it.
type Refreshed struct {
	Rotated           bool
	SessionToken      string
	Session           models.Session
	RememberToken     string
	RememberExpiresAt time.Time
	Family            models.SessionFamily
	Live, Current     bool
}

// Refresh trades a remember token for a session. A live full session of another device of the same
// user wins and nothing rotates.
func (w *Web) Refresh(ctx context.Context, in RefreshInput) (Refreshed, error) {
	// A live session in the same request wins: refreshing would replace it, and a remember token
	// of another user (an earlier sign-in on this browser) must never switch accounts.
	if in.SessionToken != "" {
		if sess, err := w.host.CheckSession(ctx, in.SessionToken); err == nil && (sess.AuthLevel == "" || sess.AuthLevel == models.AuthLevelFull) {
			fam, err := w.Svc.Verify(ctx, in.RememberToken)
			if err != nil {
				return Refreshed{}, err
			}
			// A dead device is reported as invalid even beside a live session, so its cookie goes.
			if fam.UserID != sess.UserID || !w.Svc.Usable(*fam) {
				return Refreshed{}, ErrInvalid
			}
			if fam.SessionID != sess.ID {
				return Refreshed{Session: *sess, Family: *fam}, nil
			}
		}
	}
	res, err := w.Svc.Refresh(ctx, in)
	if err != nil {
		return Refreshed{}, err
	}
	out := Refreshed{Rotated: res.Rotated, Session: res.Session, Family: res.Family, RememberExpiresAt: res.RememberExpiry}
	out.Live, out.Current = true, true
	if res.Rotated {
		out.SessionToken, out.RememberToken = res.SessionToken, res.RememberToken
	}
	return out, nil
}

// SetLimits changes the default idle timeout and absolute lifetime at runtime.
func (w *Web) SetLimits(idle, absolute time.Duration) error {
	if idle <= 0 || absolute <= 0 {
		return ErrLimitsNotPositive
	}
	if idle <= w.host.SessionTTL() {
		return ErrIdleTooShort
	}
	w.Svc.SetLimits(idle, absolute)
	return nil
}

// FamilyState is one listed device with its session state.
type FamilyState struct {
	Family        models.SessionFamily
	Live, Current bool
}

// List returns the user's remembered devices, newest first, including dormant ones whose session
// has ended. currentSessionID marks the caller's own device.
func (w *Web) List(ctx context.Context, userID, currentSessionID models.ULID) ([]FamilyState, error) {
	rows, err := w.Svc.List(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("theauth: list session families: %w", err)
	}
	now := w.host.Now()
	out := make([]FamilyState, 0, len(rows))
	for _, f := range rows {
		v := FamilyState{Family: f}
		if s, err := w.host.SessionByID(ctx, f.SessionID); err == nil && s.RevokedAt == nil && !s.Expired(now) {
			idle := w.host.SessionIdle()
			v.Live = idle <= 0 || now.Sub(s.LastSeenAt) < idle
		}
		if f.ForgottenAt != nil && !v.Live {
			continue
		}
		v.Current = f.SessionID == currentSessionID
		out = append(out, v)
	}
	return out, nil
}

// Rename sets the label of one of the user's devices.
func (w *Web) Rename(ctx context.Context, userID, familyID models.ULID, label string) error {
	if len(label) > 100 {
		return ErrLabelTooLong
	}
	return w.Svc.Rename(ctx, userID, familyID, label)
}

// Revoke ends one of the user's devices and its session.
func (w *Web) Revoke(ctx context.Context, userID, familyID models.ULID) error {
	if _, err := w.Svc.Owned(ctx, userID, familyID); err != nil {
		return err
	}
	return w.Svc.RevokeFamily(ctx, familyID, ReasonRevoked)
}

// EndUser is the cascade used by every user-wide revocation. It is a no-op when w is nil.
func (w *Web) EndUser(ctx context.Context, userID models.ULID, reason string) error {
	if w == nil {
		return nil
	}
	_, err := w.Svc.RevokeUser(ctx, userID, models.ULID{}, reason)
	return err
}

// EndSession ends the device whose current session is sessionID. It is a no-op when w is nil.
func (w *Web) EndSession(ctx context.Context, sessionID models.ULID, reason string) error {
	if w == nil {
		return nil
	}
	return w.Svc.RevokeBySession(ctx, sessionID, reason)
}

// FromAudit catches revocations made inside internal packages, which report them through
// EmitAudit: user-wide events end every device, session events end that session's device.
func (w *Web) FromAudit(ctx context.Context, action string, target models.TargetRef, md map[string]any) {
	if w == nil {
		return
	}
	id, err := oklogulid.ParseStrict(target.ID)
	if err != nil {
		return
	}
	var cerr error
	switch {
	case target.Type == "user" && userWideRevocation[action]:
		cerr = w.EndUser(ctx, id, action)
	case target.Type == "user" && action == "account.merged" && md["merged_into"] != nil:
		// The merged away account keeps no devices.
		cerr = w.EndUser(ctx, id, action)
	case target.Type == "user" && sessionScopedRevocation[action]:
		cerr = w.Svc.Reconcile(ctx, id)
	case target.Type == "session" && (action == "session.revoked" || action == "user.logout"):
		cerr = w.EndSession(ctx, id, ReasonRevoked)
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

// RequestToken returns the remember cookie of r, if any. It is empty when w is nil.
func (w *Web) RequestToken(r *http.Request) string {
	if w == nil {
		return ""
	}
	c, err := r.Cookie(w.Cookie)
	if err != nil {
		return ""
	}
	return c.Value
}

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
func (w *Web) flowCookie(kind string) string {
	switch kind {
	case flowOAuth:
		return w.env.OAuthStateCookie
	case flowPasskey:
		return w.env.PasskeyCookie
	case flowMFA:
		return w.host.SessionCookie()
	}
	return ""
}

// startBinding is the value the flow that h's response just started is tied to, or "".
func (w *Web) startBinding(kind, email string, h http.Header) string {
	if kind == flowMagicLink {
		return email
	}
	name := w.flowCookie(kind)
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if name != "" && c.Name == name && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

func (w *Web) intentSign(parts ...string) string {
	m := hmac.New(sha256.New, w.cfg.Secret)
	m.Write([]byte("theauth.persist.v2|" + strings.Join(parts, "|")))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (w *Web) bindDigest(kind, value string) string { return w.intentSign("bind", kind, value) }

// The intent cookie carries the remember choice to a later step of the same flow. It is signed,
// short-lived, bound to that flow and holds no credential.
func (w *Web) setIntentCookie(rw http.ResponseWriter, kind, binding string) {
	exp := time.Now().Add(rememberIntentTTL)
	s, d := strconv.FormatInt(exp.Unix(), 10), w.bindDigest(kind, binding)
	v := strings.Join([]string{s, kind, d, w.intentSign("intent", s, kind, d)}, ".")
	w.cookiePolicy().Set(rw, w.Intent, v, intentPath(w.host.PathPrefix()), exp)
}

func (w *Web) clearIntentCookie(rw http.ResponseWriter) {
	w.cookiePolicy().Clear(rw, w.Intent, intentPath(w.host.PathPrefix()))
}

func (w *Web) hasIntentCookie(r *http.Request) bool {
	_, err := r.Cookie(w.Intent)
	return err == nil
}

// intentFor reports whether r carries a live intent for this flow. A magic link has no browser
// side binding, so its email digest is returned and checked against the user who signs in.
func (w *Web) intentFor(r *http.Request, kind string) (emailDigest string, ok bool) {
	c, err := r.Cookie(w.Intent)
	if err != nil {
		return "", false
	}
	p := strings.Split(c.Value, ".")
	if len(p) != 4 || p[1] != kind || !hmac.Equal([]byte(p[3]), []byte(w.intentSign("intent", p[0], p[1], p[2]))) {
		return "", false
	}
	if n, err := strconv.ParseInt(p[0], 10, 64); err != nil || time.Now().Unix() >= n {
		return "", false
	}
	if kind == flowMagicLink {
		return p[2], true
	}
	fc, err := r.Cookie(w.flowCookie(kind))
	if err != nil || !hmac.Equal([]byte(p[2]), []byte(w.bindDigest(kind, fc.Value))) {
		return "", false
	}
	return "", true
}

// intentEmailMatches checks a magic link intent against the user the session belongs to.
func (w *Web) intentEmailMatches(ctx context.Context, sess models.Session, digest string) bool {
	u, err := w.host.UserByID(ctx, sess.UserID)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(digest), []byte(w.bindDigest(flowMagicLink, w.host.NormalizeEmail(u.Email))))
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
func (w *Web) requestedEmail(r *http.Request) string {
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
	addr, err := mail.ParseAddress(w.host.NormalizeEmail(body.Email))
	if err != nil {
		return ""
	}
	return w.host.NormalizeEmail(addr.Address)
}

func (w *Web) cookiePolicy() httpsec.CookiePolicy {
	p := w.host.CookiePolicy()
	p.SameSite, p.Partitioned = http.SameSiteLaxMode, false
	return p
}

// SetCookie writes the remember cookie. It is a no-op when w is nil or token is empty.
func (w *Web) SetCookie(rw http.ResponseWriter, token string, expires time.Time) {
	if w == nil || token == "" {
		return
	}
	w.cookiePolicy().Set(rw, w.Cookie, token, "/", expires)
}

// ClearCookie removes the remember cookie. It is a no-op when w is nil.
func (w *Web) ClearCookie(rw http.ResponseWriter) {
	if w == nil {
		return
	}
	w.cookiePolicy().Clear(rw, w.Cookie, "/")
}

func intentPath(pathPrefix string) string {
	if pathPrefix == "" {
		return "/"
	}
	return pathPrefix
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

// routes wraps a group of sign-in routes. It resolves the remember choice, lets the issued session
// pick it up from the context, and adds the remember or intent cookie to the response.
func (w *Web) routes(method string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			want, explicit := rememberPreference(r)
			kind, start, cont := rememberStage(method, r.URL.Path)
			var emailDigest string
			if !explicit && cont {
				emailDigest, want = w.intentFor(r, kind)
			}
			var email string
			if kind == flowMagicLink && start && explicit && want {
				email = w.requestedEmail(r)
			}
			m := method
			if m == "password" && strings.HasSuffix(r.URL.Path, "/signup") {
				m = "signup"
			}
			h := &rememberHolder{want: want, method: m, emailDigest: emailDigest}
			out := &rememberWriter{
				ResponseWriter: rw, web: w, h: h, r: r, prior: w.RequestToken(r),
				explicit: explicit, kind: kind, start: start, email: email,
			}
			ctx := context.WithValue(r.Context(), rememberKey{}, h)
			next.ServeHTTP(out, r.WithContext(ctx))
			out.finish(http.StatusOK)
		})
	}
}

type rememberWriter struct {
	http.ResponseWriter
	web      *Web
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
		if fam, err := w.web.Svc.Verify(w.r.Context(), w.prior); err == nil {
			if err := w.web.Svc.RevokeFamily(w.r.Context(), fam.ID, ReasonReplaced); err != nil {
				slog.Warn("theauth: end replaced remembered device failed", "err", err.Error())
			}
		}
		if tok == "" {
			w.web.ClearCookie(w.ResponseWriter)
		}
	}
	w.settleIntent(status, tok, exp, want, issued)
}

// settleIntent writes the remember cookie, or sets or drops the intent for the flow.
func (w *rememberWriter) settleIntent(status int, tok string, exp time.Time, want, issued bool) {
	had := w.web.hasIntentCookie(w.r)
	if tok != "" {
		w.web.SetCookie(w.ResponseWriter, tok, exp)
		if had {
			w.web.clearIntentCookie(w.ResponseWriter)
		}
		return
	}
	if w.start && w.explicit && want && !issued && status < http.StatusBadRequest {
		if b := w.web.startBinding(w.kind, w.email, w.Header()); b != "" {
			w.web.setIntentCookie(w.ResponseWriter, w.kind, b)
			return
		}
	}
	if had && (w.start || issued || (w.explicit && !want)) {
		w.web.clearIntentCookie(w.ResponseWriter)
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

// MountRemembered mounts sign-in routes, wrapped only when the feature is on so a disabled install
// keeps its exact routing.
func (w *Web) MountRemembered(r chi.Router, method string, mount func(chi.Router)) {
	if w == nil {
		mount(r)
		return
	}
	r.Group(func(r chi.Router) {
		r.Use(w.routes(method))
		mount(r)
	})
}

// Mount wires the refresh and device routes.
func (w *Web) Mount(r chi.Router) {
	if w == nil {
		return
	}
	limit := w.cfg.RefreshRateLimitPerIP
	if limit <= 0 {
		limit = defaultRefreshRateLimit
	}
	r.With(w.host.RateLimitByIP(limit)).Post("/session/refresh", w.handleRefresh)
	auth := w.host.RequireAuth()
	r.With(auth).Get("/session-families", w.handleList)
	r.With(auth).Patch("/session-families/{id}", w.handleRename)
	r.With(auth).Delete("/session-families/{id}", w.handleRevoke)
	r.With(auth).Post("/session-families/{id}/forget", w.handleForget)
}

// refreshGuard applies the CSRF and transport rules of the refresh endpoint. The origin check is
// stricter than the general one and ignores DisableCSRFProtection, because a remember cookie alone
// is enough to mint a session.
func (w *Web) refreshGuard(rw http.ResponseWriter, r *http.Request) bool {
	if !w.host.StrictOriginAllowed(r) {
		w.host.WriteError(rw, r, http.StatusForbidden, "csrf_origin_rejected", "request origin is not trusted")
		return false
	}
	if w.host.SecureCookie() && !w.host.TransportSecure(r) {
		w.host.WriteError(rw, r, http.StatusForbidden, "insecure_transport", "refresh requires https")
		return false
	}
	return true
}

func (w *Web) handleRefresh(rw http.ResponseWriter, r *http.Request) {
	if !w.refreshGuard(rw, r) {
		return
	}
	rw.Header().Set("Cache-Control", "no-store")
	res, err := w.refreshFromCookies(rw, r)
	if err != nil {
		w.writeRefreshError(rw, r, err)
		return
	}
	httpx.WriteJSON(rw, http.StatusOK, map[string]any{
		"ok": true, "rotated": res.Rotated,
		"sessionExpiresAt": res.Session.ExpiresAt, "rememberExpiresAt": res.RememberExpiresAt,
	})
}

// refreshFromCookies runs a refresh from the request cookies and writes the new cookies.
func (w *Web) refreshFromCookies(rw http.ResponseWriter, r *http.Request) (Refreshed, error) {
	tok := w.RequestToken(r)
	if tok == "" {
		return Refreshed{}, ErrInvalid
	}
	var sessTok string
	if c, err := r.Cookie(w.host.SessionCookie()); err == nil {
		sessTok = c.Value
	}
	res, err := w.Refresh(r.Context(), RefreshInput{
		RememberToken: tok, SessionToken: sessTok, UserAgent: r.UserAgent(), IP: w.host.ClientIP(r),
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalid), errors.Is(err, ErrExpired):
			w.ClearCookie(rw)
		case errors.Is(err, ErrReused):
			w.ClearCookie(rw)
			w.host.ClearSessionCookie(rw)
		}
		return Refreshed{}, err
	}
	if res.Rotated {
		w.host.CookiePolicy().Set(rw, w.host.SessionCookie(), res.SessionToken, "/", res.Session.ExpiresAt)
		w.SetCookie(rw, res.RememberToken, res.RememberExpiresAt)
	}
	return res, nil
}

func (w *Web) writeRefreshError(rw http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		w.host.WriteError(rw, r, http.StatusUnauthorized, CodeRememberInvalid, "remember token is not valid")
	case errors.Is(err, ErrExpired):
		w.host.WriteError(rw, r, http.StatusUnauthorized, CodeRememberExpired, "remember token expired")
	case errors.Is(err, ErrReused):
		w.host.WriteError(rw, r, http.StatusUnauthorized, CodeRememberReused, "remember token was reused, sign in again")
	case errors.Is(err, ErrDenied):
		w.host.WriteError(rw, r, http.StatusForbidden, CodeRefreshDenied, "refresh denied")
	default:
		rw.Header().Set("Retry-After", "1")
		w.host.WriteError(rw, r, http.StatusServiceUnavailable, CodeRefreshUnavailable, "refresh temporarily unavailable")
	}
}

// FromRequest is the server-side refresh for a page gate: it returns the request's live session, or
// refreshes it from the remember cookie and writes the new cookies to rw.
func (w *Web) FromRequest(rw http.ResponseWriter, r *http.Request) (*models.Session, *models.User, error) {
	sessionCookie := w.host.SessionCookie()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// A cross-site navigation may carry the Lax remember cookie; it must not rotate tokens.
		switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
		case "", "none", "same-origin":
		default:
			if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
				if s, u, err := w.host.ValidateSession(r.Context(), c.Value); err == nil && (s.AuthLevel == "" || s.AuthLevel == models.AuthLevelFull) {
					return s, u, nil
				}
			}
			return nil, nil, ErrDenied
		}
	default:
		if !w.host.StrictOriginAllowed(r) {
			return nil, nil, ErrDenied
		}
	}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if s, u, err := w.host.ValidateSession(r.Context(), c.Value); err == nil && (s.AuthLevel == "" || s.AuthLevel == models.AuthLevelFull) {
			return s, u, nil
		}
	}
	if w.host.SecureCookie() && !w.host.TransportSecure(r) {
		return nil, nil, ErrDenied
	}
	res, err := w.refreshFromCookies(rw, r)
	if err != nil {
		return nil, nil, err
	}
	u, err := w.host.UserByID(r.Context(), res.Session.UserID)
	if err != nil {
		return nil, nil, errors.Join(ErrUnavailable, err)
	}
	s := res.Session
	return &s, u, nil
}

// Logout ends the device named by the remember cookie before RequireAuth runs, so logout works after
// the session died. With no live session it answers 204 itself.
func (w *Web) Logout(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if tok := w.RequestToken(r); tok != "" {
			if fam, err := w.Svc.Verify(r.Context(), tok); err == nil {
				if err := w.Svc.RevokeFamily(r.Context(), fam.ID, ReasonLogout); err != nil {
					w.failLogout(rw, r, err)
					return
				}
				w.host.EmitAudit(r.Context(), "user.logout", models.TargetRef{Type: "session_family", ID: fam.ID.String()}, nil)
			}
			w.ClearCookie(rw)
		}
		c, err := r.Cookie(w.host.SessionCookie())
		if err != nil || c.Value == "" {
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		if _, _, err := w.host.ValidateSession(r.Context(), c.Value); err != nil {
			w.host.ClearSessionCookie(rw)
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

// failLogout still ends the cookie session when the device could not be ended, and keeps the
// remember cookie so the logout can be retried.
func (w *Web) failLogout(rw http.ResponseWriter, r *http.Request, cause error) {
	slog.Error("theauth: end remembered device at logout failed", "err", cause.Error())
	if c, err := r.Cookie(w.host.SessionCookie()); err == nil && c.Value != "" {
		if s, _, err := w.host.ValidateSession(r.Context(), c.Value); err == nil {
			if err := w.host.RevokeSession(r.Context(), s.ID); err != nil {
				slog.Error("theauth: revoke session at logout failed", "err", err.Error())
			} else {
				w.host.EmitAudit(r.Context(), "user.logout", models.TargetRef{Type: "session", ID: s.ID.String()}, nil)
				w.host.ClearSessionCookie(rw)
			}
		}
	}
	httpx.Error(rw, http.StatusInternalServerError, "internal error")
}

func (w *Web) handleList(rw http.ResponseWriter, r *http.Request) {
	sess, _ := w.host.SessionFromContext(r.Context())
	list, err := w.List(r.Context(), sess.UserID, sess.ID)
	if err != nil {
		httpx.WriteJSONError(rw, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	httpx.WriteJSON(rw, http.StatusOK, map[string]any{"devices": w.host.FamilyViews(list)})
}

func familyParam(rw http.ResponseWriter, r *http.Request) (models.ULID, bool) {
	id, err := httpx.ParseULIDParam(chi.URLParam(r, "id"))
	if err != nil {
		httpx.WriteJSONError(rw, http.StatusNotFound, "not_found", "device not found")
		return models.ULID{}, false
	}
	return id, true
}

func familyResult(rw http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, models.ErrStorageNotFound):
		httpx.WriteJSONError(rw, http.StatusNotFound, "not_found", "device not found")
	case errors.Is(err, ErrLabelTooLong):
		httpx.WriteJSONError(rw, http.StatusBadRequest, "invalid_body", err.Error())
	default:
		httpx.WriteJSONError(rw, http.StatusInternalServerError, "internal", "internal error")
	}
	return false
}

func (w *Web) handleRename(rw http.ResponseWriter, r *http.Request) {
	sess, _ := w.host.SessionFromContext(r.Context())
	id, ok := familyParam(rw, r)
	if !ok {
		return
	}
	var body struct {
		Label string `json:"label"`
	}
	if !w.host.DecodeBody(rw, r, &body) {
		return
	}
	if familyResult(rw, w.Rename(r.Context(), sess.UserID, id, strings.TrimSpace(body.Label))) {
		rw.WriteHeader(http.StatusNoContent)
	}
}

func (w *Web) handleRevoke(rw http.ResponseWriter, r *http.Request) {
	sess, _ := w.host.SessionFromContext(r.Context())
	id, ok := familyParam(rw, r)
	if !ok {
		return
	}
	fam, err := w.Svc.Owned(r.Context(), sess.UserID, id)
	if !familyResult(rw, err) {
		return
	}
	if !familyResult(rw, w.Revoke(r.Context(), sess.UserID, id)) {
		return
	}
	if fam.SessionID == sess.ID {
		w.host.ClearSessionCookie(rw)
		w.ClearCookie(rw)
	}
	rw.WriteHeader(http.StatusNoContent)
}

func (w *Web) handleForget(rw http.ResponseWriter, r *http.Request) {
	sess, _ := w.host.SessionFromContext(r.Context())
	id, ok := familyParam(rw, r)
	if !ok {
		return
	}
	fam, err := w.Svc.Owned(r.Context(), sess.UserID, id)
	if !familyResult(rw, err) {
		return
	}
	if !familyResult(rw, w.Svc.Forget(r.Context(), sess.UserID, id)) {
		return
	}
	if fam.SessionID == sess.ID {
		w.ClearCookie(rw)
	}
	rw.WriteHeader(http.StatusNoContent)
}
