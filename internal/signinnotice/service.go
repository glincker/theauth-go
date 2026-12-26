package signinnotice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/saml"
	"github.com/glincker/theauth-go/v2/internal/session"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
)

// The notice kinds. The root package re-exports them as SigninNoticeKind values.
const (
	KindNewDeviceSignin = "new_device_signin"
	KindPasswordChanged = "password_changed"
	KindMFAEnabled      = "mfa_enabled"
	KindMFADisabled     = "mfa_disabled"
	KindPasskeyAdded    = "passkey_added"
	KindPasskeyRemoved  = "passkey_removed"
	KindEmailChanged    = "email_changed"
)

// CodeReportLinkInvalid is returned, with status 410, for a report link that is unknown, used or expired.
const CodeReportLinkInvalid = "report_link_invalid"

const (
	defaultReportLinkTTL      = 7 * 24 * time.Hour
	defaultDeviceCookie       = "theauth_device_id"
	defaultDeviceCookieTTL    = 400 * 24 * time.Hour
	defaultDeviceIDsPerCookie = 5
	// Each id costs a storage read per sign-in, and all of them must fit in one cookie.
	maxDeviceIDsPerCookie     = 10
	defaultNoticeSendTimeout  = 10 * time.Second
	defaultNoticeCloseTimeout = 30 * time.Second
	defaultReportRateLimit    = 10
	// samlCarrySuffix names the cookie that brings the device ids through the cross-site IdP post.
	samlCarrySuffix = "_saml"
	// maxStoredUserAgent keeps a hostile header from bloating the report table.
	maxStoredUserAgent = 512
	reportPath         = "/signin-notices/report"
	reportBodyLimit    = 1 << 12
)

var (
	errReportInvalid = errors.New("theauth: report link is not valid")
	errNoticeKind    = errors.New("theauth: notice kind is required")
)

// Notice is the root SigninNotice, field for field.
type Notice struct {
	ID        models.ULID
	UserID    models.ULID
	Kind      string
	At        time.Time
	UserAgent string
	IPPrefix  string
	Location  string
	ReportURL string
	Details   map[string]string
}

// Report is the root SigninReport, field for field.
type Report struct {
	NoticeID             models.ULID
	UserID               models.ULID
	SignedInAt           time.Time
	ReportedAt           time.Time
	UserAgent            string
	IPPrefix             string
	APITokensRevoked     int
	ConnectedAppsRevoked []string
}

// Settings is the root SigninNoticesConfig, field for field.
type Settings struct {
	Notify                     func(ctx context.Context, n Notice) error
	Events                     []string
	ReportLinkTTL              time.Duration
	Secret                     []byte
	DeviceCookieName           string
	DeviceCookieTTL            time.Duration
	DeviceIDsPerCookie         int
	Location                   func(ctx context.Context, ip string) string
	NotifyWithoutDevice        bool
	SendTimeout                time.Duration
	CloseTimeout               time.Duration
	ReportRateLimitPerIP       int
	ReportRevokesAPITokens     bool
	ReportRevokesConnectedApps bool
}

// Env is what validation needs to know about the rest of the configuration.
type Env struct {
	HasAPITokens     bool
	HasConnectedApps bool
	EncryptionKey    []byte
	// TakenCookies are the names other features already use.
	TakenCookies []string
}

// Store is the root KnownDeviceStorage.
type Store interface {
	DeviceStore
	ForgetKnownDevice(ctx context.Context, userID models.ULID, deviceHash []byte) error
	DeleteStaleKnownDevices(ctx context.Context, lastSeenBefore time.Time) (int64, error)
	CreateSigninReport(ctx context.Context, r models.SigninReport) error
	SigninReportByTokenHash(ctx context.Context, tokenHash []byte) (*models.SigninReport, error)
	ConsumeSigninReport(ctx context.Context, tokenHash []byte, at time.Time) (*models.SigninReport, error)
	DeleteExpiredSigninReports(ctx context.Context, before time.Time) (int64, error)
}

// Host is what the feature needs from the root package.
type Host interface {
	audit.Emitter
	Now() time.Time
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	UserFromContext(ctx context.Context) (*models.User, bool)
	SendMail(ctx context.Context, to, subject, body string) error
	// CookiePolicy is the session cookie policy the device cookies derive from.
	CookiePolicy() httpsec.CookiePolicy
	PathPrefix() string
	BaseURL() string
	ClientIP(r *http.Request) string
	RequestIsSecure(r *http.Request) bool
	// SAML reports whether SAML is configured, and its AuthnRequestTTL.
	SAML() (ttl time.Duration, ok bool)
	RateLimitByIP(perMinute int) func(http.Handler) http.Handler
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
	// The revocations of a report, each a no-op when its feature is off.
	DropPendingEmailChange(ctx context.Context, userID models.ULID) error
	EndRememberedDevices(ctx context.Context, userID models.ULID, reason string) error
	RevokeUserSessions(ctx context.Context, userID models.ULID) error
	RevokeTrustedDevices(ctx context.Context, userID models.ULID) error
	RevokeOwnerAPITokens(ctx context.Context, userID models.ULID) (int, error)
	RevokeAllConnectedApps(ctx context.Context, userID models.ULID) ([]string, error)
	// HasAPITokens and HasAuthorizationServer describe the report scope.
	HasAPITokens() bool
	HasAuthorizationServer() bool
	// ReportedNotMe runs the lifecycle hook.
	ReportedNotMe(ctx context.Context, user *models.User, report Report)
}

// Service sends notices and serves report links.
type Service struct {
	cfg    Settings
	store  Store
	key    []byte
	host   Host
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
	// sending counts channel calls that have not returned.
	sending atomic.Int64
}

// New validates s and applies its defaults. The caller has checked the storage capability.
func New(s Settings, env Env, store Store, host Host) (*Service, error) {
	c := s
	c.Events = slices.Clone(c.Events)
	if c.ReportLinkTTL < 0 || c.DeviceCookieTTL < 0 || c.SendTimeout < 0 || c.CloseTimeout < 0 || c.DeviceIDsPerCookie < 0 || c.ReportRateLimitPerIP < 0 {
		return nil, errors.New("theauth: Config.SigninNotices durations and limits must not be negative")
	}
	if c.DeviceIDsPerCookie > maxDeviceIDsPerCookie {
		return nil, fmt.Errorf("theauth: SigninNotices.DeviceIDsPerCookie must be at most %d", maxDeviceIDsPerCookie)
	}
	if c.ReportRevokesAPITokens && !env.HasAPITokens {
		return nil, errors.New("theauth: SigninNotices.ReportRevokesAPITokens requires Config.APITokens")
	}
	if c.ReportRevokesConnectedApps && !env.HasConnectedApps {
		return nil, errors.New("theauth: SigninNotices.ReportRevokesConnectedApps requires Config.ConnectedApps")
	}
	if len(c.Secret) > 0 && len(c.Secret) < 32 {
		return nil, errors.New("theauth: SigninNotices.Secret must be at least 32 bytes")
	}
	if len(c.Secret) == 0 && len(env.EncryptionKey) != crypto.AESKeyLen {
		return nil, errors.New("theauth: Config.SigninNotices needs SigninNotices.Secret or a 32 byte Config.EncryptionKey")
	}
	if c.ReportLinkTTL == 0 {
		c.ReportLinkTTL = defaultReportLinkTTL
	}
	if c.DeviceCookieName == "" {
		c.DeviceCookieName = defaultDeviceCookie
	}
	if c.DeviceCookieTTL == 0 {
		c.DeviceCookieTTL = defaultDeviceCookieTTL
	}
	if c.DeviceIDsPerCookie == 0 {
		c.DeviceIDsPerCookie = defaultDeviceIDsPerCookie
	}
	if c.SendTimeout == 0 {
		c.SendTimeout = defaultNoticeSendTimeout
	}
	if c.CloseTimeout == 0 {
		c.CloseTimeout = defaultNoticeCloseTimeout
	}
	if c.ReportRateLimitPerIP == 0 {
		c.ReportRateLimitPerIP = defaultReportRateLimit
	}
	if slices.Contains(env.TakenCookies, c.DeviceCookieName) {
		return nil, errors.New("theauth: SigninNotices.DeviceCookieName must differ from the other cookie names")
	}
	x := &Service{cfg: c, store: store, host: host}
	if err := x.deviceIDPolicy().Validate(c.DeviceCookieName, "/"); err != nil {
		return nil, fmt.Errorf("theauth: SigninNotices.DeviceCookieName: %w", err)
	}
	x.key = Key(c.Secret, env.EncryptionKey)
	return x, nil
}

// Flush waits for every pending delivery, for tests.
func (x *Service) Flush() { x.wg.Wait() }

func (x *Service) enabled(kind string) bool {
	return len(x.cfg.Events) == 0 || slices.Contains(x.cfg.Events, kind)
}

// noticeRequest is the request a sign-in arrived on, carried to the point where it completes.
type noticeRequest struct {
	w         http.ResponseWriter
	ids       []string
	userAgent string
	ip        string
}

type noticeRequestKey struct{}

func (x *Service) deviceIDPolicy() httpsec.CookiePolicy {
	p := x.host.CookiePolicy()
	p.SameSite, p.Partitioned = http.SameSiteLaxMode, false
	return p
}

// carryCookie names the SAML carry cookie, which is path scoped and so cannot keep a __Host- prefix.
func (x *Service) carryCookie() (name, path string) {
	return strings.TrimSuffix(persist.IntentCookieName(x.cfg.DeviceCookieName), "_intent") + samlCarrySuffix, x.host.PathPrefix() + "/saml"
}

func (x *Service) carryPolicy() httpsec.CookiePolicy {
	p := x.deviceIDPolicy().WithSecure(true)
	p.SameSite = http.SameSiteNoneMode
	return p
}

// samlFlowRoute returns "login" or "acs" when r addresses exactly <PathPrefix>/saml/<id>/<leaf>, and
// "" otherwise. The escaped path is matched so an encoded slash cannot forge a segment.
func samlFlowRoute(r *http.Request, pathPrefix string) string {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), pathPrefix+"/saml/")
	// Under a chi sub-router the URL keeps the outer prefix, and RoutePath is what is left to match.
	if rc := chi.RouteContext(r.Context()); !ok && rc != nil {
		rest, ok = strings.CutPrefix(rc.RoutePath, pathPrefix+"/saml/")
	}
	if !ok {
		return ""
	}
	id, leaf, ok := strings.Cut(rest, "/")
	if !ok || (leaf != "login" && leaf != "acs") {
		return ""
	}
	if _, err := httpx.ParseULIDParam(id); err != nil {
		return ""
	}
	return leaf
}

// OnlyCarryCookie is OnlyLoginCookies with this service's carry cookie allowed.
func (x *Service) OnlyCarryCookie(r *http.Request) bool {
	if x == nil {
		return false
	}
	if _, ok := x.host.SAML(); !ok {
		return false
	}
	name, _ := x.carryCookie()
	return OnlyLoginCookies(r, x.host.PathPrefix(), name)
}

// OnlyLoginCookies reports whether r is a SAML ACS post whose only cookies are login cookies: the
// browser bindings and, when set, the carry cookie. They authenticate nothing, so they must not turn
// the IdP's post into a CSRF checked request.
func OnlyLoginCookies(r *http.Request, pathPrefix, carry string) bool {
	if r.Method != http.MethodPost || samlFlowRoute(r, pathPrefix) != "acs" {
		return false
	}
	found := false
	for _, line := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			if pair = strings.TrimSpace(pair); pair == "" {
				continue
			}
			n, _, _ := strings.Cut(pair, "=")
			if n = strings.TrimSpace(n); (carry == "" || n != carry) && !strings.HasPrefix(n, saml.BindingCookiePrefix) {
				return false
			}
			found = true
		}
	}
	return found
}

// Requests puts the request's device ids in the context for the sign-in routes.
func (x *Service) Requests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := x.cfg
		nr := &noticeRequest{w: w, userAgent: r.UserAgent(), ip: x.host.ClientIP(r)}
		if ck, err := r.Cookie(c.DeviceCookieName); err == nil {
			nr.ids = DeviceIDs(ck.Value, c.DeviceIDsPerCookie)
		}
		if ttl, saml := x.host.SAML(); saml {
			x.carryDeviceIDs(w, r, nr, ttl)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), noticeRequestKey{}, nr)))
	})
}

// carryDeviceIDs copies the ids into a SameSite=None cookie when SAML login starts and reads them
// back on the IdP's cross-site post, which carries no Lax cookie. It needs https.
func (x *Service) carryDeviceIDs(w http.ResponseWriter, r *http.Request, nr *noticeRequest, ttl time.Duration) {
	leaf := samlFlowRoute(r, x.host.PathPrefix())
	name, path := x.carryCookie()
	switch {
	case leaf == "login" && len(nr.ids) > 0 && x.host.RequestIsSecure(r):
		if ttl <= 0 {
			ttl = 10 * time.Minute
		}
		x.carryPolicy().Set(w, name, strings.Join(nr.ids, "."), path, time.Now().Add(ttl))
	case leaf == "acs":
		ck, err := r.Cookie(name)
		if err != nil {
			return
		}
		if len(nr.ids) == 0 {
			nr.ids = DeviceIDs(ck.Value, x.cfg.DeviceIDsPerCookie)
		}
		x.carryPolicy().Clear(w, name, path)
	}
}

// Signin runs once per completed sign-in, after any second factor. A signup records the device
// without a notice. It never fails the sign-in. sess may be nil.
func (x *Service) Signin(ctx context.Context, userID models.ULID, sess *models.Session, signup bool) {
	if x == nil {
		return
	}
	nr, _ := ctx.Value(noticeRequestKey{}).(*noticeRequest)
	if nr == nil && (signup || !x.cfg.NotifyWithoutDevice) {
		return
	}
	var ua, ip string
	var deviceHash []byte
	if sess != nil {
		ua, ip = sess.UserAgent, sess.IP
	}
	now := x.host.Now()
	if nr != nil {
		ua, ip = nr.userAgent, nr.ip
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), x.cfg.SendTimeout)
		rec, err := Recognize(sctx, x.store, userID, nr.ids, x.cfg.DeviceIDsPerCookie, now)
		cancel()
		switch {
		case err != nil:
			// An unverifiable device is reported rather than trusted; the cookie is left alone.
			slog.Warn("theauth: signin notice device lookup failed", "user_id", userID.String(), "err", err.Error())
			x.failed(ctx, userID, models.ULID{}, KindNewDeviceSignin, "device_store")
		default:
			x.deviceIDPolicy().Set(nr.w, x.cfg.DeviceCookieName, rec.Cookie, "/", time.Now().Add(x.cfg.DeviceCookieTTL))
			if rec.Known {
				return
			}
			deviceHash = rec.Hash
		}
	}
	if signup || !x.enabled(KindNewDeviceSignin) {
		return
	}
	x.dispatch(ctx, job{
		notice: Notice{ID: ulid.New(), UserID: userID, Kind: KindNewDeviceSignin, At: now, UserAgent: ua, IPPrefix: session.IPPrefix(ip)},
		ip:     ip, link: true, deviceHash: deviceHash,
	})
}

// Notify sends a security notice to a user. It does nothing when the kind is filtered out, and
// returns ErrStorageNotFound for an unknown user.
func (x *Service) Notify(ctx context.Context, userID models.ULID, kind string, details map[string]string) error {
	if kind == "" {
		return errNoticeKind
	}
	if !x.enabled(kind) {
		return nil
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), x.cfg.SendTimeout)
	defer cancel()
	user, err := x.host.UserByID(lctx, userID)
	if err != nil {
		return fmt.Errorf("theauth: security notice: load user: %w", err)
	}
	j := job{
		notice: Notice{ID: ulid.New(), UserID: userID, Kind: kind, At: x.host.Now(), Details: maps.Clone(details)},
		email:  user.Email,
	}
	if md, ok := audit.MetadataFromContext(ctx); ok && x.ownAction(ctx, userID, details, md) {
		j.ip = md.IP
		j.notice.UserAgent, j.notice.IPPrefix = md.UserAgent, session.IPPrefix(md.IP)
	}
	x.dispatch(ctx, j)
	return nil
}

// ownAction reports whether the request behind ctx may be described to the user. It needs a
// positive match and no contradicting one: anyone else's request (an administrator's, a host
// panel's) must not leak its address or device.
func (x *Service) ownAction(ctx context.Context, userID models.ULID, details map[string]string, md audit.AuditMetadata) bool {
	if details["by"] == "admin" {
		return false
	}
	var actors []models.ULID
	if md.ActorUserID != nil {
		actors = append(actors, *md.ActorUserID)
	}
	if u, ok := x.host.UserFromContext(ctx); ok && u != nil {
		actors = append(actors, u.ID)
	}
	if id, ok := models.SelfActorFrom(ctx); ok {
		actors = append(actors, id)
	}
	return len(actors) > 0 && !slices.ContainsFunc(actors, func(id models.ULID) bool { return id != userID })
}

// FromAudit turns the library's own security changes, which all pass through EmitAudit, into
// notices.
func (x *Service) FromAudit(ctx context.Context, action string, target models.TargetRef, md map[string]any) {
	if x == nil {
		return
	}
	var kind string
	var details map[string]string
	userRef := ""
	if target.Type == "user" {
		userRef = target.ID
	}
	switch action {
	case "password.changed":
		kind = KindPasswordChanged
	case "password.admin_reset":
		kind, details = KindPasswordChanged, map[string]string{"by": "admin"}
	case "totp.enrolled":
		kind, details = KindMFAEnabled, map[string]string{"method": "totp"}
	case "totp.disabled":
		kind, details = KindMFADisabled, map[string]string{"method": "totp"}
	case "passkey.registered", "passkey.deleted":
		kind = KindPasskeyAdded
		if action == "passkey.deleted" {
			kind = KindPasskeyRemoved
		}
		userRef, _ = md["user_id"].(string)
		details = map[string]string{"credential_id": target.ID}
	default:
		return
	}
	id, err := oklogulid.ParseStrict(userRef)
	if err != nil {
		return
	}
	if err := x.Notify(ctx, id, kind, details); err != nil {
		slog.Warn("theauth: security notice failed", "user_id", userRef, "kind", kind, "err", err.Error())
		x.failed(ctx, id, models.ULID{}, kind, "user_lookup")
	}
}

type job struct {
	notice     Notice
	ip         string
	email      string
	link       bool
	deviceHash []byte
}

func (x *Service) audit(ctx context.Context, action string, userID, noticeID models.ULID, kind string, extra map[string]any) {
	md := map[string]any{"kind": kind}
	if noticeID != (models.ULID{}) {
		md["notice_id"] = noticeID.String()
	}
	maps.Copy(md, extra)
	x.host.EmitAudit(ctx, action, models.TargetRef{Type: "user", ID: userID.String()}, md)
}

func (x *Service) failed(ctx context.Context, userID, noticeID models.ULID, kind, reason string) {
	x.audit(ctx, "signin.notice_failed", userID, noticeID, kind, map[string]any{"reason": reason})
}

// dispatch delivers off the request path, so a slow or broken channel never delays or fails the
// action that caused the notice.
func (x *Service) dispatch(ctx context.Context, j job) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		slog.Warn("theauth: security notice dropped during shutdown", "user_id", j.notice.UserID.String())
		return
	}
	x.wg.Add(1)
	bg := context.WithoutCancel(ctx)
	go func() {
		defer x.wg.Done()
		x.run(bg, j)
	}()
}

func (x *Service) run(bg context.Context, j job) {
	n := j.notice
	ctx, cancel := context.WithTimeout(bg, x.cfg.SendTimeout)
	defer cancel()
	done := make(chan string, 1)
	// A second goroutine lets the timeout hold even against a channel that ignores ctx. It stays in
	// the wait group so Close never returns under it; run's own count makes this Add safe.
	x.wg.Add(1)
	x.sending.Add(1)
	go func() {
		defer x.wg.Done()
		defer x.sending.Add(-1)
		reason := "panic"
		defer func() {
			if r := recover(); r != nil {
				slog.Error("theauth: security notice panicked", "user_id", n.UserID.String(), "kind", n.Kind)
			}
			done <- reason
		}()
		reason = x.send(ctx, j)
	}()
	var reason string
	select {
	case reason = <-done:
	case <-ctx.Done():
		reason = "timeout"
	}
	if reason == "" {
		x.audit(bg, "signin.notice_sent", n.UserID, n.ID, n.Kind, nil)
	} else {
		slog.Warn("theauth: security notice not delivered", "user_id", n.UserID.String(), "kind", n.Kind, "reason", reason)
		x.failed(bg, n.UserID, n.ID, n.Kind, reason)
	}
	if j.link {
		x.sweep(bg)
	}
}

// send builds and delivers one notice and returns "" or why it failed. Delivery errors are not
// logged: they often repeat the address or the link.
func (x *Service) send(ctx context.Context, j job) string {
	n := j.notice
	n.Details = maps.Clone(n.Details)
	if j.link {
		url, err := x.newReportLink(ctx, n, j.deviceHash)
		if err != nil {
			slog.Warn("theauth: signin report link failed", "user_id", n.UserID.String(), "err", err.Error())
			x.failed(ctx, n.UserID, n.ID, n.Kind, "report_store")
		}
		n.ReportURL = url
	}
	if x.cfg.Location != nil && j.ip != "" {
		n.Location = x.cfg.Location(ctx, j.ip)
	}
	if x.cfg.Notify != nil {
		if err := x.cfg.Notify(ctx, n); err != nil {
			return "delivery"
		}
		return ""
	}
	to := j.email
	if to == "" {
		user, err := x.host.UserByID(ctx, n.UserID)
		if err != nil {
			return "user_lookup"
		}
		to = user.Email
	}
	if to == "" {
		return "no_email"
	}
	device := ""
	if n.UserAgent != "" {
		device = session.DeviceLabel(n.UserAgent)
	}
	subject, body := Mail(Message{
		Kind: n.Kind, At: n.At, Device: device, IPPrefix: n.IPPrefix, Location: n.Location,
		ReportURL: n.ReportURL, LinkTTL: x.cfg.ReportLinkTTL,
	})
	if err := x.host.SendMail(ctx, to, subject, body); err != nil {
		return "delivery"
	}
	return ""
}

func (x *Service) newReportLink(ctx context.Context, n Notice, deviceHash []byte) (string, error) {
	tok, err := NewReportToken(x.key, n.ID, n.UserID)
	if err != nil {
		return "", err
	}
	ua := n.UserAgent
	if len(ua) > maxStoredUserAgent {
		ua = ua[:maxStoredUserAgent]
	}
	if err := x.store.CreateSigninReport(ctx, models.SigninReport{
		ID: n.ID, UserID: n.UserID, TokenHash: crypto.HashToken(tok), DeviceHash: deviceHash,
		UserAgent: strings.ToValidUTF8(ua, ""), IPPrefix: n.IPPrefix, CreatedAt: n.At, ExpiresAt: n.At.Add(x.cfg.ReportLinkTTL),
	}); err != nil {
		return "", err
	}
	return strings.TrimSuffix(x.host.BaseURL(), "/") + x.host.PathPrefix() + reportPath + "?token=" + tok, nil
}

// sweep drops expired links and devices whose cookie can no longer exist.
func (x *Service) sweep(bg context.Context) {
	ctx, cancel := context.WithTimeout(bg, x.cfg.SendTimeout)
	defer cancel()
	now := x.host.Now()
	if _, err := x.store.DeleteExpiredSigninReports(ctx, now); err != nil {
		slog.Warn("theauth: sweep signin reports failed", "err", err.Error())
	}
	if _, err := x.store.DeleteStaleKnownDevices(ctx, now.Add(-x.cfg.DeviceCookieTTL)); err != nil {
		slog.Warn("theauth: sweep known devices failed", "err", err.Error())
	}
}

// Close stops new deliveries and waits up to CloseTimeout for pending ones, including sends that
// outlived SendTimeout because their channel ignored ctx.
func (x *Service) Close() {
	if x == nil {
		return
	}
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()
	done := make(chan struct{})
	go func() {
		x.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(x.cfg.CloseTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		slog.Warn("theauth: closing with security notice sends still running", "running", x.sending.Load(), "waited", x.cfg.CloseTimeout)
	}
}

// Mount wires the report routes.
func (x *Service) Mount(r chi.Router) {
	if x == nil {
		return
	}
	limit := x.host.RateLimitByIP(x.cfg.ReportRateLimitPerIP)
	r.With(limit).Get(reportPath, x.handleReportPage)
	r.With(limit).Post(reportPath, x.handleReport)
}

// liveReport returns the unused, unexpired report a token was signed for, or errReportInvalid.
func (x *Service) liveReport(ctx context.Context, token string) (*models.SigninReport, error) {
	if !PlausibleToken(token) {
		return nil, errReportInvalid
	}
	rec, err := x.store.SigninReportByTokenHash(ctx, crypto.HashToken(token))
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil, errReportInvalid
	}
	if err != nil {
		return nil, err
	}
	if rec.UsedAt != nil || !rec.ExpiresAt.After(x.host.Now()) || !VerifyReportToken(x.key, token, rec.ID, rec.UserID) {
		return nil, errReportInvalid
	}
	return rec, nil
}

// revokeReported ends everything the report covers and adds what it revoked to out. Revoking twice
// is harmless.
func (x *Service) revokeReported(ctx context.Context, userID models.ULID, out *Report) error {
	h := x.host
	// A pending address change goes first so it cannot be confirmed mid report, then devices so a
	// refresh racing with this cannot mint a new session.
	errs := []error{h.DropPendingEmailChange(ctx, userID), h.EndRememberedDevices(ctx, userID, persist.ReasonReported)}
	errs = append(errs, h.RevokeUserSessions(ctx, userID))
	errs = append(errs, h.RevokeTrustedDevices(ctx, userID))
	// Sessions are gone by now, so no new request can mint a token or approve an app.
	if x.cfg.ReportRevokesAPITokens {
		n, err := h.RevokeOwnerAPITokens(ctx, userID)
		out.APITokensRevoked += n
		errs = append(errs, err)
	}
	if x.cfg.ReportRevokesConnectedApps {
		errs = append(errs, x.revokeReportedApps(ctx, userID, out))
	}
	return errors.Join(errs...)
}

// revokeReportedApps ends every grant of the user, a live refresh token or not: pending codes,
// device and CIBA grants and access tokens count, and a user wide watermark covers what no row names.
func (x *Service) revokeReportedApps(ctx context.Context, userID models.ULID, out *Report) error {
	ids, err := x.host.RevokeAllConnectedApps(ctx, userID)
	for _, id := range ids {
		if !slices.Contains(out.ConnectedAppsRevoked, id) {
			out.ConnectedAppsRevoked = append(out.ConnectedAppsRevoked, id)
		}
	}
	return err
}

// reportScope names, for the report pages, the credentials beyond sessions that a report revokes
// and those it leaves alone.
func (x *Service) reportScope() PageData {
	var revoked, kept []string
	add := func(on, present bool, what string) {
		switch {
		case on:
			revoked = append(revoked, what)
		case present:
			kept = append(kept, what)
		}
	}
	add(x.cfg.ReportRevokesAPITokens, x.host.HasAPITokens(), "API tokens")
	add(x.cfg.ReportRevokesConnectedApps, x.host.HasAuthorizationServer(), "connected app access")
	return PageData{Revoked: strings.Join(revoked, ", "), Kept: strings.Join(kept, ", ")}
}

// reportNotMe signs the user out everywhere. The link is spent only after every revocation worked,
// so a partial failure can be retried.
func (x *Service) reportNotMe(ctx context.Context, token string) error {
	rec, err := x.liveReport(ctx, token)
	if err != nil {
		return err
	}
	user, err := x.host.UserByID(ctx, rec.UserID)
	if errors.Is(err, models.ErrStorageNotFound) {
		return errReportInvalid
	}
	if err != nil {
		return err
	}
	report := Report{
		NoticeID: rec.ID, UserID: rec.UserID, SignedInAt: rec.CreatedAt,
		UserAgent: rec.UserAgent, IPPrefix: rec.IPPrefix,
	}
	errs := []error{x.revokeReported(ctx, rec.UserID, &report)}
	if len(rec.DeviceHash) > 0 {
		errs = append(errs, x.store.ForgetKnownDevice(ctx, rec.UserID, rec.DeviceHash))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("theauth: report sign-in: revoke: %w", err)
	}
	now := x.host.Now()
	if _, err := x.store.ConsumeSigninReport(ctx, rec.TokenHash, now); err != nil {
		if errors.Is(err, models.ErrStorageNotFound) {
			return errReportInvalid
		}
		return fmt.Errorf("theauth: report sign-in: consume link: %w", err)
	}
	// A second sweep catches what a request already past authentication wrote during the first. The
	// link is spent, so a failure here cannot be retried through it and is recorded instead.
	reported := map[string]any{"notice_id": rec.ID.String()}
	if err := x.revokeReported(ctx, rec.UserID, &report); err != nil {
		slog.Error("theauth: signin report second sweep failed", "user_id", rec.UserID.String(), "err", err.Error())
		reported["resweep_failed"] = true
	}
	if x.cfg.ReportRevokesAPITokens {
		reported["api_tokens_revoked"] = report.APITokensRevoked
	}
	if x.cfg.ReportRevokesConnectedApps {
		reported["connected_apps_revoked"] = len(report.ConnectedAppsRevoked)
	}
	// session.revoked carries the revocation to open streams, event sinks and shared signals.
	x.host.EmitAudit(ctx, "session.revoked", models.TargetRef{Type: "user", ID: rec.UserID.String()}, map[string]any{"via": "signin_report"})
	x.host.EmitAudit(ctx, "signin.reported_not_me", models.TargetRef{Type: "user", ID: rec.UserID.String()}, reported)
	report.ReportedAt = now
	x.host.ReportedNotMe(ctx, user, report)
	return nil
}

// handleReportPage renders the confirm page. It changes nothing, so mail scanners that follow links
// cannot sign anyone out.
func (x *Service) handleReportPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	rec, err := x.liveReport(r.Context(), token)
	switch {
	case errors.Is(err, errReportInvalid):
		WritePage(w, http.StatusGone, PageInvalid, PageData{})
	case err != nil:
		slog.Error("theauth: signin report lookup failed", "err", err.Error())
		WritePage(w, http.StatusInternalServerError, PageError, PageData{})
	default:
		data := x.reportScope()
		data.Token, data.At = token, rec.CreatedAt.UTC().Format(time.RFC1123)
		data.Device, data.IPPrefix = session.DeviceLabel(rec.UserAgent), rec.IPPrefix
		WritePage(w, http.StatusOK, PageConfirm, data)
	}
}

// handleReport answers a form post with a page and a JSON post with JSON.
func (x *Service) handleReport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, reportBodyLimit)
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
	err := x.reportNotMe(context.WithoutCancel(r.Context()), token)
	status, page := http.StatusOK, PageDone
	switch {
	case errors.Is(err, errReportInvalid):
		status, page = http.StatusGone, PageInvalid
	case err != nil:
		slog.Error("theauth: signin report failed", "err", err.Error())
		status, page = http.StatusInternalServerError, PageError
	}
	if !asJSON {
		var data PageData
		if status == http.StatusOK {
			data = x.reportScope()
		}
		WritePage(w, status, page, data)
		return
	}
	SetPageHeaders(w.Header())
	switch status {
	case http.StatusOK:
		httpx.WriteJSON(w, status, map[string]bool{"ok": true})
	case http.StatusGone:
		x.host.WriteError(w, r, status, CodeReportLinkInvalid, "report link is invalid, used or expired")
	default:
		x.host.WriteError(w, r, status, "internal", "internal error")
	}
}
