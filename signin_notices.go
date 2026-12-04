package theauth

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
	"github.com/glincker/theauth-go/v2/internal/doctor"
	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/session"
	"github.com/glincker/theauth-go/v2/internal/signinnotice"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
)

// SigninNoticesConfig turns on sign-in and security notices. A completed sign-in from a device the
// user has not used before sends a notice with a "this was not me" link, and security changes
// (password, second factor, passkeys) send a notice. Nil (the default) changes nothing. Storage
// must implement KnownDeviceStorage. See docs/signin-notices.md.
type SigninNoticesConfig struct {
	// Notify delivers a notice. When nil a plain text mail goes to the user through
	// Config.EmailSender. It must honor ctx; delivery is given up after SendTimeout.
	Notify func(ctx context.Context, n SigninNotice) error
	// Events limits which kinds are sent. Empty sends every kind.
	Events []SigninNoticeKind
	// ReportLinkTTL is how long a "this was not me" link works (default 7 days).
	ReportLinkTTL time.Duration
	// Secret signs report links, at least 32 bytes and shared by every instance. When empty a key
	// is derived from Config.EncryptionKey; one of the two is required.
	Secret []byte
	// DeviceCookieName is the cookie that recognizes a browser (default "theauth_device_id").
	DeviceCookieName string
	// DeviceCookieTTL is how long an unused device stays recognized (default 400 days).
	DeviceCookieTTL time.Duration
	// DeviceIDsPerCookie is how many accounts one browser stays recognized for (default 5, at most 10).
	DeviceIDsPerCookie int
	// Location optionally describes a client address for the notice. It runs off the request path
	// and receives the full address; only its answer and the address prefix go into the notice.
	Location func(ctx context.Context, ip string) string
	// NotifyWithoutDevice treats a sign-in made through the Go API, with no request and so no
	// device cookie, as coming from a new device. Default false.
	NotifyWithoutDevice bool
	// SendTimeout bounds one delivery, and the device lookup on the sign-in path (default 10s).
	SendTimeout time.Duration
	// CloseTimeout bounds how long Close waits for sends still running, for example through a Notify
	// that ignores ctx (default 30s).
	CloseTimeout time.Duration
	// ReportRateLimitPerIP is the per-IP per-minute budget of the report endpoint (default 10).
	ReportRateLimitPerIP int
	// ReportRevokesAPITokens makes a report also revoke the user's API tokens, so a token minted
	// through the reported sign-in stops working. Needs Config.APITokens. Default false.
	ReportRevokesAPITokens bool
	// ReportRevokesConnectedApps makes a report also run RevokeAllConnectedApps for the user. Needs
	// Config.ConnectedApps. Default false.
	ReportRevokesConnectedApps bool
}

// SigninNoticeKind names what a notice is about. Hosts may pass their own kinds to
// NotifySecurityEvent.
type SigninNoticeKind string

// The notice kinds. The strings are stable.
const (
	NoticeNewDeviceSignin SigninNoticeKind = "new_device_signin"
	NoticePasswordChanged SigninNoticeKind = "password_changed"
	NoticeMFAEnabled      SigninNoticeKind = "mfa_enabled"
	NoticeMFADisabled     SigninNoticeKind = "mfa_disabled"
	NoticePasskeyAdded    SigninNoticeKind = "passkey_added"
	NoticePasskeyRemoved  SigninNoticeKind = "passkey_removed"
	NoticeEmailChanged    SigninNoticeKind = "email_changed"
)

// SigninNotice is one notice to deliver to a user.
type SigninNotice struct {
	ID     ULID             `json:"id"`
	UserID ULID             `json:"userId"`
	Kind   SigninNoticeKind `json:"kind"`
	At     time.Time        `json:"at"`
	// UserAgent is the caller supplied header; treat it as untrusted text.
	UserAgent string `json:"userAgent,omitempty"`
	// IPPrefix is the client address masked to /24 (IPv4) or /48 (IPv6).
	IPPrefix string `json:"ipPrefix,omitempty"`
	Location string `json:"location,omitempty"`
	// ReportURL is the "this was not me" link, set on new device sign-ins only. It is a bearer
	// credential that signs the user out everywhere: deliver it to the user and do not log it.
	ReportURL string            `json:"reportUrl,omitempty"`
	Details   map[string]string `json:"details,omitempty"`
}

// SigninReport describes a sign-in the user reported as not theirs.
type SigninReport struct {
	NoticeID   ULID
	UserID     ULID
	SignedInAt time.Time
	ReportedAt time.Time
	UserAgent  string
	IPPrefix   string
	// APITokensRevoked counts the API tokens this report revoked (ReportRevokesAPITokens).
	APITokensRevoked int
	// ConnectedAppsRevoked lists the client ids this report revoked (ReportRevokesConnectedApps).
	ConnectedAppsRevoked []string
}

// CodeReportLinkInvalid is returned, with status 410, for a report link that is unknown, used or expired.
const CodeReportLinkInvalid = "report_link_invalid"

// DoctorSigninNoticesNoDelivery reports sign-in notices that have no way to reach the user.
const DoctorSigninNoticesNoDelivery = doctor.DoctorSigninNoticesNoDelivery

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

type noticeExt struct {
	cfg    SigninNoticesConfig
	store  KnownDeviceStorage
	key    []byte
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
	// sending counts channel calls that have not returned.
	sending atomic.Int64
}

func (x *noticeExt) enabled(kind SigninNoticeKind) bool {
	return len(x.cfg.Events) == 0 || slices.Contains(x.cfg.Events, kind)
}

// setupSigninNotices validates Config.SigninNotices. It runs after the features that own cookies.
func (a *TheAuth) setupSigninNotices(cfg *Config) error {
	if cfg.SigninNotices == nil {
		return nil
	}
	c := *cfg.SigninNotices
	c.Events = slices.Clone(c.Events)
	store, ok := cfg.storageRaw.(KnownDeviceStorage)
	if !ok {
		return missingCapability("KnownDeviceStorage (required by Config.SigninNotices)")
	}
	if c.ReportLinkTTL < 0 || c.DeviceCookieTTL < 0 || c.SendTimeout < 0 || c.CloseTimeout < 0 || c.DeviceIDsPerCookie < 0 || c.ReportRateLimitPerIP < 0 {
		return errors.New("theauth: Config.SigninNotices durations and limits must not be negative")
	}
	if c.DeviceIDsPerCookie > maxDeviceIDsPerCookie {
		return fmt.Errorf("theauth: SigninNotices.DeviceIDsPerCookie must be at most %d", maxDeviceIDsPerCookie)
	}
	if c.ReportRevokesAPITokens && cfg.APITokens == nil {
		return errors.New("theauth: SigninNotices.ReportRevokesAPITokens requires Config.APITokens")
	}
	if c.ReportRevokesConnectedApps && cfg.ConnectedApps == nil {
		return errors.New("theauth: SigninNotices.ReportRevokesConnectedApps requires Config.ConnectedApps")
	}
	if len(c.Secret) > 0 && len(c.Secret) < 32 {
		return errors.New("theauth: SigninNotices.Secret must be at least 32 bytes")
	}
	if len(c.Secret) == 0 && len(cfg.EncryptionKey) != crypto.AESKeyLen {
		return errors.New("theauth: Config.SigninNotices needs SigninNotices.Secret or a 32 byte Config.EncryptionKey")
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
	taken := []string{a.cookieName, a.deviceCookie}
	if a.persist != nil {
		taken = append(taken, a.persist.cookie, a.persist.intent)
	}
	if slices.Contains(taken, c.DeviceCookieName) {
		return errors.New("theauth: SigninNotices.DeviceCookieName must differ from the other cookie names")
	}
	if err := a.deviceIDPolicy().Validate(c.DeviceCookieName, "/"); err != nil {
		return fmt.Errorf("theauth: SigninNotices.DeviceCookieName: %w", err)
	}
	a.notices = &noticeExt{cfg: c, store: store, key: signinnotice.Key(c.Secret, cfg.EncryptionKey)}
	return nil
}

// noticeRequest is the request a sign-in arrived on, carried to the point where it completes.
type noticeRequest struct {
	w         http.ResponseWriter
	ids       []string
	userAgent string
	ip        string
}

type noticeRequestKey struct{}

func (a *TheAuth) deviceIDPolicy() httpsec.CookiePolicy {
	p := a.cookiePolicy
	p.SameSite, p.Partitioned = http.SameSiteLaxMode, false
	return p
}

// carryCookie names the SAML carry cookie, which is path scoped and so cannot keep a __Host- prefix.
func (a *TheAuth) carryCookie() (name, path string) {
	return strings.TrimSuffix(intentCookieName(a.notices.cfg.DeviceCookieName), "_intent") + samlCarrySuffix, a.pathPrefix + "/saml"
}

func (a *TheAuth) carryPolicy() httpsec.CookiePolicy {
	p := a.deviceIDPolicy().WithSecure(true)
	p.SameSite = http.SameSiteNoneMode
	return p
}

// samlFlowRoute returns "login" or "acs" when r addresses exactly <PathPrefix>/saml/<id>/<leaf>, and
// "" otherwise. The escaped path is matched so an encoded slash cannot forge a segment.
func (a *TheAuth) samlFlowRoute(r *http.Request) string {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), a.pathPrefix+"/saml/")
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

// onlyCarryCookie reports whether r is a SAML ACS post whose only cookie is the carry cookie. That
// cookie authenticates nothing, so it must not turn the IdP's post into a CSRF checked request.
func (a *TheAuth) onlyCarryCookie(r *http.Request) bool {
	if a.notices == nil || a.samlCfg == nil || r.Method != http.MethodPost || a.samlFlowRoute(r) != "acs" {
		return false
	}
	name, _ := a.carryCookie()
	found := false
	for _, line := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			if pair = strings.TrimSpace(pair); pair == "" {
				continue
			}
			if n, _, _ := strings.Cut(pair, "="); strings.TrimSpace(n) != name {
				return false
			}
			found = true
		}
	}
	return found
}

// noticeRequests puts the request's device ids in the context for the sign-in routes.
func (a *TheAuth) noticeRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := a.notices.cfg
		nr := &noticeRequest{w: w, userAgent: r.UserAgent(), ip: a.clientIPOf(r)}
		if ck, err := r.Cookie(c.DeviceCookieName); err == nil {
			nr.ids = signinnotice.DeviceIDs(ck.Value, c.DeviceIDsPerCookie)
		}
		if a.samlCfg != nil {
			a.carryDeviceIDs(w, r, nr)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), noticeRequestKey{}, nr)))
	})
}

// carryDeviceIDs copies the ids into a SameSite=None cookie when SAML login starts and reads them
// back on the IdP's cross-site post, which carries no Lax cookie. It needs https.
func (a *TheAuth) carryDeviceIDs(w http.ResponseWriter, r *http.Request, nr *noticeRequest) {
	leaf := a.samlFlowRoute(r)
	name, path := a.carryCookie()
	switch {
	case leaf == "login" && len(nr.ids) > 0 && a.requestIsSecure(r):
		ttl := a.samlCfg.AuthnRequestTTL
		if ttl <= 0 {
			ttl = 10 * time.Minute
		}
		a.carryPolicy().Set(w, name, strings.Join(nr.ids, "."), path, time.Now().Add(ttl))
	case leaf == "acs":
		ck, err := r.Cookie(name)
		if err != nil {
			return
		}
		if len(nr.ids) == 0 {
			nr.ids = signinnotice.DeviceIDs(ck.Value, a.notices.cfg.DeviceIDsPerCookie)
		}
		a.carryPolicy().Clear(w, name, path)
	}
}

// noticeSignin runs once per completed sign-in, after any second factor. A signup records the
// device without a notice. It never fails the sign-in. sess may be nil.
func (a *TheAuth) noticeSignin(ctx context.Context, userID ULID, sess *Session, signup bool) {
	x := a.notices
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
	now := a.sessionSvc.Now()
	if nr != nil {
		ua, ip = nr.userAgent, nr.ip
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), x.cfg.SendTimeout)
		rec, err := signinnotice.Recognize(sctx, x.store, userID, nr.ids, x.cfg.DeviceIDsPerCookie, now)
		cancel()
		switch {
		case err != nil:
			// An unverifiable device is reported rather than trusted; the cookie is left alone.
			slog.Warn("theauth: signin notice device lookup failed", "user_id", userID.String(), "err", err.Error())
			a.noticeFailed(ctx, userID, ULID{}, NoticeNewDeviceSignin, "device_store")
		default:
			a.deviceIDPolicy().Set(nr.w, x.cfg.DeviceCookieName, rec.Cookie, "/", time.Now().Add(x.cfg.DeviceCookieTTL))
			if rec.Known {
				return
			}
			deviceHash = rec.Hash
		}
	}
	if signup || !x.enabled(NoticeNewDeviceSignin) {
		return
	}
	a.dispatchNotice(ctx, noticeJob{
		notice: SigninNotice{ID: ulid.New(), UserID: userID, Kind: NoticeNewDeviceSignin, At: now, UserAgent: ua, IPPrefix: session.IPPrefix(ip)},
		ip:     ip, link: true, deviceHash: deviceHash,
	})
}

// NotifySecurityEvent sends a security notice to a user through the SigninNotices channel, for
// changes the host makes itself such as NoticeEmailChanged. Request facts come from the context
// audit metadata and are included only when the signed in user in ctx or AuditMetadata.ActorUserID
// is that user, neither names anyone else and details["by"] is not "admin". The default mail goes to the address stored when this is called. Delivery runs in
// the background and its failures are audited, not returned. It does nothing when notices are off
// or the kind is filtered out, and returns ErrStorageNotFound for an unknown user.
func (a *TheAuth) NotifySecurityEvent(ctx context.Context, userID ULID, kind SigninNoticeKind, details map[string]string) error {
	x := a.notices
	if x == nil {
		return nil
	}
	if kind == "" {
		return errNoticeKind
	}
	if !x.enabled(kind) {
		return nil
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), x.cfg.SendTimeout)
	defer cancel()
	user, err := a.storage.UserByID(lctx, userID)
	if err != nil {
		return fmt.Errorf("theauth: security notice: load user: %w", err)
	}
	job := noticeJob{
		notice: SigninNotice{ID: ulid.New(), UserID: userID, Kind: kind, At: a.sessionSvc.Now(), Details: maps.Clone(details)},
		email:  user.Email,
	}
	if md, ok := audit.MetadataFromContext(ctx); ok && ownAction(ctx, userID, details, md) {
		job.ip = md.IP
		job.notice.UserAgent, job.notice.IPPrefix = md.UserAgent, session.IPPrefix(md.IP)
	}
	a.dispatchNotice(ctx, job)
	return nil
}

// ownAction reports whether the request behind ctx may be described to the user. It needs a
// positive match and no contradicting one: anyone else's request (an administrator's, a host
// panel's) must not leak its address or device.
func ownAction(ctx context.Context, userID ULID, details map[string]string, md AuditMetadata) bool {
	if details["by"] == "admin" {
		return false
	}
	var actors []ULID
	if md.ActorUserID != nil {
		actors = append(actors, *md.ActorUserID)
	}
	if u, ok := UserFromContext(ctx); ok && u != nil {
		actors = append(actors, u.ID)
	}
	if id, ok := models.SelfActorFrom(ctx); ok {
		actors = append(actors, id)
	}
	return len(actors) > 0 && !slices.ContainsFunc(actors, func(id ULID) bool { return id != userID })
}

// noticeFromAudit turns the library's own security changes, which all pass through EmitAudit, into
// notices.
func (a *TheAuth) noticeFromAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	if a.notices == nil {
		return
	}
	var kind SigninNoticeKind
	var details map[string]string
	userRef := ""
	if target.Type == "user" {
		userRef = target.ID
	}
	switch action {
	case "password.changed":
		kind = NoticePasswordChanged
	case "password.admin_reset":
		kind, details = NoticePasswordChanged, map[string]string{"by": "admin"}
	case "totp.enrolled":
		kind, details = NoticeMFAEnabled, map[string]string{"method": "totp"}
	case "totp.disabled":
		kind, details = NoticeMFADisabled, map[string]string{"method": "totp"}
	case "passkey.registered", "passkey.deleted":
		kind = NoticePasskeyAdded
		if action == "passkey.deleted" {
			kind = NoticePasskeyRemoved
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
	if err := a.NotifySecurityEvent(ctx, id, kind, details); err != nil {
		slog.Warn("theauth: security notice failed", "user_id", userRef, "kind", string(kind), "err", err.Error())
		a.noticeFailed(ctx, id, ULID{}, kind, "user_lookup")
	}
}

type noticeJob struct {
	notice     SigninNotice
	ip         string
	email      string
	link       bool
	deviceHash []byte
}

func (a *TheAuth) noticeAudit(ctx context.Context, action string, userID, noticeID ULID, kind SigninNoticeKind, extra map[string]any) {
	md := map[string]any{"kind": string(kind)}
	if noticeID != (ULID{}) {
		md["notice_id"] = noticeID.String()
	}
	maps.Copy(md, extra)
	a.EmitAudit(ctx, action, TargetRef{Type: "user", ID: userID.String()}, md)
}

func (a *TheAuth) noticeFailed(ctx context.Context, userID, noticeID ULID, kind SigninNoticeKind, reason string) {
	a.noticeAudit(ctx, "signin.notice_failed", userID, noticeID, kind, map[string]any{"reason": reason})
}

// dispatchNotice delivers off the request path, so a slow or broken channel never delays or fails
// the action that caused the notice.
func (a *TheAuth) dispatchNotice(ctx context.Context, job noticeJob) {
	x := a.notices
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		slog.Warn("theauth: security notice dropped during shutdown", "user_id", job.notice.UserID.String())
		return
	}
	x.wg.Add(1)
	bg := context.WithoutCancel(ctx)
	go func() {
		defer x.wg.Done()
		a.runNotice(bg, job)
	}()
}

func (a *TheAuth) runNotice(bg context.Context, job noticeJob) {
	x, n := a.notices, job.notice
	ctx, cancel := context.WithTimeout(bg, x.cfg.SendTimeout)
	defer cancel()
	done := make(chan string, 1)
	// A second goroutine lets the timeout hold even against a channel that ignores ctx. It stays in
	// the wait group so Close never returns under it; runNotice's own count makes this Add safe.
	x.wg.Add(1)
	x.sending.Add(1)
	go func() {
		defer x.wg.Done()
		defer x.sending.Add(-1)
		reason := "panic"
		defer func() {
			if r := recover(); r != nil {
				slog.Error("theauth: security notice panicked", "user_id", n.UserID.String(), "kind", string(n.Kind))
			}
			done <- reason
		}()
		reason = a.sendNotice(ctx, job)
	}()
	var reason string
	select {
	case reason = <-done:
	case <-ctx.Done():
		reason = "timeout"
	}
	if reason == "" {
		a.noticeAudit(bg, "signin.notice_sent", n.UserID, n.ID, n.Kind, nil)
	} else {
		slog.Warn("theauth: security notice not delivered", "user_id", n.UserID.String(), "kind", string(n.Kind), "reason", reason)
		a.noticeFailed(bg, n.UserID, n.ID, n.Kind, reason)
	}
	if job.link {
		a.sweepNotices(bg)
	}
}

// sendNotice builds and delivers one notice and returns "" or why it failed. Delivery errors are
// not logged: they often repeat the address or the link.
func (a *TheAuth) sendNotice(ctx context.Context, job noticeJob) string {
	x, n := a.notices, job.notice
	n.Details = maps.Clone(n.Details)
	if job.link {
		url, err := a.newReportLink(ctx, n, job.deviceHash)
		if err != nil {
			slog.Warn("theauth: signin report link failed", "user_id", n.UserID.String(), "err", err.Error())
			a.noticeFailed(ctx, n.UserID, n.ID, n.Kind, "report_store")
		}
		n.ReportURL = url
	}
	if x.cfg.Location != nil && job.ip != "" {
		n.Location = x.cfg.Location(ctx, job.ip)
	}
	if x.cfg.Notify != nil {
		if err := x.cfg.Notify(ctx, n); err != nil {
			return "delivery"
		}
		return ""
	}
	to := job.email
	if to == "" {
		user, err := a.storage.UserByID(ctx, n.UserID)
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
	subject, body := signinnotice.Mail(signinnotice.Message{
		Kind: string(n.Kind), At: n.At, Device: device, IPPrefix: n.IPPrefix, Location: n.Location,
		ReportURL: n.ReportURL, LinkTTL: x.cfg.ReportLinkTTL,
	})
	if err := a.emailSender.Send(ctx, to, subject, body); err != nil {
		return "delivery"
	}
	return ""
}

func (a *TheAuth) newReportLink(ctx context.Context, n SigninNotice, deviceHash []byte) (string, error) {
	x := a.notices
	tok, err := signinnotice.NewReportToken(x.key, n.ID, n.UserID)
	if err != nil {
		return "", err
	}
	ua := n.UserAgent
	if len(ua) > maxStoredUserAgent {
		ua = ua[:maxStoredUserAgent]
	}
	if err := x.store.CreateSigninReport(ctx, SigninReportRecord{
		ID: n.ID, UserID: n.UserID, TokenHash: crypto.HashToken(tok), DeviceHash: deviceHash,
		UserAgent: strings.ToValidUTF8(ua, ""), IPPrefix: n.IPPrefix, CreatedAt: n.At, ExpiresAt: n.At.Add(x.cfg.ReportLinkTTL),
	}); err != nil {
		return "", err
	}
	return strings.TrimSuffix(a.baseURL, "/") + a.pathPrefix + reportPath + "?token=" + tok, nil
}

// sweepNotices drops expired links and devices whose cookie can no longer exist.
func (a *TheAuth) sweepNotices(bg context.Context) {
	x := a.notices
	ctx, cancel := context.WithTimeout(bg, x.cfg.SendTimeout)
	defer cancel()
	now := a.sessionSvc.Now()
	if _, err := x.store.DeleteExpiredSigninReports(ctx, now); err != nil {
		slog.Warn("theauth: sweep signin reports failed", "err", err.Error())
	}
	if _, err := x.store.DeleteStaleKnownDevices(ctx, now.Add(-x.cfg.DeviceCookieTTL)); err != nil {
		slog.Warn("theauth: sweep known devices failed", "err", err.Error())
	}
}

// closeNotices stops new deliveries and waits up to CloseTimeout for pending ones, including sends
// that outlived SendTimeout because their channel ignored ctx.
func (a *TheAuth) closeNotices() {
	x := a.notices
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

func (a *TheAuth) mountSigninNotices(r chi.Router) {
	if a.notices == nil {
		return
	}
	limit := a.RateLimitByIP(a.notices.cfg.ReportRateLimitPerIP)
	r.With(limit).Get(reportPath, a.handleReportPage)
	r.With(limit).Post(reportPath, a.handleReport)
}

// liveReport returns the unused, unexpired report a token was signed for, or errReportInvalid.
func (a *TheAuth) liveReport(ctx context.Context, token string) (*SigninReportRecord, error) {
	if !signinnotice.PlausibleToken(token) {
		return nil, errReportInvalid
	}
	rec, err := a.notices.store.SigninReportByTokenHash(ctx, crypto.HashToken(token))
	if errors.Is(err, ErrStorageNotFound) {
		return nil, errReportInvalid
	}
	if err != nil {
		return nil, err
	}
	if rec.UsedAt != nil || !rec.ExpiresAt.After(a.sessionSvc.Now()) || !signinnotice.VerifyReportToken(a.notices.key, token, rec.ID, rec.UserID) {
		return nil, errReportInvalid
	}
	return rec, nil
}

// revokeReported ends everything the report covers and adds what it revoked to out. Revoking
// twice is harmless.
func (a *TheAuth) revokeReported(ctx context.Context, userID ULID, out *SigninReport) error {
	// A pending address change goes first so it cannot be confirmed mid report, then devices so a
	// refresh racing with this cannot mint a new session.
	errs := []error{a.dropPendingEmailChange(ctx, userID), a.endFamiliesForUser(ctx, userID, persist.ReasonReported)}
	errs = append(errs, a.storage.RevokeUserSessions(ctx, userID))
	if a.devices != nil {
		_, err := a.devices.RevokeAll(ctx, userID)
		errs = append(errs, err)
	}
	// Sessions are gone by now, so no new request can mint a token or approve an app.
	if a.notices.cfg.ReportRevokesAPITokens {
		n, err := a.RevokeOwnerAPITokens(ctx, userID)
		out.APITokensRevoked += n
		errs = append(errs, err)
	}
	if a.notices.cfg.ReportRevokesConnectedApps {
		errs = append(errs, a.revokeReportedApps(ctx, userID, out))
	}
	return errors.Join(errs...)
}

// revokeReportedApps ends every grant of the user, a live refresh token or not: pending codes,
// device and CIBA grants and access tokens count, and a user wide watermark covers what no row names.
func (a *TheAuth) revokeReportedApps(ctx context.Context, userID ULID, out *SigninReport) error {
	ids, err := a.RevokeAllConnectedApps(ctx, userID)
	for _, id := range ids {
		if !slices.Contains(out.ConnectedAppsRevoked, id) {
			out.ConnectedAppsRevoked = append(out.ConnectedAppsRevoked, id)
		}
	}
	return err
}

// reportScope names, for the report pages, the credentials beyond sessions that a report revokes
// and those it leaves alone.
func (a *TheAuth) reportScope() signinnotice.PageData {
	var revoked, kept []string
	add := func(on, present bool, what string) {
		switch {
		case on:
			revoked = append(revoked, what)
		case present:
			kept = append(kept, what)
		}
	}
	add(a.notices.cfg.ReportRevokesAPITokens, a.apiTokens != nil, "API tokens")
	add(a.notices.cfg.ReportRevokesConnectedApps, a.as != nil, "connected app access")
	return signinnotice.PageData{Revoked: strings.Join(revoked, ", "), Kept: strings.Join(kept, ", ")}
}

// reportNotMe signs the user out everywhere. The link is spent only after every revocation worked,
// so a partial failure can be retried.
func (a *TheAuth) reportNotMe(ctx context.Context, token string) error {
	rec, err := a.liveReport(ctx, token)
	if err != nil {
		return err
	}
	user, err := a.storage.UserByID(ctx, rec.UserID)
	if errors.Is(err, ErrStorageNotFound) {
		return errReportInvalid
	}
	if err != nil {
		return err
	}
	report := SigninReport{
		NoticeID: rec.ID, UserID: rec.UserID, SignedInAt: rec.CreatedAt,
		UserAgent: rec.UserAgent, IPPrefix: rec.IPPrefix,
	}
	errs := []error{a.revokeReported(ctx, rec.UserID, &report)}
	if len(rec.DeviceHash) > 0 {
		errs = append(errs, a.notices.store.ForgetKnownDevice(ctx, rec.UserID, rec.DeviceHash))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("theauth: report sign-in: revoke: %w", err)
	}
	now := a.sessionSvc.Now()
	if _, err := a.notices.store.ConsumeSigninReport(ctx, rec.TokenHash, now); err != nil {
		if errors.Is(err, ErrStorageNotFound) {
			return errReportInvalid
		}
		return fmt.Errorf("theauth: report sign-in: consume link: %w", err)
	}
	// A second sweep catches what a request already past authentication wrote during the first. The
	// link is spent, so a failure here cannot be retried through it and is recorded instead.
	reported := map[string]any{"notice_id": rec.ID.String()}
	if err := a.revokeReported(ctx, rec.UserID, &report); err != nil {
		slog.Error("theauth: signin report second sweep failed", "user_id", rec.UserID.String(), "err", err.Error())
		reported["resweep_failed"] = true
	}
	if a.notices.cfg.ReportRevokesAPITokens {
		reported["api_tokens_revoked"] = report.APITokensRevoked
	}
	if a.notices.cfg.ReportRevokesConnectedApps {
		reported["connected_apps_revoked"] = len(report.ConnectedAppsRevoked)
	}
	// session.revoked carries the revocation to open streams, event sinks and shared signals.
	a.EmitAudit(ctx, "session.revoked", TargetRef{Type: "user", ID: rec.UserID.String()}, map[string]any{"via": "signin_report"})
	a.EmitAudit(ctx, "signin.reported_not_me", TargetRef{Type: "user", ID: rec.UserID.String()}, reported)
	report.ReportedAt = now
	a.fireOnReportedNotMe(ctx, user, report)
	return nil
}

func (a *TheAuth) fireOnReportedNotMe(ctx context.Context, user *User, report SigninReport) {
	if a.lifecycle.OnReportedNotMe == nil {
		return
	}
	runLifecycleHook(ctx, "OnReportedNotMe", a.lifecycle.OnHookError, func() error {
		return a.lifecycle.OnReportedNotMe(ctx, user, report)
	})
}

// handleReportPage renders the confirm page. It changes nothing, so mail scanners that follow
// links cannot sign anyone out.
func (a *TheAuth) handleReportPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	rec, err := a.liveReport(r.Context(), token)
	switch {
	case errors.Is(err, errReportInvalid):
		signinnotice.WritePage(w, http.StatusGone, signinnotice.PageInvalid, signinnotice.PageData{})
	case err != nil:
		slog.Error("theauth: signin report lookup failed", "err", err.Error())
		signinnotice.WritePage(w, http.StatusInternalServerError, signinnotice.PageError, signinnotice.PageData{})
	default:
		data := a.reportScope()
		data.Token, data.At = token, rec.CreatedAt.UTC().Format(time.RFC1123)
		data.Device, data.IPPrefix = session.DeviceLabel(rec.UserAgent), rec.IPPrefix
		signinnotice.WritePage(w, http.StatusOK, signinnotice.PageConfirm, data)
	}
}

// handleReport answers a form post with a page and a JSON post with JSON.
func (a *TheAuth) handleReport(w http.ResponseWriter, r *http.Request) {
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
	err := a.reportNotMe(context.WithoutCancel(r.Context()), token)
	status, page := http.StatusOK, signinnotice.PageDone
	switch {
	case errors.Is(err, errReportInvalid):
		status, page = http.StatusGone, signinnotice.PageInvalid
	case err != nil:
		slog.Error("theauth: signin report failed", "err", err.Error())
		status, page = http.StatusInternalServerError, signinnotice.PageError
	}
	if !asJSON {
		var data signinnotice.PageData
		if status == http.StatusOK {
			data = a.reportScope()
		}
		signinnotice.WritePage(w, status, page, data)
		return
	}
	signinnotice.SetPageHeaders(w.Header())
	switch status {
	case http.StatusOK:
		writeJSON(w, status, map[string]bool{"ok": true})
	case http.StatusGone:
		a.jsonError(w, r, status, CodeReportLinkInvalid, "report link is invalid, used or expired")
	default:
		a.jsonError(w, r, status, "internal", "internal error")
	}
}
