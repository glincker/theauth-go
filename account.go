package theauth

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	internalas "github.com/glincker/theauth-go/v2/internal/as"
	"github.com/glincker/theauth-go/v2/internal/captcha"
	"github.com/glincker/theauth-go/v2/internal/connectedapps"
	"github.com/glincker/theauth-go/v2/internal/dataexport"
	"github.com/glincker/theauth-go/v2/internal/doctor"
	"github.com/glincker/theauth-go/v2/internal/emailchange"
	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/session"
	"github.com/glincker/theauth-go/v2/internal/signinnotice"
	"github.com/glincker/theauth-go/v2/kv"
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
	CodeEmailChangeInvalid = emailchange.CodeInvalid
	// CodeEmailChangeNotAllowed is returned, with status 403, when the account may not change its address.
	CodeEmailChangeNotAllowed = emailchange.CodeNotAllowed
	// CodeInvalidEmail is returned, with status 400, for a malformed address.
	CodeInvalidEmail = emailchange.CodeBadEmail
	// CodeEmailUnchanged is returned, with status 400, when the new address is the current one.
	CodeEmailUnchanged = emailchange.CodeUnchanged
)

// ErrEmailChangeDisabled is returned by the email change methods when Config.EmailChange is nil.
var ErrEmailChangeDisabled = errors.New("theauth: email change is not enabled")

// ErrEmailChangeUndoCancelDisabled is returned by CancelEmailChangeUndo unless
// EmailChangeConfig.AllowUndoCancel is set.
var ErrEmailChangeUndoCancelDisabled = emailchange.ErrUndoCancelDisabled

// Email change doctor finding IDs.
const (
	DoctorEmailChangeNoDelivery    = doctor.DoctorEmailChangeNoDelivery
	DoctorEmailChangeNoForcedReset = doctor.DoctorEmailChangeNoForcedReset
)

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
	svc, err := emailchange.New(emailchange.Settings{
		TokenTTL: c.TokenTTL, UndoTTL: c.UndoTTL, RecentAuth: c.RecentAuth, DisableOldAddressNotice: c.DisableOldAddressNotice,
		Allow: c.Allow, AllowManagedUsers: c.AllowManagedUsers, RequestRateLimitPerUser: c.RequestRateLimitPerUser,
		RequestRateWindow: c.RequestRateWindow, ConfirmRateLimitPerIP: c.ConfirmRateLimitPerIP,
		SendTimeout: c.SendTimeout, AllowUndoCancel: c.AllowUndoCancel,
	}, store, emailChangeHost{a})
	if err != nil {
		return err
	}
	a.emailChange = svc
	return nil
}

// emailReserved reports an address held back for a pending undo.
func (a *TheAuth) emailReserved(ctx context.Context, addr string) (bool, error) {
	return a.emailChange.Reserved(ctx, addr)
}

// CancelEmailChangeUndo withdraws the outstanding undo links of the changes that led to the session
// user's current address, and the reservation of the addresses they would restore. The session must
// have authenticated within EmailChangeConfig.RecentAuth. It returns how many links it cancelled,
// and mails each address that held one. It needs EmailChangeConfig.AllowUndoCancel. A session bound
// to a credential, or from a link and not stepped up, is refused with CodeReauthRequired unless
// Config.AllowLinkSessionCredentialChanges is set.
func (a *TheAuth) CancelEmailChangeUndo(ctx context.Context, sess Session) (int, error) {
	if a.emailChange == nil {
		return 0, ErrEmailChangeDisabled
	}
	return a.emailChange.CancelUndo(ctx, sess)
}

// RequestEmailChange starts a change of the session user's address. The session must have
// authenticated within EmailChangeConfig.RecentAuth. A confirm link goes to newEmail and, unless
// disabled, a notice without a link to the current address. A new request replaces the pending one.
// The answer is the same whether or not another account holds newEmail; in that case nothing is
// sent to it. Mail is delivered in the background. Sessions are refused as by CancelEmailChangeUndo.
func (a *TheAuth) RequestEmailChange(ctx context.Context, sess Session, newEmail string) error {
	if a.emailChange == nil {
		return ErrEmailChangeDisabled
	}
	return a.emailChange.Request(ctx, sess, newEmail)
}

// closeEmailChange stops new deliveries and waits for pending ones.
func (a *TheAuth) closeEmailChange() { a.emailChange.Close() }

// dropPendingEmailChange removes a change that was asked for but not confirmed, so recovering an
// account also stops it. It is a no-op when the feature is off.
func (a *TheAuth) dropPendingEmailChange(ctx context.Context, userID ULID) error {
	return a.emailChange.DropPending(ctx, userID)
}

// dropPendingAfterPassword is for paths where the password already changed and must not report
// failure. The confirm link is still refused because its session was revoked with the others.
func (a *TheAuth) dropPendingAfterPassword(ctx context.Context, userID ULID) {
	if err := a.dropPendingEmailChange(ctx, userID); err != nil {
		slog.Error("theauth: drop pending email change failed", "user_id", userID.String(), "err", err.Error())
	}
}

// ConfirmEmailChange spends a confirm link: the user's address becomes the new one, marked
// verified, and every session, remembered device, trusted device, pending magic link and password
// reset token of the user ends. No session is issued, since the confirming browser may belong to
// another device. A previous address that was verified gets an undo link. The link is refused once
// the session that requested the change is revoked, expired or idle. A link that cannot be applied, including
// because the address was taken meanwhile, fails with CodeEmailChangeInvalid. If an error comes with
// a non zero result, the address did change but the final revocation pass failed.
func (a *TheAuth) ConfirmEmailChange(ctx context.Context, token string) (EmailChangeResult, error) {
	if a.emailChange == nil {
		return EmailChangeResult{}, ErrEmailChangeDisabled
	}
	r, err := a.emailChange.Confirm(ctx, token)
	return EmailChangeResult{
		UserID: r.UserID, OldEmail: r.OldEmail, NewEmail: r.NewEmail, ChangedAt: r.ChangedAt, UndoExpiresAt: r.UndoExpiresAt,
	}, err
}

// UndoEmailChange spends an undo link: the previous address comes back, even after further changes,
// later undo links and the pending change are cancelled, every session and device ends again, and
// credentials added since the change was requested are removed (see docs/email-change.md).
// With Config.AccountState or Config.SCIM the account must also reset its password before the next
// sign-in. It
// fails with CodeEmailChangeInvalid when another account now holds the address.
func (a *TheAuth) UndoEmailChange(ctx context.Context, token string) error {
	if a.emailChange == nil {
		return ErrEmailChangeDisabled
	}
	return a.emailChange.Undo(ctx, token)
}

func (a *TheAuth) mountEmailChange(r chi.Router) {
	if a.emailChange == nil {
		return
	}
	a.emailChange.Mount(r)
}

// emailChangeHost is the unexported adapter internal/emailchange reaches the root through.
type emailChangeHost struct{ a *TheAuth }

func (h emailChangeHost) EmitAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	h.a.EmitAudit(ctx, action, target, md)
}
func (h emailChangeHost) Now() time.Time                   { return h.a.sessionSvc.Now() }
func (h emailChangeHost) NormalizeEmail(raw string) string { return h.a.normalizeEmail(raw) }
func (h emailChangeHost) UserByID(ctx context.Context, id ULID) (*User, error) {
	return h.a.storage.UserByID(ctx, id)
}
func (h emailChangeHost) UserByEmail(ctx context.Context, email string) (*User, error) {
	return h.a.storage.UserByEmail(ctx, email)
}
func (h emailChangeHost) SessionByID(ctx context.Context, id ULID) (*Session, error) {
	return h.a.storage.SessionByID(ctx, id)
}
func (h emailChangeHost) RecentSession(ctx context.Context, sess Session, maxAge time.Duration) (*Session, error) {
	return h.a.recentSession(ctx, sess, maxAge)
}
func (h emailChangeHost) SharedLimiter() kv.RateLimiter { return h.a.stores.RateLimiter }
func (h emailChangeHost) SendMail(ctx context.Context, to, subject, body string) error {
	return h.a.emailSender.Send(ctx, to, subject, body)
}
func (h emailChangeHost) PathPrefix() string         { return h.a.pathPrefix }
func (h emailChangeHost) BaseURL() string            { return h.a.baseURL }
func (h emailChangeHost) SessionIdle() time.Duration { return h.a.sx.idle }
func (h emailChangeHost) CheckCredential(ctx context.Context, id string) (bool, error) {
	if h.a.sx.linksCfg == nil {
		return false, nil
	}
	return true, h.a.sx.linksCfg.CredentialChecker.CheckCredential(ctx, id)
}
func (h emailChangeHost) CheckSignin(ctx context.Context, userID ULID) error {
	if h.a.acct == nil {
		return nil
	}
	return h.a.acct.CheckSignin(ctx, userID)
}
func (h emailChangeHost) RequirePasswordReset(ctx context.Context, userID ULID) error {
	if h.a.acct == nil || h.a.acct.state == nil {
		return nil
	}
	return h.a.SetMustChangePassword(ctx, userID, true)
}
func (h emailChangeHost) HoldsAccount(ctx context.Context, userID ULID) bool {
	return h.a.keepUnproven || mailboxHost(h).HoldsAccount(ctx, userID)
}
func (h emailChangeHost) RemoveUnprovenCredentials(ctx context.Context, userID ULID) error {
	return mailboxHost(h).RemoveCredentials(ctx, userID)
}
func (h emailChangeHost) EndRememberedDevices(ctx context.Context, userID ULID, reason string) error {
	return h.a.endFamiliesForUser(ctx, userID, reason)
}
func (h emailChangeHost) RevokeUserSessions(ctx context.Context, userID ULID) error {
	return h.a.storage.RevokeUserSessions(ctx, userID)
}
func (h emailChangeHost) RevokeTrustedDevices(ctx context.Context, userID ULID) error {
	if h.a.devices == nil {
		return nil
	}
	_, err := h.a.devices.RevokeAll(ctx, userID)
	return err
}
func (h emailChangeHost) IdentifierChanged(from, to string) (func(context.Context) error, bool) {
	ss := h.a.signalsSvc
	if ss == nil || !ss.emit {
		return nil, false
	}
	ev := signals.NewIdentifierChanged(signals.EmailSubject(from), to)
	return func(ctx context.Context) error { return ss.tx.Emit(ctx, ev) }, true
}
func (h emailChangeHost) NoticeEmailChanged(ctx context.Context, userID ULID, details map[string]string) error {
	return h.a.NotifySecurityEvent(ctx, userID, NoticeEmailChanged, details)
}
func (h emailChangeHost) PasskeysSupported() bool {
	_, ok := h.a.storageRaw.(WebAuthnStorage)
	return ok
}
func (h emailChangeHost) ListPasskeys(ctx context.Context, userID ULID) ([]WebAuthnCredential, error) {
	return h.a.storage.WebAuthnCredentialsByUserID(ctx, userID)
}
func (h emailChangeHost) DeletePasskey(ctx context.Context, id, userID ULID) error {
	return h.a.webauthnSvc.DeleteCredential(ctx, id, userID)
}
func (h emailChangeHost) TOTPSupported() bool {
	_, ok := h.a.storageRaw.(TOTPStorage)
	return ok
}
func (h emailChangeHost) TOTPSecret(ctx context.Context, userID ULID) (*TOTPSecret, error) {
	return h.a.storage.TOTPSecretByUserID(ctx, userID)
}
func (h emailChangeHost) DeletePendingTOTP(ctx context.Context, userID ULID) error {
	return h.a.storage.DeleteTOTPSecret(ctx, userID)
}
func (h emailChangeHost) DeleteTOTP(ctx context.Context, userID ULID) error {
	return h.a.totpSvc.Delete(ctx, userID)
}
func (h emailChangeHost) ClearRecoveryCodes(ctx context.Context, userID ULID) error {
	if rs, ok := h.a.storageRaw.(RecoveryCodeStorage); ok {
		return rs.ReplaceRecoveryCodes(ctx, userID, nil)
	}
	return nil
}
func (h emailChangeHost) IdentitiesSupported() bool {
	_, ok := h.a.storageRaw.(OAuthAccountStorage)
	return ok
}
func (h emailChangeHost) ListIdentities(ctx context.Context, userID ULID) ([]OAuthAccount, error) {
	return h.a.storage.OAuthAccountsByUserID(ctx, userID)
}
func (h emailChangeHost) UnlinkProvider(ctx context.Context, userID ULID, provider string) error {
	return h.a.storage.DeleteOAuthAccountByProvider(ctx, userID, provider)
}
func (h emailChangeHost) APITokensEnabled() bool { return h.a.apiTokens != nil }
func (h emailChangeHost) ListAPITokens(ctx context.Context, userID ULID) ([]emailchange.Token, error) {
	tokens, err := h.a.ListAPITokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]emailchange.Token, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, emailchange.Token{ID: t.ID, CreatedAt: t.CreatedAt, Revoked: t.RevokedAt != nil})
	}
	return out, nil
}
func (h emailChangeHost) RevokeAPIToken(ctx context.Context, id ULID) error {
	return h.a.RevokeAPIToken(ctx, id)
}
func (h emailChangeHost) ConnectedAppsEnabled() bool { return h.a.connected != nil }
func (h emailChangeHost) ListUserOAuthGrants(ctx context.Context, userID ULID, now time.Time) ([]OAuthGrantRow, bool, error) {
	store, ok := h.a.storage.(ConnectedAppStorage)
	if !ok {
		return nil, false, nil
	}
	rows, err := store.ListUserOAuthGrants(ctx, userID, now)
	return rows, true, err
}
func (h emailChangeHost) RevokeConnectedApp(ctx context.Context, userID ULID, clientID string) error {
	_, err := h.a.RevokeConnectedApp(ctx, userID, clientID)
	return err
}
func (h emailChangeHost) RateLimitByIP(n int) func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(n)
}
func (h emailChangeHost) IPLimit() func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(h.a.rateLimitPerIP)
}
func (h emailChangeHost) RequireAuth() func(http.Handler) http.Handler { return h.a.RequireAuth() }
func (h emailChangeHost) OwnSignIn() func(http.Handler) http.Handler   { return h.a.ownSignInForWrites }
func (h emailChangeHost) MayChangeCredentials(s *Session) bool         { return h.a.mayChangeCredentials(s) }
func (h emailChangeHost) SessionFromContext(ctx context.Context) (*Session, bool) {
	return SessionFromContext(ctx)
}
func (h emailChangeHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}
func (h emailChangeHost) RecentAuthRequired(w http.ResponseWriter, r *http.Request) {
	h.a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+h.a.pathPrefix+"/step-up", "")
}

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
	NoticeNewDeviceSignin SigninNoticeKind = signinnotice.KindNewDeviceSignin
	NoticePasswordChanged SigninNoticeKind = signinnotice.KindPasswordChanged
	NoticeMFAEnabled      SigninNoticeKind = signinnotice.KindMFAEnabled
	NoticeMFADisabled     SigninNoticeKind = signinnotice.KindMFADisabled
	NoticePasskeyAdded    SigninNoticeKind = signinnotice.KindPasskeyAdded
	NoticePasskeyRemoved  SigninNoticeKind = signinnotice.KindPasskeyRemoved
	NoticeEmailChanged    SigninNoticeKind = signinnotice.KindEmailChanged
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
const CodeReportLinkInvalid = signinnotice.CodeReportLinkInvalid

// DoctorSigninNoticesNoDelivery reports sign-in notices that have no way to reach the user.
const DoctorSigninNoticesNoDelivery = doctor.DoctorSigninNoticesNoDelivery

// setupSigninNotices validates Config.SigninNotices. It runs after the features that own cookies.
func (a *TheAuth) setupSigninNotices(cfg *Config) error {
	if cfg.SigninNotices == nil {
		return nil
	}
	c := *cfg.SigninNotices
	store, ok := cfg.storageRaw.(KnownDeviceStorage)
	if !ok {
		return missingCapability("KnownDeviceStorage (required by Config.SigninNotices)")
	}
	events := make([]string, 0, len(c.Events))
	for _, k := range c.Events {
		events = append(events, string(k))
	}
	s := signinnotice.Settings{
		Events: events, ReportLinkTTL: c.ReportLinkTTL, Secret: c.Secret, DeviceCookieName: c.DeviceCookieName,
		DeviceCookieTTL: c.DeviceCookieTTL, DeviceIDsPerCookie: c.DeviceIDsPerCookie, Location: c.Location,
		NotifyWithoutDevice: c.NotifyWithoutDevice, SendTimeout: c.SendTimeout, CloseTimeout: c.CloseTimeout,
		ReportRateLimitPerIP: c.ReportRateLimitPerIP, ReportRevokesAPITokens: c.ReportRevokesAPITokens,
		ReportRevokesConnectedApps: c.ReportRevokesConnectedApps,
	}
	if notify := c.Notify; notify != nil {
		s.Notify = func(ctx context.Context, n signinnotice.Notice) error {
			return notify(ctx, SigninNotice{
				ID: n.ID, UserID: n.UserID, Kind: SigninNoticeKind(n.Kind), At: n.At, UserAgent: n.UserAgent,
				IPPrefix: n.IPPrefix, Location: n.Location, ReportURL: n.ReportURL, Details: n.Details,
			})
		}
	}
	taken := []string{a.cookieName, a.deviceCookie}
	if a.persist != nil {
		taken = append(taken, a.persist.Cookie, a.persist.Intent)
	}
	svc, err := signinnotice.New(s, signinnotice.Env{
		HasAPITokens: cfg.APITokens != nil, HasConnectedApps: cfg.ConnectedApps != nil,
		EncryptionKey: cfg.EncryptionKey, TakenCookies: taken,
	}, store, noticeHost{a})
	if err != nil {
		return err
	}
	a.notices = svc
	return nil
}

// noticeHost is the unexported adapter internal/signinnotice reaches the root through.
type noticeHost struct{ a *TheAuth }

func (h noticeHost) EmitAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	h.a.EmitAudit(ctx, action, target, md)
}
func (h noticeHost) Now() time.Time { return h.a.sessionSvc.Now() }
func (h noticeHost) UserByID(ctx context.Context, id ULID) (*User, error) {
	return h.a.storage.UserByID(ctx, id)
}
func (h noticeHost) UserFromContext(ctx context.Context) (*User, bool) { return UserFromContext(ctx) }
func (h noticeHost) SendMail(ctx context.Context, to, subject, body string) error {
	return h.a.emailSender.Send(ctx, to, subject, body)
}
func (h noticeHost) CookiePolicy() httpsec.CookiePolicy   { return h.a.cookiePolicy }
func (h noticeHost) PathPrefix() string                   { return h.a.pathPrefix }
func (h noticeHost) BaseURL() string                      { return h.a.baseURL }
func (h noticeHost) ClientIP(r *http.Request) string      { return h.a.clientIPOf(r) }
func (h noticeHost) RequestIsSecure(r *http.Request) bool { return h.a.requestIsSecure(r) }
func (h noticeHost) HasAPITokens() bool                   { return h.a.apiTokens != nil }
func (h noticeHost) HasAuthorizationServer() bool         { return h.a.as != nil }
func (h noticeHost) RateLimitByIP(n int) func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(n)
}
func (h noticeHost) SAML() (time.Duration, bool) {
	if h.a.samlCfg == nil {
		return 0, false
	}
	return h.a.samlCfg.AuthnRequestTTL, true
}
func (h noticeHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}
func (h noticeHost) DropPendingEmailChange(ctx context.Context, userID ULID) error {
	return h.a.dropPendingEmailChange(ctx, userID)
}
func (h noticeHost) EndRememberedDevices(ctx context.Context, userID ULID, reason string) error {
	return h.a.endFamiliesForUser(ctx, userID, reason)
}
func (h noticeHost) RevokeUserSessions(ctx context.Context, userID ULID) error {
	return h.a.storage.RevokeUserSessions(ctx, userID)
}
func (h noticeHost) RevokeTrustedDevices(ctx context.Context, userID ULID) error {
	if h.a.devices == nil {
		return nil
	}
	_, err := h.a.devices.RevokeAll(ctx, userID)
	return err
}
func (h noticeHost) RevokeOwnerAPITokens(ctx context.Context, userID ULID) (int, error) {
	return h.a.RevokeOwnerAPITokens(ctx, userID)
}
func (h noticeHost) RevokeAllConnectedApps(ctx context.Context, userID ULID) ([]string, error) {
	return h.a.RevokeAllConnectedApps(ctx, userID)
}
func (h noticeHost) ReportedNotMe(ctx context.Context, user *User, r signinnotice.Report) {
	a := h.a
	if a.lifecycle.OnReportedNotMe == nil {
		return
	}
	report := SigninReport{
		NoticeID: r.NoticeID, UserID: r.UserID, SignedInAt: r.SignedInAt, ReportedAt: r.ReportedAt,
		UserAgent: r.UserAgent, IPPrefix: r.IPPrefix, APITokensRevoked: r.APITokensRevoked,
		ConnectedAppsRevoked: r.ConnectedAppsRevoked,
	}
	runLifecycleHook(ctx, "OnReportedNotMe", a.lifecycle.OnHookError, func() error {
		return a.lifecycle.OnReportedNotMe(ctx, user, report)
	})
}

// onlyCarryCookie reports whether r is a SAML ACS post carrying nothing but SAML login cookies.
func (a *TheAuth) onlyCarryCookie(r *http.Request) bool {
	// The login cookies exist without sign-in notices too.
	return a.notices.OnlyCarryCookie(r) || signinnotice.OnlyLoginCookies(r, a.pathPrefix, "")
}

// noticeRequests puts the request's device ids in the context for the sign-in routes.
func (a *TheAuth) noticeRequests(next http.Handler) http.Handler { return a.notices.Requests(next) }

// noticeSignin runs once per completed sign-in, after any second factor. sess may be nil.
func (a *TheAuth) noticeSignin(ctx context.Context, userID ULID, sess *Session, signup bool) {
	a.notices.Signin(ctx, userID, sess, signup)
}

// NotifySecurityEvent sends a security notice to a user through the SigninNotices channel, for
// changes the host makes itself such as NoticeEmailChanged. Request facts come from the context
// audit metadata and are included only when the signed in user in ctx or AuditMetadata.ActorUserID
// is that user, neither names anyone else and details["by"] is not "admin". The default mail goes to the address stored when this is called. Delivery runs in
// the background and its failures are audited, not returned. It does nothing when notices are off
// or the kind is filtered out, and returns ErrStorageNotFound for an unknown user.
func (a *TheAuth) NotifySecurityEvent(ctx context.Context, userID ULID, kind SigninNoticeKind, details map[string]string) error {
	if a.notices == nil {
		return nil
	}
	return a.notices.Notify(ctx, userID, string(kind), details)
}

// noticeFromAudit turns the library's own security changes into notices.
func (a *TheAuth) noticeFromAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	a.notices.FromAudit(ctx, action, target, md)
}

// closeNotices stops new deliveries and waits up to CloseTimeout for pending ones.
func (a *TheAuth) closeNotices() { a.notices.Close() }

func (a *TheAuth) mountSigninNotices(r chi.Router) { a.notices.Mount(r) }

// DataExportConfig turns on user data export: ExportUserData and GET {PathPrefix}/me/export. Nil
// (the default) mounts no route and changes nothing. See docs/data-export.md.
type DataExportConfig struct {
	// RecentAuth is the maximum age of the session's authentication for the route (default 10
	// minutes).
	RecentAuth time.Duration
	// AuditLimit caps the audit events of one export, last recorded kept (default 500).
	AuditLimit int
	// RateLimitPerUser is how many exports one user may download per hour (default 3).
	RateLimitPerUser int
	// Extra adds application data under the "extra" section. An error fails the export. What it
	// returns is sent to the user as is, so leave out secrets and other users' data.
	Extra func(ctx context.Context, userID ULID) (map[string]any, error)
	// Sections limits the export to the named sections (DataExportSection constants). Empty means all.
	Sections []string
}

// DataExportVersion is the value of UserDataExport.Version. It changes when a section changes
// incompatibly.
const DataExportVersion = dataexport.Version

// Names of the sections of a data export.
const (
	DataExportSectionProfile            = dataexport.SectionProfile
	DataExportSectionIdentities         = dataexport.SectionIdentities
	DataExportSectionSessions           = dataexport.SectionSessions
	DataExportSectionRememberedDevices  = dataexport.SectionRememberedDevices
	DataExportSectionPasskeys           = dataexport.SectionPasskeys
	DataExportSectionTOTP               = dataexport.SectionTOTP
	DataExportSectionTrustedDevices     = dataexport.SectionTrustedDevices
	DataExportSectionAPIKeys            = dataexport.SectionAPIKeys
	DataExportSectionOrganizations      = dataexport.SectionOrganizations
	DataExportSectionRoles              = dataexport.SectionRoles
	DataExportSectionConnectedApps      = dataexport.SectionConnectedApps
	DataExportSectionKnownDevices       = dataexport.SectionKnownDevices
	DataExportSectionSigninReports      = dataexport.SectionSigninReports
	DataExportSectionPendingEmailChange = dataexport.SectionPendingEmailChange
	DataExportSectionAgents             = dataexport.SectionAgents
	DataExportSectionDelegations        = dataexport.SectionDelegations
	DataExportSectionAuditLogs          = dataexport.SectionAuditLogs
	DataExportSectionExtra              = dataexport.SectionExtra
)

// UserDataExport is the data of one user that the export covers, without secrets, hashes or key
// material. It is not every record: SCIM group membership, audit events naming the user only as the
// accountability subject, account state and more are left out (docs/data-export.md, Not included).
type UserDataExport struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generatedAt"`
	// Sections is keyed by the DataExportSection constants. A value is the section's type (see
	// docs/data-export.md) or DataExportUnavailable. Sections of features that are off are absent.
	Sections map[string]any `json:"sections"`
}

// AuditDataExported is the audit action of a successful export.
const AuditDataExported = dataexport.AuditExported

// ErrDataExportDisabled is returned by ExportUserData when Config.DataExport is nil.
var ErrDataExportDisabled = errors.New("theauth: data export is not enabled")

type dataExportExt struct {
	*dataexport.Feature
	// agents is true when the agent and delegation APIs are configured.
	agents bool
}

// setupDataExport validates Config.DataExport.
func (a *TheAuth) setupDataExport(cfg *Config) error {
	if cfg.DataExport == nil {
		return nil
	}
	c := *cfg.DataExport
	f, err := dataexport.New(dataexport.Settings{
		RecentAuth: c.RecentAuth, AuditLimit: c.AuditLimit, RateLimitPerUser: c.RateLimitPerUser,
		Extra: c.Extra, Sections: c.Sections,
	}, dataExportHost{a}, a.dataExportSections())
	if err != nil {
		return err
	}
	a.dataExport = &dataExportExt{Feature: f, agents: cfg.AuthorizationServer != nil && cfg.AgentIdentity != nil}
	return nil
}

// ExportUserData builds a UserDataExport and audits AuditDataExported when it succeeds. It does no authorization and no rate
// limiting: callers must make sure the result only reaches that user or someone entitled to it.
// A section whose storage capability is missing is DataExportUnavailable; any storage or Extra
// error fails the whole export. An unknown user is ErrStorageNotFound.
func (a *TheAuth) ExportUserData(ctx context.Context, userID ULID) (UserDataExport, error) {
	if a.dataExport == nil {
		return UserDataExport{}, ErrDataExportDisabled
	}
	out, err := a.dataExport.Export(ctx, userID)
	if err != nil {
		return UserDataExport{}, err
	}
	return UserDataExport{Version: out.Version, GeneratedAt: out.GeneratedAt, Sections: out.Sections}, nil
}

// dataExportHost is the unexported adapter internal/dataexport reaches the root through.
type dataExportHost struct{ a *TheAuth }

func (h dataExportHost) EmitAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	h.a.EmitAudit(ctx, action, target, md)
}
func (h dataExportHost) UserByID(ctx context.Context, id ULID) (*User, error) {
	return h.a.storage.UserByID(ctx, id)
}
func (h dataExportHost) Now() time.Time                { return h.a.sessionSvc.Now() }
func (h dataExportHost) Profile(u *User) any           { return exportProfile(u) }
func (h dataExportHost) SharedLimiter() kv.RateLimiter { return h.a.stores.RateLimiter }
func (h dataExportHost) SessionCallerOnly(next http.Handler) http.Handler {
	return h.a.sessionCallerOnly(next)
}
func (h dataExportHost) IPLimit() func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(h.a.rateLimitPerIP)
}
func (h dataExportHost) RequireAuth() func(http.Handler) http.Handler { return h.a.RequireAuth() }
func (h dataExportHost) SessionFromContext(ctx context.Context) (*Session, bool) {
	return SessionFromContext(ctx)
}
func (h dataExportHost) DownloadAllowed(r *http.Request) bool {
	return httpsec.DownloadAllowed(r, h.a.baseURL, h.a.trustedOrigins)
}
func (h dataExportHost) RecentSession(ctx context.Context, sess Session, maxAge time.Duration) (*Session, error) {
	return h.a.recentSession(ctx, sess, maxAge)
}
func (h dataExportHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}
func (h dataExportHost) RecentAuthRequired(w http.ResponseWriter, r *http.Request) {
	h.a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+h.a.pathPrefix+"/step-up", "")
}

// DataExportUnavailable stands in for a section the storage cannot list.
type DataExportUnavailable struct {
	Unavailable bool `json:"unavailable"`
}

var dataExportUnavailable = DataExportUnavailable{Unavailable: true}

// DataExportProfile is the "profile" section.
type DataExportProfile struct {
	ID              ULID       `json:"id"`
	Email           string     `json:"email"`
	EmailVerifiedAt *time.Time `json:"emailVerifiedAt,omitempty"`
	Name            string     `json:"name"`
	AvatarURL       string     `json:"avatarUrl,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
	// The SCIM directory fields.
	ExternalID  string `json:"externalId,omitempty"`
	GivenName   string `json:"givenName,omitempty"`
	FamilyName  string `json:"familyName,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
}

// DataExportIdentities is the "identities" section. Each field is a []DataExportIdentity or a
// DataExportUnavailable.
type DataExportIdentities struct {
	OAuth any `json:"oauth"`
	SAML  any `json:"saml"`
}

// DataExportIdentity is one linked sign-in identity.
type DataExportIdentity struct {
	// Provider is the OAuth provider name, or "saml".
	Provider     string     `json:"provider"`
	Subject      string     `json:"subject"`
	ConnectionID *ULID      `json:"connectionId,omitempty"`
	LinkedAt     time.Time  `json:"linkedAt"`
	LastLoginAt  *time.Time `json:"lastLoginAt,omitempty"`
}

// DataExportSession is one entry of the "sessions" section.
type DataExportSession struct {
	ID                   ULID       `json:"id"`
	DeviceLabel          string     `json:"deviceLabel"`
	UserAgent            string     `json:"userAgent,omitempty"`
	IPPrefix             string     `json:"ipPrefix,omitempty"`
	AuthLevel            string     `json:"authLevel,omitempty"`
	AuthMethods          []string   `json:"authMethods,omitempty"`
	AuthTime             *time.Time `json:"authTime,omitempty"`
	CreatedAt            time.Time  `json:"createdAt"`
	LastSeenAt           *time.Time `json:"lastSeenAt,omitempty"`
	ExpiresAt            time.Time  `json:"expiresAt"`
	ActiveOrganizationID *ULID      `json:"activeOrganizationId,omitempty"`
}

// DataExportRememberedDevice is one entry of the "rememberedDevices" section.
type DataExportRememberedDevice struct {
	ID          ULID       `json:"id"`
	Label       string     `json:"label,omitempty"`
	DeviceLabel string     `json:"deviceLabel"`
	UserAgent   string     `json:"userAgent,omitempty"`
	IPPrefix    string     `json:"ipPrefix,omitempty"`
	Method      string     `json:"method,omitempty"`
	AuthMethods []string   `json:"authMethods,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastUsedAt  time.Time  `json:"lastUsedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	ForgottenAt *time.Time `json:"forgottenAt,omitempty"`
}

// DataExportPasskey is one entry of the "passkeys" section.
type DataExportPasskey struct {
	// CredentialID is unpadded base64url.
	CredentialID   string     `json:"credentialId"`
	Name           string     `json:"name"`
	AAGUID         string     `json:"aaguid,omitempty"`
	BackupEligible *bool      `json:"backupEligible,omitempty"`
	BackupState    *bool      `json:"backupState,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
}

// DataExportTOTP is the "totp" section.
type DataExportTOTP struct {
	Enabled   bool       `json:"enabled"`
	EnabledAt *time.Time `json:"enabledAt,omitempty"`
}

// DataExportAPIKey is the metadata of one API token, an entry of the "apiKeys" section.
type DataExportAPIKey struct {
	ID         ULID       `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind,omitempty"`
	AgentName  string     `json:"agentName,omitempty"`
	AgentID    *ULID      `json:"agentId,omitempty"`
	Abilities  []string   `json:"abilities"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// DataExportOrganization is one membership, an entry of the "organizations" section.
type DataExportOrganization struct {
	ID   ULID   `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Role string `json:"role"`
	// Roles are the RBAC roles held in the organization, absent without RBACStorage.
	Roles []string `json:"roles,omitempty"`
}

// DataExportRole is one role held outside any organization, an entry of the "roles" section.
type DataExportRole struct {
	ID   ULID   `json:"id"`
	Name string `json:"name"`
}

// DataExportKnownDevice is one entry of the "knownDevices" section.
type DataExportKnownDevice struct {
	FirstSeenAt time.Time `json:"firstSeenAt"`
	LastSeenAt  time.Time `json:"lastSeenAt"`
}

// DataExportSigninReport is one "this was not me" link, an entry of the "signinReports" section.
type DataExportSigninReport struct {
	ID        ULID       `json:"id"`
	UserAgent string     `json:"userAgent,omitempty"`
	IPPrefix  string     `json:"ipPrefix,omitempty"`
	SigninAt  time.Time  `json:"signinAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
}

// DataExportEmailChange is one entry of the "pendingEmailChange" section.
type DataExportEmailChange struct {
	NewEmail    string    `json:"newEmail"`
	RequestedAt time.Time `json:"requestedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// DataExportAgent is one agent the user owns, an entry of the "agents" section.
type DataExportAgent struct {
	ID             ULID       `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description,omitempty"`
	Status         string     `json:"status"`
	ClientID       string     `json:"clientId"`
	Scope          []string   `json:"scope,omitempty"`
	OrganizationID *ULID      `json:"organizationId,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastActiveAt   *time.Time `json:"lastActiveAt,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
}

// DataExportDelegation is one grant the user issued, an entry of the "delegations" section.
type DataExportDelegation struct {
	ID                 ULID       `json:"id"`
	AgentID            ULID       `json:"agentId"`
	OrganizationID     *ULID      `json:"organizationId,omitempty"`
	Scope              []string   `json:"scope"`
	Resource           string     `json:"resource"`
	MaxDurationSeconds int        `json:"maxDurationSeconds"`
	CreatedAt          time.Time  `json:"createdAt"`
	ExpiresAt          *time.Time `json:"expiresAt,omitempty"`
	RevokedAt          *time.Time `json:"revokedAt,omitempty"`
}

// DataExportAuditLog is the "auditLogs" section.
type DataExportAuditLog struct {
	// Events are those the user performed or that target the user, last recorded first.
	Events []DataExportAuditEvent `json:"events"`
	// Truncated is true when older events were left out by DataExportConfig.AuditLimit.
	Truncated bool `json:"truncated"`
}

// DataExportAuditEvent is one audit event without its metadata.
type DataExportAuditEvent struct {
	ID        ULID      `json:"id"`
	Action    string    `json:"action"`
	Event     string    `json:"event,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	// ActorUserID is the user's id, "other" for anyone else, or empty when none was recorded.
	ActorUserID string `json:"actorUserId,omitempty"`
	TargetType  string `json:"targetType,omitempty"`
	// TargetID is "other" for another user.
	TargetID       string `json:"targetId,omitempty"`
	OrganizationID *ULID  `json:"organizationId,omitempty"`
	// IPPrefix and UserAgent are set only on events the user performed with no other accountability actor.
	IPPrefix  string `json:"ipPrefix,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
}

// dataExportSections are the sections read from storage; profile and extra are handled apart.
func (a *TheAuth) dataExportSections() []dataexport.Section {
	bind := func(name string, build func(a *TheAuth, ctx context.Context, userID ULID) (any, error)) dataexport.Section {
		return dataexport.Section{Name: name, Build: func(ctx context.Context, userID ULID) (any, error) { return build(a, ctx, userID) }}
	}
	return []dataexport.Section{
		bind(DataExportSectionIdentities, (*TheAuth).exportIdentities),
		bind(DataExportSectionSessions, exportFrom(exportSessions)),
		bind(DataExportSectionRememberedDevices, exportFrom(exportRememberedDevices)),
		bind(DataExportSectionPasskeys, exportFrom(exportPasskeys)),
		bind(DataExportSectionTOTP, exportFrom(exportTOTP)),
		bind(DataExportSectionTrustedDevices, exportFrom(exportTrustedDevices)),
		bind(DataExportSectionAPIKeys, exportFrom(exportAPIKeys)),
		bind(DataExportSectionOrganizations, (*TheAuth).exportOrganizations),
		bind(DataExportSectionRoles, exportFrom(exportRoles)),
		bind(DataExportSectionConnectedApps, (*TheAuth).exportConnectedApps),
		bind(DataExportSectionKnownDevices, exportFrom(exportKnownDevices)),
		bind(DataExportSectionSigninReports, exportFrom(exportSigninReports)),
		bind(DataExportSectionPendingEmailChange, (*TheAuth).exportEmailChanges),
		bind(DataExportSectionAgents, (*TheAuth).exportAgents),
		bind(DataExportSectionDelegations, (*TheAuth).exportDelegations),
		bind(DataExportSectionAuditLogs, (*TheAuth).exportAudit),
	}
}

// exportFrom builds a section from the raw storage when it has capability S, else reports it
// unavailable. The raw storage is asserted, since the assembled one carries stubs.
func exportFrom[S any](build func(ctx context.Context, store S, userID ULID) (any, error)) func(*TheAuth, context.Context, ULID) (any, error) {
	return func(a *TheAuth, ctx context.Context, userID ULID) (any, error) {
		store, ok := a.storageRaw.(S)
		if !ok {
			return dataExportUnavailable, nil
		}
		return build(ctx, store, userID)
	}
}

// exportList maps rows to their exported view. The result is never nil, so it encodes as [].
func exportList[R, V any](rows []R, err error, view func(R) V) ([]V, error) {
	if err != nil {
		return nil, err
	}
	out := make([]V, 0, len(rows))
	for _, r := range rows {
		out = append(out, view(r))
	}
	return out, nil
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func exportProfile(u *User) DataExportProfile {
	return DataExportProfile{
		ID: u.ID, Email: u.Email, EmailVerifiedAt: u.EmailVerifiedAt, Name: u.Name, AvatarURL: u.AvatarURL,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, ExternalID: u.ExternalID, GivenName: u.GivenName,
		FamilyName: u.FamilyName, DisplayName: u.DisplayName,
	}
}

func (a *TheAuth) exportIdentities(ctx context.Context, userID ULID) (any, error) {
	out := DataExportIdentities{OAuth: dataExportUnavailable, SAML: dataExportUnavailable}
	if store, ok := a.storageRaw.(OAuthAccountStorage); ok {
		rows, err := store.OAuthAccountsByUserID(ctx, userID)
		list, err := exportList(rows, err, func(o OAuthAccount) DataExportIdentity {
			return DataExportIdentity{Provider: o.Provider, Subject: o.ProviderUserID, LinkedAt: o.CreatedAt}
		})
		if err != nil {
			return nil, err
		}
		out.OAuth = list
	}
	if store, ok := a.storageRaw.(SAMLIdentityListStorage); ok {
		rows, err := store.SAMLIdentitiesByUserID(ctx, userID)
		list, err := exportList(rows, err, func(i SAMLIdentity) DataExportIdentity {
			return DataExportIdentity{Provider: "saml", Subject: i.NameID, ConnectionID: &i.ConnectionID, LinkedAt: i.CreatedAt, LastLoginAt: i.LastLoginAt}
		})
		if err != nil {
			return nil, err
		}
		out.SAML = list
	}
	return out, nil
}

func exportSessions(ctx context.Context, store SessionManagementStorage, userID ULID) (any, error) {
	rows, err := store.ListUserSessions(ctx, userID)
	return exportList(rows, err, func(s Session) DataExportSession {
		return DataExportSession{
			ID: s.ID, DeviceLabel: session.DeviceLabel(s.UserAgent), UserAgent: s.UserAgent, IPPrefix: session.IPPrefix(s.IP),
			AuthLevel: s.AuthLevel, AuthMethods: s.AuthMethods, AuthTime: optionalTime(s.AuthTime), CreatedAt: s.CreatedAt,
			LastSeenAt: optionalTime(s.LastSeenAt), ExpiresAt: s.ExpiresAt, ActiveOrganizationID: s.ActiveOrganizationID,
		}
	})
}

func exportRememberedDevices(ctx context.Context, store PersistentSessionStorage, userID ULID) (any, error) {
	rows, err := store.ListUserSessionFamilies(ctx, userID)
	return exportList(rows, err, func(f SessionFamilyRecord) DataExportRememberedDevice {
		return DataExportRememberedDevice{
			ID: f.ID, Label: f.Label, DeviceLabel: session.DeviceLabel(f.UserAgent), UserAgent: f.UserAgent,
			IPPrefix: session.IPPrefix(f.IP), Method: f.Method, AuthMethods: f.AuthMethods, CreatedAt: f.CreatedAt,
			LastUsedAt: f.LastUsedAt, ExpiresAt: f.ExpiresAt, ForgottenAt: f.ForgottenAt,
		}
	})
}

func exportPasskeys(ctx context.Context, store WebAuthnStorage, userID ULID) (any, error) {
	rows, err := store.WebAuthnCredentialsByUserID(ctx, userID)
	return exportList(rows, err, func(c WebAuthnCredential) DataExportPasskey {
		return DataExportPasskey{
			CredentialID: base64.RawURLEncoding.EncodeToString(c.CredentialID), Name: c.Name, AAGUID: formatAAGUID(c.AAGUID),
			BackupEligible: c.BackupEligible, BackupState: c.BackupState, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt,
		}
	})
}

// formatAAGUID renders the 16 bytes in the usual UUID form.
func formatAAGUID(b []byte) string {
	h := hex.EncodeToString(b)
	if len(b) != 16 {
		return h
	}
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func exportTOTP(ctx context.Context, store TOTPStorage, userID ULID) (any, error) {
	s, err := store.TOTPSecretByUserID(ctx, userID)
	if errors.Is(err, ErrStorageNotFound) {
		return DataExportTOTP{}, nil
	}
	if err != nil {
		return nil, err
	}
	return DataExportTOTP{Enabled: s.ConfirmedAt != nil, EnabledAt: s.ConfirmedAt}, nil
}

func exportTrustedDevices(ctx context.Context, store TrustedDeviceStorage, userID ULID) (any, error) {
	rows, err := store.ListTrustedDevices(ctx, userID)
	return exportList(rows, err, func(d TrustedDevice) TrustedDeviceInfo {
		label := d.Label
		if label == "" {
			label = session.DeviceLabel(d.UserAgent)
		}
		return TrustedDeviceInfo{
			ID: d.ID, DeviceLabel: label, IPPrefix: session.IPPrefix(d.IP),
			CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt, ExpiresAt: d.ExpiresAt,
		}
	})
}

func exportAPIKeys(ctx context.Context, store APITokenStorage, userID ULID) (any, error) {
	rows, err := store.APITokensByOwner(ctx, userID)
	rows = slices.DeleteFunc(rows, func(t APIToken) bool { return t.OwnerKind == OwnerKindServiceAccount })
	return exportList(rows, err, func(t APIToken) DataExportAPIKey {
		return DataExportAPIKey{
			ID: t.ID, Name: t.Name, Kind: t.Kind, AgentName: t.AgentName, AgentID: t.AgentID, Abilities: t.Abilities,
			CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt,
		}
	})
}

func (a *TheAuth) exportOrganizations(ctx context.Context, userID ULID) (any, error) {
	store, ok := a.storageRaw.(OrganizationStorage)
	if !ok {
		return dataExportUnavailable, nil
	}
	rbacStore, hasRBAC := a.storageRaw.(RBACStorage)
	orgs, err := store.OrganizationsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]DataExportOrganization, 0, len(orgs))
	for _, o := range orgs {
		role, err := store.OrganizationMemberRole(ctx, o.ID, userID)
		if err != nil {
			return nil, err
		}
		m := DataExportOrganization{ID: o.ID, Name: o.Name, Slug: o.Slug, Role: role}
		if hasRBAC {
			roles, err := rbacStore.RolesForUser(ctx, userID, &o.ID)
			if m.Roles, err = exportList(roles, err, func(r Role) string { return r.Name }); err != nil {
				return nil, err
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func exportRoles(ctx context.Context, store RBACStorage, userID ULID) (any, error) {
	rows, err := store.RolesForUser(ctx, userID, nil)
	return exportList(rows, err, func(r Role) DataExportRole { return DataExportRole{ID: r.ID, Name: r.Name} })
}

func (a *TheAuth) exportConnectedApps(ctx context.Context, userID ULID) (any, error) {
	if a.connected == nil {
		return nil, nil
	}
	list, err := a.ListConnectedApps(ctx, userID)
	if err != nil {
		return nil, err
	}
	return list, nil
}

func exportKnownDevices(ctx context.Context, store KnownDeviceListStorage, userID ULID) (any, error) {
	rows, err := store.ListKnownDevices(ctx, userID)
	return exportList(rows, err, func(d KnownDeviceRecord) DataExportKnownDevice {
		return DataExportKnownDevice{FirstSeenAt: d.FirstSeenAt, LastSeenAt: d.LastSeenAt}
	})
}

func exportSigninReports(ctx context.Context, store KnownDeviceListStorage, userID ULID) (any, error) {
	rows, err := store.ListSigninReports(ctx, userID)
	return exportList(rows, err, func(r SigninReportRecord) DataExportSigninReport {
		return DataExportSigninReport{ID: r.ID, UserAgent: r.UserAgent, IPPrefix: r.IPPrefix, SigninAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, UsedAt: r.UsedAt}
	})
}

func (a *TheAuth) exportEmailChanges(ctx context.Context, userID ULID) (any, error) {
	store, ok := a.storageRaw.(EmailChangeListStorage)
	if !ok {
		return dataExportUnavailable, nil
	}
	rows, err := store.ListPendingEmailChanges(ctx, userID, a.sessionSvc.Now())
	return exportList(rows, err, func(r EmailChangeRecord) DataExportEmailChange {
		return DataExportEmailChange{NewEmail: r.NewEmail, RequestedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	})
}

func (a *TheAuth) exportAgents(ctx context.Context, userID ULID) (any, error) {
	if !a.dataExport.agents {
		return nil, nil
	}
	rows, err := a.ListAgentsByOwner(ctx, AgentOwner{UserID: &userID})
	return exportList(rows, err, func(g Agent) DataExportAgent {
		return DataExportAgent{
			ID: g.ID, Name: g.Name, Description: g.Description, Status: g.Status, ClientID: g.ClientID, Scope: g.Scope,
			OrganizationID: g.OrganizationID, CreatedAt: g.CreatedAt, LastActiveAt: g.LastActiveAt, ExpiresAt: g.ExpiresAt,
		}
	})
}

func (a *TheAuth) exportDelegations(ctx context.Context, userID ULID) (any, error) {
	if !a.dataExport.agents {
		return nil, nil
	}
	rows, err := a.ListDelegationsForUser(ctx, userID)
	return exportList(rows, err, func(g DelegationGrant) DataExportDelegation {
		return DataExportDelegation{
			ID: g.ID, AgentID: g.AgentID, OrganizationID: g.OrganizationID, Scope: g.Scope, Resource: g.Resource,
			MaxDurationSeconds: g.MaxDurationSeconds, CreatedAt: g.CreatedAt, ExpiresAt: g.ExpiresAt, RevokedAt: g.RevokedAt,
		}
	})
}

// exportAudit merges the events the user performed with those that target the user.
func (a *TheAuth) exportAudit(ctx context.Context, userID ULID) (any, error) {
	if _, ok := a.storageRaw.(AuditStorage); !ok {
		return dataExportUnavailable, nil
	}
	events, truncated, err := a.dataExport.AuditEvents(ctx, userID, a.QueryAudit)
	if err != nil {
		return nil, err
	}
	out := DataExportAuditLog{Truncated: truncated}
	out.Events, _ = exportList(events, nil, func(e dataexport.AuditEvent) DataExportAuditEvent {
		return DataExportAuditEvent{
			ID: e.ID, Action: e.Action, Event: e.Event, CreatedAt: e.CreatedAt, ActorUserID: e.ActorUserID,
			TargetType: e.TargetType, TargetID: e.TargetID, OrganizationID: e.OrganizationID,
			IPPrefix: e.IPPrefix, UserAgent: e.UserAgent,
		}
	})
	return out, nil
}

func (a *TheAuth) mountDataExport(r chi.Router) {
	if a.dataExport == nil {
		return
	}
	a.dataExport.Mount(r)
}

// ConnectedAppsConfig turns on connected apps: a user can list the OAuth clients of this
// authorization server that hold a live refresh token for them, and revoke one. Nil (the default)
// mounts no routes and changes nothing. Requires Config.AuthorizationServer and storage
// implementing ConnectedAppStorage. See docs/connected-apps.md.
type ConnectedAppsConfig struct {
	// ClockSkew widens a revocation: evidence issued up to this long after it is refused too, which
	// covers clock differences between instances. Default 2s; negative means none.
	ClockSkew time.Duration
	// OnRevoked runs after a successful revocation, for example to drop a stored consent decision.
	OnRevoked func(ctx context.Context, ev ConnectedAppRevoked)
	// MaxApps caps a listing; the result reports Truncated beyond it. Default 200.
	MaxApps int
	// MaxClientIDLength is the longest client id, in bytes, the authorization server accepts while
	// connected apps are on, which bounds what a revocation can store. Default 1024, at most 2048.
	MaxClientIDLength int
	// MetadataTimeout is the total time one listing may spend fetching client metadata documents.
	// Default 5s.
	MetadataTimeout time.Duration
	// MetadataLookupTimeout bounds each metadata document fetch of a listing. Default 2s.
	MetadataLookupTimeout time.Duration
	// MetadataConcurrency is how many metadata documents one listing fetches at once. Default 8.
	MetadataConcurrency int
	// ListRateLimitPerIP is the per-IP per-minute budget of the listing route. Default 60.
	ListRateLimitPerIP int
	// RevokeRateLimitPerIP is the per-IP per-minute budget of the revoke route. Default 30.
	RevokeRateLimitPerIP int
	// RevokeRateLimitPerUser is the per-user per-minute budget of the revoke route. Default 30.
	RevokeRateLimitPerUser int
}

// ConnectedAppRevoked describes one revocation handed to ConnectedAppsConfig.OnRevoked.
type ConnectedAppRevoked struct {
	UserID    ULID
	ClientID  string
	RevokedAt time.Time
	// AccessTokens is ConnectedAppAccessRevoked or ConnectedAppAccessExpireNaturally.
	AccessTokens string
}

// ConnectedApp, ConnectedAppList and ConnectedAppRevokeResult are the connected apps results.
type (
	ConnectedApp             = models.ConnectedApp
	ConnectedAppList         = models.ConnectedAppList
	ConnectedAppRevokeResult = models.ConnectedAppRevokeResult
)

// OAuthGrantRow, OAuthGrantRevocation, OAuthGrantEvidence and OAuthTokenRef are the records of
// ConnectedAppStorage.
type (
	OAuthGrantRow        = models.OAuthGrantRow
	OAuthGrantEvidence   = models.OAuthGrantEvidence
	OAuthGrantRevocation = models.OAuthGrantRevocation
	OAuthTokenRef        = models.OAuthTokenRef
)

// ConnectedAppStorage is the optional capability behind Config.ConnectedApps. It is detected by
// type assertion and is not part of Storage. storagetest.RunConnectedApps checks the contract.
type ConnectedAppStorage = internalas.ConnectedAppStorage

// Values of ConnectedApp.Source and ConnectedAppRevokeResult.AccessTokens.
const (
	ConnectedAppSourceRegistered      = models.ConnectedAppSourceRegistered
	ConnectedAppSourceDCR             = models.ConnectedAppSourceDCR
	ConnectedAppSourceCIMD            = models.ConnectedAppSourceCIMD
	ConnectedAppSourceUnknown         = models.ConnectedAppSourceUnknown
	ConnectedAppAccessRevoked         = models.ConnectedAppAccessRevoked
	ConnectedAppAccessExpireNaturally = models.ConnectedAppAccessExpireNaturally
)

// Error codes of the connected apps routes. They appear only when Config.ConnectedApps is set.
const (
	CodeConnectedAppNotFound     = connectedapps.CodeNotFound
	CodeConnectedAppsUnavailable = connectedapps.CodeUnavailable
	CodeSessionRequired          = connectedapps.CodeSessionOnly
)

// AuditConnectedAppRevoked is the audit action of a successful revocation.
const AuditConnectedAppRevoked = connectedapps.AuditRevoked

// Connected apps errors. Match them with errors.Is.
var (
	ErrConnectedAppNotFound  = models.ErrConnectedAppNotFound
	ErrConnectedAppsDisabled = errors.New("theauth: connected apps are not enabled")
)

// connectedAppsASConfig validates Config.ConnectedApps and translates it for internal/as. It runs
// before the authorization server is built.
func (a *TheAuth) connectedAppsASConfig(cfg *Config) (*internalas.ConnectedAppsConfig, error) {
	c := cfg.ConnectedApps
	if c == nil {
		return nil, nil
	}
	if cfg.AuthorizationServer == nil {
		return nil, errors.New("theauth: Config.ConnectedApps requires Config.AuthorizationServer")
	}
	if _, ok := cfg.storageRaw.(ConnectedAppStorage); !ok {
		return nil, missingCapability("ConnectedAppStorage (required by Config.ConnectedApps)")
	}
	if c.MaxClientIDLength > connectedapps.MaxClientIDLength {
		return nil, fmt.Errorf("theauth: ConnectedApps.MaxClientIDLength must be at most %d", connectedapps.MaxClientIDLength)
	}
	a.connected = connectedapps.New(connectedHost{a: a, onRevoked: c.OnRevoked}, connectedapps.Limits{
		ListPerIP: c.ListRateLimitPerIP, RevokePerIP: c.RevokeRateLimitPerIP, RevokePerUser: c.RevokeRateLimitPerUser,
	})
	return &internalas.ConnectedAppsConfig{
		ClockSkew: c.ClockSkew, MaxApps: c.MaxApps, MaxClientIDLength: c.MaxClientIDLength, MetadataTimeout: c.MetadataTimeout,
		MetadataLookupTimeout: c.MetadataLookupTimeout, MetadataConcurrency: c.MetadataConcurrency,
	}, nil
}

// connectedHost is the unexported adapter internal/connectedapps reaches the root through.
type connectedHost struct {
	a         *TheAuth
	onRevoked func(ctx context.Context, ev ConnectedAppRevoked)
}

func (h connectedHost) ListConnectedApps(ctx context.Context, userID ULID) (ConnectedAppList, error) {
	return h.a.as.ListConnectedApps(ctx, userID)
}
func (h connectedHost) BeginUserGrantRevocation(ctx context.Context, userID ULID) ([]string, error) {
	return h.a.as.BeginUserGrantRevocation(ctx, userID)
}
func (h connectedHost) RevokeConnectedApp(ctx context.Context, userID ULID, clientID string) (ConnectedAppRevokeResult, error) {
	return h.a.as.RevokeConnectedApp(ctx, userID, clientID)
}
func (h connectedHost) EmitAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	h.a.EmitAudit(ctx, action, target, md)
}
func (h connectedHost) OnRevoked(ctx context.Context, userID ULID, clientID string, res ConnectedAppRevokeResult) {
	if h.onRevoked != nil {
		h.onRevoked(ctx, ConnectedAppRevoked{UserID: userID, ClientID: clientID, RevokedAt: res.RevokedAt, AccessTokens: res.AccessTokens})
	}
}
func (h connectedHost) RateLimitByIP(n int) func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(n)
}
func (h connectedHost) UserLimiter(perMinute int) (func(context.Context, string) bool, func()) {
	allow := h.a.newAllower("connected_user", perMinute)
	blocked := h.a.hooks.Counter(MetricRateLimitBlockedTotal, Labels{AttrRule: "user"})
	return allow, blocked.Inc
}
func (h connectedHost) RequireAuth() func(http.Handler) http.Handler { return h.a.RequireAuth() }
func (h connectedHost) SessionCallerOnly(next http.Handler) http.Handler {
	return h.a.sessionCallerOnly(next)
}
func (h connectedHost) UserFromContext(ctx context.Context) (*User, bool) {
	return UserFromContext(ctx)
}
func (h connectedHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}
func (h connectedHost) Unauthenticated(w http.ResponseWriter, r *http.Request, code, detail string) {
	h.a.unauthenticated(w, r, code, detail)
}

// ListConnectedApps returns the OAuth clients holding a live refresh token for the user, most
// recently used first. It never fails because a client's metadata cannot be resolved.
func (a *TheAuth) ListConnectedApps(ctx context.Context, userID ULID) (ConnectedAppList, error) {
	if a.connected == nil {
		return ConnectedAppList{}, ErrConnectedAppsDisabled
	}
	return a.connected.List(ctx, userID)
}

// RevokeAllConnectedApps ends everything the user granted to any OAuth client, for account
// recovery. A user wide watermark refuses all evidence issued so far, access tokens and assertions
// with no stored row included, and every client with stored evidence is revoked like
// RevokeConnectedApp does. It returns the ids revoked, also beside an error; call it again then.
func (a *TheAuth) RevokeAllConnectedApps(ctx context.Context, userID ULID) ([]string, error) {
	if a.connected == nil {
		return nil, ErrConnectedAppsDisabled
	}
	return a.connected.RevokeAll(ctx, userID)
}

// RevokeConnectedApp ends the user's grant to clientID: pending codes, refresh tokens and, when
// AuthorizationServer.AccessTokenRevocation is on, live access tokens. Older codes, device and
// CIBA approvals and subject tokens are refused from then on. It returns ErrConnectedAppNotFound,
// after refusing earlier evidence all the same, when storage held nothing for the client. Any other
// error means a step failed; call it again.
// The client, delegations, agents, vault consents and sessions are left in place.
func (a *TheAuth) RevokeConnectedApp(ctx context.Context, userID ULID, clientID string) (ConnectedAppRevokeResult, error) {
	if a.connected == nil {
		return ConnectedAppRevokeResult{}, ErrConnectedAppsDisabled
	}
	return a.connected.Revoke(ctx, userID, clientID)
}

func (a *TheAuth) mountConnectedApps(r chi.Router) {
	if a.connected == nil {
		return
	}
	a.connected.Mount(r)
}

// sessionCallerOnly refuses token credentials: they are exempt from the Origin check, and an app's
// own token must never manage grants.
func (a *TheAuth) sessionCallerOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "dpop") {
			a.jsonError(w, r, http.StatusForbidden, CodeSessionRequired, "this route accepts session callers only")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Endpoint names for CaptchaConfig.Endpoints.
const (
	// CaptchaSignUp is POST {PathPrefix}/email-password/signup.
	CaptchaSignUp = captcha.SignUp
	// CaptchaSignIn is POST {PathPrefix}/email-password/signin.
	CaptchaSignIn = captcha.SignIn
	// CaptchaMagicLink is POST {PathPrefix}/magic-link.
	CaptchaMagicLink = captcha.MagicLink
	// CaptchaPasswordReset is POST {PathPrefix}/email-password/forgot, the reset request.
	CaptchaPasswordReset = captcha.PasswordReset
)

// Captcha wire names and the defaults of CaptchaConfig.
const (
	CaptchaBodyField            = captcha.BodyField
	DefaultCaptchaTokenHeader   = captcha.DefaultTokenHeader
	DefaultCaptchaTimeout       = captcha.DefaultTimeout
	DefaultCaptchaMaxTokenBytes = captcha.DefaultMaxTokenBytes
	DefaultCaptchaMaxBodyBytes  = captcha.DefaultMaxBodyBytes
	DefaultRecaptchaMinScore    = captcha.DefaultRecaptchaMinScore
)

// Captcha error codes, both sent with status 400.
const (
	CodeCaptchaRequired = captcha.CodeRequired
	CodeCaptchaFailed   = captcha.CodeFailed
)

// AuditCaptchaFailed is the audit action of a refused captcha check.
const AuditCaptchaFailed = captcha.AuditFailed

// DoctorCaptchaFailOpen reports Config.Captcha with FailOpen set.
const DoctorCaptchaFailOpen = doctor.DoctorCaptchaFailOpen

// DoctorCaptchaNoHostname reports Config.Captcha without CaptchaConfig.Hostname.
const DoctorCaptchaNoHostname = doctor.DoctorCaptchaNoHostname

// ErrCaptchaUnavailable is what a CaptchaVerifier wraps when the check could not be made. Only
// such errors, and running past CaptchaConfig.Timeout, are let through by FailOpen.
var ErrCaptchaUnavailable = captcha.ErrUnavailable

// CaptchaInput is one token to verify.
type CaptchaInput = captcha.Input

// CaptchaVerifier checks a token. Nil accepts it. An error wrapping ErrCaptchaUnavailable means the
// check could not be made; any other error rejects the token. It must honor the context.
type CaptchaVerifier = captcha.Verifier

// CaptchaConfig requires a solved captcha on selected public endpoints. Only Verifier is required.
// The token is read from TokenHeader, or from the "captchaToken" member of a JSON body.
type CaptchaConfig struct {
	// Verifier checks tokens, see NewTurnstileVerifier, NewHCaptchaVerifier and
	// NewRecaptchaVerifier.
	Verifier CaptchaVerifier
	// Endpoints names the guarded routes (default all of CaptchaSignUp, CaptchaSignIn,
	// CaptchaMagicLink and CaptchaPasswordReset).
	Endpoints []string
	// FailOpen lets a request with a token through when the check cannot be made, logging each one
	// at error level. The default refuses it. A missing or rejected token, and a provider answering
	// 429, are always refused.
	FailOpen bool
	// Timeout bounds one verification (default DefaultCaptchaTimeout).
	Timeout time.Duration
	// TokenHeader carries the token (default DefaultCaptchaTokenHeader).
	TokenHeader string
	// Hostname, when set, is the hostname the challenge must have been solved on.
	Hostname string
	// Actions overrides the expected action per endpoint name. The default is the endpoint name
	// with "_" for "-", for example "sign_in". An empty value skips the check for that endpoint.
	Actions map[string]string
	// MaxTokenBytes caps a token (default DefaultCaptchaMaxTokenBytes).
	MaxTokenBytes int
	// MaxBodyBytes caps the body buffered to find the token (default DefaultCaptchaMaxBodyBytes).
	// The guarded handlers read at most 16 KiB.
	MaxBodyBytes int64
}

// NewTurnstileVerifier verifies Cloudflare Turnstile tokens. A nil client uses the default
// transport.
func NewTurnstileVerifier(secret string, client *http.Client) (CaptchaVerifier, error) {
	return captcha.NewTurnstile(secret, client)
}

// NewHCaptchaVerifier verifies hCaptcha tokens. A nil client uses the default transport.
func NewHCaptchaVerifier(secret string, client *http.Client) (CaptchaVerifier, error) {
	return captcha.NewHCaptcha(secret, client)
}

// NewRecaptchaVerifier verifies reCAPTCHA v3 tokens scoring at least minScore (zero means
// DefaultRecaptchaMinScore). A nil client uses the default transport.
func NewRecaptchaVerifier(secret string, minScore float64, client *http.Client) (CaptchaVerifier, error) {
	return captcha.NewRecaptcha(secret, minScore, client)
}

// captchaHost is the unexported adapter internal/captcha reaches the root through.
type captchaHost struct{ a *TheAuth }

func (h captchaHost) ClientIP(r *http.Request) string { return h.a.clientIPOf(r) }
func (h captchaHost) EmitFailed(ctx context.Context, endpoint string, outcome captcha.Outcome) {
	h.a.EmitAudit(ctx, AuditCaptchaFailed, TargetRef{Type: "endpoint", ID: endpoint},
		map[string]any{"endpoint": endpoint, "reason": string(outcome)})
}
func (h captchaHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}

func newCaptchaGuard(a *TheAuth, cfg *CaptchaConfig) (*captcha.Guard, error) {
	if cfg == nil {
		return nil, nil
	}
	return captcha.NewGuard(&captcha.Settings{
		Verifier: cfg.Verifier, Endpoints: cfg.Endpoints, FailOpen: cfg.FailOpen, Timeout: cfg.Timeout,
		TokenHeader: cfg.TokenHeader, Hostname: cfg.Hostname, Actions: cfg.Actions,
		MaxTokenBytes: cfg.MaxTokenBytes, MaxBodyBytes: cfg.MaxBodyBytes,
	}, captchaHost{a})
}

// requireCaptcha guards the route named endpoint; it passes everything through when the feature is
// off or the endpoint is not configured.
func (a *TheAuth) requireCaptcha(endpoint string) func(http.Handler) http.Handler {
	return a.captcha.Require(endpoint)
}
