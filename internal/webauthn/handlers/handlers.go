// Package handlers exposes the /auth/webauthn/* endpoints for passkey registration, login and credential
// management.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/webauthn"
	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
)

// Service is the WebAuthn surface this package's HTTP handlers need. The
// root *theauth.TheAuth constructs an adapter satisfying this interface
// (rather than passing *webauthn.Service directly) so FinishRegistration
// dispatches through the root forwarder that fires
// LifecycleHooks.OnSignup on a user's first credential. Passing the raw
// internal Service here would silently skip that hook.
type Service interface {
	BeginRegistration(ctx context.Context, userID models.ULID) (*protocol.CredentialCreation, string, error)
	FinishRegistration(ctx context.Context, userID models.ULID, challengeToken, name string, body io.Reader) (models.WebAuthnCredential, error)
	BeginConditionalRegistration(ctx context.Context, sess models.Session) (*protocol.CredentialCreation, string, error)
	PasskeySignals(ctx context.Context, userID models.ULID) (models.PasskeySignals, error)
	BeginLogin(ctx context.Context) (*protocol.CredentialAssertion, string, error)
	FinishLogin(ctx context.Context, challengeToken string, body io.Reader, ua, ip string) (string, models.Session, error)
	ListCredentials(ctx context.Context, userID models.ULID) ([]models.WebAuthnCredential, error)
	DeleteCredential(ctx context.Context, id, userID models.ULID) error
	RenameCredential(ctx context.Context, id, userID models.ULID, name string) error
}

// webauthnChallengeCookieName is the short-lived cookie set at /begin
// and read at /finish that binds the in-memory ceremony entry to the
// user agent. HttpOnly + SameSite=Lax mirrors the session cookie.
const webauthnChallengeCookieName = "theauth_webauthn_chal"

// ChallengeCookieName is the cookie that binds a passkey ceremony to the browser that began it.
const ChallengeCookieName = webauthnChallengeCookieName

// webauthnCookiePath scopes the challenge cookie to the WebAuthn
// route group so it is not sent on unrelated requests.
const webauthnCookiePath = "/auth/webauthn"

// SessionCookieConfig captures the session cookie shape needed after
// a successful FinishLogin.
type SessionCookieConfig struct {
	Name       string
	SecureFlag bool
	TTL        time.Duration
	// Policy carries Domain, SameSite and Partitioned. Secure is SecureFlag OR Policy.Secure.
	Policy httpsec.CookiePolicy
}

// ChallengeCookieConfig captures the challenge cookie shape (just
// SecureFlag + TTL; Name + Path are constants above).
type ChallengeCookieConfig struct {
	// Path scopes the challenge cookie. Empty means "/auth/webauthn".
	Path       string
	SecureFlag bool
	TTL        time.Duration
	// Policy carries Domain, SameSite and Partitioned. Secure is SecureFlag OR Policy.Secure.
	Policy httpsec.CookiePolicy
}

// Handler owns the WebAuthn HTTP endpoints.
type Handler struct {
	svc           Service
	sessionFrom   func(r *http.Request) (*models.Session, bool)
	signalsInBody bool
	sessionCookie SessionCookieConfig
	challengeCfg  ChallengeCookieConfig
	userFromCtx   func(r *http.Request) (*models.User, bool)
	clientIP      func(*http.Request) string
	// factorAuth, when set, replaces requireAuth on routes that add or remove a passkey.
	factorAuth func(http.Handler) http.Handler
}

// SetFactorChangeAuth installs a stricter auth middleware for register and delete.
func (h *Handler) SetFactorChangeAuth(mw func(http.Handler) http.Handler) { h.factorAuth = mw }

// New constructs a Handler. The userFromCtx indirection lets the
// register and credential endpoints pull the authenticated user out
// of the request context without importing the root.
func New(
	svc Service,
	sessionCookie SessionCookieConfig,
	challengeCfg ChallengeCookieConfig,
	userFromCtx func(r *http.Request) (*models.User, bool),
) *Handler {
	return &Handler{
		svc:           svc,
		sessionCookie: sessionCookie,
		challengeCfg:  challengeCfg,
		userFromCtx:   userFromCtx,
	}
}

// SetClientIP installs the function that derives the client address for throttling, audit and
// session records. The default is the connection address; the root installs a resolver that
// honors Config.TrustedProxies. A nil fn is ignored.
func (h *Handler) SetClientIP(fn func(*http.Request) string) {
	if fn != nil {
		h.clientIP = fn
	}
}

// SetSessionFromContext installs the lookup of the authenticated session, which a conditional
// create is bound to. Without it conditional ceremonies are refused.
func (h *Handler) SetSessionFromContext(fn func(r *http.Request) (*models.Session, bool)) {
	h.sessionFrom = fn
}

// SetSignalsInResponses makes delete and rename answer with the user's passkey signals.
func (h *Handler) SetSignalsInResponses(on bool) { h.signalsInBody = on }

func (h *Handler) ipOf(r *http.Request) string {
	if h.clientIP != nil {
		return h.clientIP(r)
	}
	return httpx.ClientIP(r)
}

// Mount registers /webauthn/* under r. The caller supplies the
// ipLimit rate-limit middleware and the requireAuth middleware so the
// auth + rate-limit state stays owned by root.
func (h *Handler) Mount(r chi.Router, ipLimit, requireAuth func(http.Handler) http.Handler) {
	factorAuth := requireAuth
	if h.factorAuth != nil {
		factorAuth = h.factorAuth
	}
	r.Route("/webauthn", func(r chi.Router) {
		r.With(ipLimit, factorAuth).Post("/register/begin", h.handleRegisterBegin)
		r.With(ipLimit, factorAuth).Post("/register/finish", h.handleRegisterFinish)
		r.With(ipLimit).Post("/login/begin", h.handleLoginBegin)
		r.With(ipLimit).Post("/login/finish", h.handleLoginFinish)
		r.With(requireAuth).Get("/credentials", h.handleCredentialsList)
		r.With(factorAuth).Delete("/credentials/{id}", h.handleCredentialsDelete)
		r.With(requireAuth).Patch("/credentials/{id}", h.handleCredentialsRename)
		r.With(requireAuth).Get("/signals", h.handleSignals)
	})
}

func (h *Handler) challengePath() string {
	if h.challengeCfg.Path != "" {
		return h.challengeCfg.Path
	}
	return webauthnCookiePath
}

func (h *Handler) setChallengeCookie(w http.ResponseWriter, token string) {
	h.challengeCfg.Policy.WithSecure(h.challengeCfg.SecureFlag).
		Set(w, webauthnChallengeCookieName, token, h.challengePath(), time.Now().Add(h.challengeCfg.TTL))
}

func (h *Handler) clearChallengeCookie(w http.ResponseWriter) {
	h.challengeCfg.Policy.WithSecure(h.challengeCfg.SecureFlag).Clear(w, webauthnChallengeCookieName, h.challengePath())
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, token string) {
	h.sessionCookie.Policy.WithSecure(h.sessionCookie.SecureFlag).
		Set(w, h.sessionCookie.Name, token, "/", time.Now().Add(h.sessionCookie.TTL))
}

// wantsConditional reports whether the caller asked for a conditional create, by query or JSON
// body. Anything else, including a body that does not parse, is a normal ceremony.
func wantsConditional(w http.ResponseWriter, r *http.Request) bool {
	const conditional = string(protocol.MediationConditional)
	if r.URL.Query().Get("mediation") == conditional {
		return true
	}
	var body struct {
		Mediation string `json:"mediation"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&body)
	return err == nil && body.Mediation == conditional
}

func (h *Handler) beginRegistration(w http.ResponseWriter, r *http.Request) (*protocol.CredentialCreation, string, error) {
	user, _ := h.userFromCtx(r)
	if !wantsConditional(w, r) {
		return h.svc.BeginRegistration(r.Context(), user.ID)
	}
	var sess models.Session
	if h.sessionFrom != nil {
		if s, ok := h.sessionFrom(r); ok && s != nil {
			sess = *s
		}
	}
	return h.svc.BeginConditionalRegistration(r.Context(), sess)
}

func (h *Handler) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	creation, tok, err := h.beginRegistration(w, r)
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	h.setChallengeCookie(w, tok)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(creation)
}

func (h *Handler) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	chal, err := r.Cookie(webauthnChallengeCookieName)
	if err != nil || chal.Value == "" {
		httpx.Error(w, http.StatusBadRequest, "missing challenge cookie")
		return
	}
	h.clearChallengeCookie(w)
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	name := r.URL.Query().Get("name")
	cred, err := h.svc.FinishRegistration(r.Context(), user.ID, chal.Value, name, r.Body)
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(cred)
}

func (h *Handler) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	assertion, tok, err := h.svc.BeginLogin(r.Context())
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	h.setChallengeCookie(w, tok)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(assertion)
}

func (h *Handler) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	chal, err := r.Cookie(webauthnChallengeCookieName)
	if err != nil || chal.Value == "" {
		httpx.Error(w, http.StatusBadRequest, "missing challenge cookie")
		return
	}
	h.clearChallengeCookie(w)
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	sessTok, _, err := h.svc.FinishLogin(r.Context(), chal.Value, r.Body, r.UserAgent(), h.ipOf(r))
	var unknown *webauthn.UnknownCredential
	if errors.As(err, &unknown) {
		writeUnknownCredential(w, err, unknown)
		return
	}
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	h.setSessionCookie(w, sessTok)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// writeUnknownCredential answers with the usual status and message plus what the page needs to
// call PublicKeyCredential.signalUnknownCredential.
func writeUnknownCredential(w http.ResponseWriter, err error, u *webauthn.UnknownCredential) {
	message := u.Error()
	var te *models.TheAuthError
	if errors.As(err, &te) {
		message = te.Message
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(struct {
		Code         string `json:"code"`
		Message      string `json:"message"`
		RPID         string `json:"rpId"`
		CredentialID string `json:"credentialId"`
	}{models.CodePasskeyUnknown, message, u.RPID, u.CredentialID})
}

func (h *Handler) handleSignals(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	signals, err := h.svc.PasskeySignals(r.Context(), user.ID)
	if err != nil {
		slog.Error("theauth: passkey signals failed", "user_id", user.ID.String(), "err", err.Error())
		httpx.Error(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(signals)
}

// changed answers a successful delete or rename. A signal read failure falls back to 204, because
// the change already happened.
func (h *Handler) changed(w http.ResponseWriter, r *http.Request, userID models.ULID) {
	if h.signalsInBody {
		signals, err := h.svc.PasskeySignals(r.Context(), userID)
		if err == nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]models.PasskeySignals{"signals": signals})
			return
		}
		slog.Warn("theauth: passkey signals after change failed", "user_id", userID.String(), "err", err.Error())
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleCredentialsList(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	creds, err := h.svc.ListCredentials(r.Context(), user.ID)
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(creds)
}

func (h *Handler) handleCredentialsDelete(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	idStr := chi.URLParam(r, "id")
	id, err := httpx.ParseULIDParam(idStr)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid credential id")
		return
	}
	if err := h.svc.DeleteCredential(r.Context(), id, user.ID); err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	h.changed(w, r, user.ID)
}

func (h *Handler) handleCredentialsRename(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	id, err := httpx.ParseULIDParam(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid credential id", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if err := h.svc.RenameCredential(r.Context(), id, user.ID, body.Name); err != nil {
		if errors.Is(err, webauthn.ErrRenameUnsupported) {
			http.Error(w, "rename not supported by storage", http.StatusNotImplemented)
			return
		}
		httpx.ErrToHTTP(w, err)
		return
	}
	h.changed(w, r, user.ID)
}
