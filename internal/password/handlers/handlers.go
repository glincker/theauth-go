// Package handlers exposes the /auth/email-password/* endpoints for signup, signin, forgot and reset.
package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/password"
	"github.com/go-chi/chi/v5"
)

// SetupTokenHeader carries the first-run setup token on signup requests.
const SetupTokenHeader = "X-Setup-Token"

// Service is the password surface this package's HTTP handlers need. The
// root *theauth.TheAuth constructs an adapter satisfying this interface
// (rather than passing *password.Service directly) so Signup/Signin/Reset
// dispatch through the root forwarders that fire LifecycleHooks
// (OnSignup, OnSignin, OnPasswordChange). Passing the raw internal
// Service here would silently skip those hooks.
type Service interface {
	Signup(ctx context.Context, emailAddr, pw string) (*models.User, string, error)
	Signin(ctx context.Context, emailAddr, pw, userAgent, ip string) (string, *models.User, password.SigninStep, error)
	RequestReset(ctx context.Context, emailAddr string) error
	Reset(ctx context.Context, token, newPassword string) error
}

// CookieConfig captures the session cookie attributes the password
// flow needs to mint a Set-Cookie. Owned by the root TheAuth and
// passed by value at construction so this package does not import the
// root.
type CookieConfig struct {
	Name       string
	SecureFlag bool
	TTL        time.Duration
	// Policy carries Domain, SameSite and Partitioned. Secure is SecureFlag OR Policy.Secure.
	Policy httpsec.CookiePolicy
	// DeviceCookieName, when set, is read at signin so a remembered device
	// can skip the TOTP prompt. Empty disables trusted devices.
	DeviceCookieName string
}

// Handler owns the four password HTTP endpoints. It depends on the
// Service interface for business logic and on a CookieConfig for the
// session cookie shape.
type Handler struct {
	svc      Service
	cookie   CookieConfig
	clientIP func(*http.Request) string
	guards   Guards
}

// New constructs a Handler. Both arguments are required; pass a Service
// adapter constructed by the root (so LifecycleHooks fire) and a
// populated CookieConfig matching the operator session settings.
func New(svc Service, cookie CookieConfig) *Handler {
	return &Handler{svc: svc, cookie: cookie}
}

// SetClientIP installs the function that derives the client address for throttling, audit and
// session records. The default is the connection address; the root installs a resolver that
// honors Config.TrustedProxies. A nil fn is ignored.
func (h *Handler) SetClientIP(fn func(*http.Request) string) {
	if fn != nil {
		h.clientIP = fn
	}
}

func (h *Handler) ipOf(r *http.Request) string {
	if h.clientIP != nil {
		return h.clientIP(r)
	}
	return httpx.ClientIP(r)
}

// Guards are optional per route checks that run after the IP limit and before the email limit and
// the handler. A nil guard is skipped.
type Guards struct {
	Signup, Signin, Forgot func(http.Handler) http.Handler
}

// SetGuards installs g. Call it before Mount.
func (h *Handler) SetGuards(g Guards) { h.guards = g }

func guarded(g func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	if g == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return g
}

// Mount registers the /email-password/* subroutes onto r. The caller
// supplies ipLimit + emailLimit middlewares so the bucket state stays
// owned by the root middleware layer.
func (h *Handler) Mount(r chi.Router, ipLimit, emailLimit func(http.Handler) http.Handler) {
	r.With(ipLimit, guarded(h.guards.Signup)).Post("/signup", h.handleSignup)
	r.With(ipLimit, guarded(h.guards.Signin), emailLimit).Post("/signin", h.handleSignin)
	r.With(ipLimit, guarded(h.guards.Forgot), emailLimit).Post("/forgot", h.handleForgot)
	r.With(ipLimit).Post("/reset", h.handleReset)
}

// decodeCredsBody reads the standard {email, password} JSON body with
// a 16 KiB cap. Returns ok=false after writing a 400 response if
// parsing fails.
func decodeCredsBody(w http.ResponseWriter, r *http.Request) (email, pw, setupToken string, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	var body struct {
		Email      string `json:"email"`
		Password   string `json:"password"`
		SetupToken string `json:"setupToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return "", "", "", false
	}
	if body.Email == "" || body.Password == "" {
		httpx.Error(w, http.StatusBadRequest, "email and password are required")
		return "", "", "", false
	}
	return body.Email, body.Password, body.SetupToken, true
}

func (h *Handler) handleSignup(w http.ResponseWriter, r *http.Request) {
	email, pw, setupToken, ok := decodeCredsBody(w, r)
	if !ok {
		return
	}
	if hdr := r.Header.Get(SetupTokenHeader); hdr != "" {
		setupToken = hdr
	}
	ctx := password.WithSignupMeta(r.Context(), password.SignupMeta{SetupToken: setupToken, IP: h.ipOf(r), UserAgent: r.UserAgent()})
	_, sessToken, err := h.svc.Signup(ctx, email, pw)
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	h.setSessionCookie(w, sessToken)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (h *Handler) handleSignin(w http.ResponseWriter, r *http.Request) {
	email, pw, _, ok := decodeCredsBody(w, r)
	if !ok {
		return
	}
	ip := h.ipOf(r)
	ua := r.UserAgent()
	ctx := r.Context()
	if h.cookie.DeviceCookieName != "" {
		if c, cerr := r.Cookie(h.cookie.DeviceCookieName); cerr == nil && c.Value != "" {
			ctx = password.WithDeviceToken(ctx, c.Value)
		}
	}
	sessToken, _, step, err := h.svc.Signin(ctx, email, pw, ua, ip)
	if err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	h.setSessionCookie(w, sessToken)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if step == password.SigninStepTOTPRequired {
		_, _ = w.Write([]byte(`{"step":"totp_required"}`))
		return
	}
	_, _ = w.Write([]byte(`{"ok":true,"step":"full"}`))
}

func (h *Handler) handleForgot(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := h.svc.RequestReset(r.Context(), body.Email); err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"sent":true}`))
}

func (h *Handler) handleReset(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	var body struct {
		Token       string `json:"token"`
		NewPassword string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.Token == "" || body.NewPassword == "" {
		httpx.Error(w, http.StatusBadRequest, "token and newPassword are required")
		return
	}
	if err := h.svc.Reset(r.Context(), body.Token, body.NewPassword); err != nil {
		httpx.ErrToHTTP(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// setSessionCookie writes the session cookie for password endpoints.
// Mirrors the magic-link-verify cookie semantics so /auth/me works the
// same regardless of which signin path was used.
func (h *Handler) setSessionCookie(w http.ResponseWriter, token string) {
	h.cookie.Policy.WithSecure(h.cookie.SecureFlag).Set(w, h.cookie.Name, token, "/", time.Now().Add(h.cookie.TTL))
}
