// Package handlers exposes the SAML SP-flow endpoints (/auth/saml/{connectionId}/login, /acs and /metadata).
// Per-organization connection CRUD lives in crud.go.
package handlers

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	internaloauth "github.com/glincker/theauth-go/v2/internal/oauth"
	"github.com/glincker/theauth-go/v2/internal/saml"
	"github.com/go-chi/chi/v5"
)

// Service is the minimum SAML SP surface the handler needs. Implemented
// by root *TheAuth via samlServiceAdapter so this package does not
// import root.
type Service interface {
	BeginLogin(ctx context.Context, connectionID models.ULID, relayState string) (string, error)
	FinishLogin(ctx context.Context, connectionID models.ULID, samlResponseB64, ua, ip string) (string, error)
	MetadataXML(ctx context.Context, connectionID models.ULID) ([]byte, error)
}

// SessionCookieConfig is the session cookie shape used after a
// successful ACS post.
type SessionCookieConfig struct {
	Name       string
	SecureFlag bool
	TTL        time.Duration
	// Policy carries Domain, SameSite and Partitioned. Secure is SecureFlag OR Policy.Secure.
	Policy httpsec.CookiePolicy
}

// Handler owns the three SAML SP HTTP endpoints, plus (when AttachCRUD
// has been called) the five per-organization SAML connection CRUD
// endpoints in crud.go. Both groups live on the same struct so the
// thin root forwarder constructs one value and mounts it twice (Mount
// for SP-flow, MountCRUD for connection CRUD).
type Handler struct {
	svc               Service
	sessionCookie     SessionCookieConfig
	postLoginRedirect string
	allowedRelay      []string

	// CRUD-side fields populated by AttachCRUD. Nil-valued when
	// AttachCRUD was not invoked; MountCRUD must not be called in that
	// case.
	connSvc     ConnectionService
	roleCheck   RoleChecker
	userFromCtx UserFromCtx
	unbound     bool
}

// New constructs a Handler. postLoginRedirect is the URL the browser
// is sent to when the IdP did not include a RelayState.
func New(svc Service, sessionCookie SessionCookieConfig, postLoginRedirect string) *Handler {
	return &Handler{svc: svc, sessionCookie: sessionCookie, postLoginRedirect: postLoginRedirect}
}

// SetAllowedRelayStates lists absolute URLs or "/" prefixes (a trailing "*"
// makes a prefix match) accepted as RelayState besides same-site paths.
func (h *Handler) SetAllowedRelayStates(allow []string) {
	h.allowedRelay = append([]string(nil), allow...)
}

// safeRelay returns relay when it is a same-site path, the configured
// post-login URL, or an allow-listed destination; otherwise the default.
func (h *Handler) safeRelay(relay string) string {
	if relay == "" || relay == h.postLoginRedirect {
		return h.postLoginRedirect
	}
	if strings.HasPrefix(relay, "/") && !strings.HasPrefix(relay, "//") &&
		!strings.HasPrefix(relay, "/\\") && !internaloauth.HasUnsafeRedirectChars(relay) {
		return relay
	}
	if m := internaloauth.MatchReturnTo(relay, h.allowedRelay); m != "" {
		return m
	}
	return h.postLoginRedirect
}

const (
	// defaultMaxACSBytes is far above a signed assertion with many group attributes.
	defaultMaxACSBytes = 1 << 20
	maxACSBytesEnv     = "THEAUTH_SAML_MAX_ACS_BYTES"
)

func maxACSBytes() int64 {
	if n, err := strconv.ParseInt(os.Getenv(maxACSBytesEnv), 10, 64); err == nil && n > 0 {
		return n
	}
	return defaultMaxACSBytes
}

// Mount registers /saml/{connectionId}/* under r. The metadata route takes no middleware.
func (h *Handler) Mount(r chi.Router, loginMiddleware, acsMiddleware []func(http.Handler) http.Handler) {
	r.Route("/saml", func(r chi.Router) {
		r.With(loginMiddleware...).Get("/{connectionId}/login", h.handleLogin)
		r.With(acsMiddleware...).Post("/{connectionId}/acs", h.handleACS)
		r.Get("/{connectionId}/metadata", h.handleMetadata)
	})
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	id, ok := pathULID(w, r, "connectionId")
	if !ok {
		return
	}
	relay := h.safeRelay(r.URL.Query().Get("RelayState"))
	redirect, err := h.svc.BeginLogin(h.bindBrowser(w, r), id, relay)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "saml login failed")
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (h *Handler) handleACS(w http.ResponseWriter, r *http.Request) {
	id, ok := pathULID(w, r, "connectionId")
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxACSBytes())
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			httpx.Error(w, http.StatusRequestEntityTooLarge, "response too large")
			return
		}
		httpx.Error(w, http.StatusBadRequest, "invalid form")
		return
	}
	samlResponse := r.FormValue("SAMLResponse")
	if samlResponse == "" {
		httpx.Error(w, http.StatusBadRequest, "missing SAMLResponse")
		return
	}
	relayState := r.FormValue("RelayState")
	token, err := h.svc.FinishLogin(h.bindBrowser(w, r), id, samlResponse, r.UserAgent(), clientIP(r))
	if err != nil {
		switch {
		case errors.Is(err, saml.ErrSAMLUnsignedAssertion), errors.Is(err, saml.ErrSAMLMissingEmail),
			errors.Is(err, models.ErrSSODomainUnverified):
			httpx.Error(w, http.StatusForbidden, err.Error())
		case errors.Is(err, saml.ErrSAMLInvalidAssertion):
			httpx.Error(w, http.StatusForbidden, "invalid saml assertion")
		default:
			httpx.Error(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	h.setSessionCookie(w, token)
	http.Redirect(w, r, h.safeRelay(relayState), http.StatusFound)
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, token string) {
	h.sessionCookie.Policy.WithSecure(h.sessionCookie.SecureFlag).
		Set(w, h.sessionCookie.Name, token, "/", time.Now().Add(h.sessionCookie.TTL))
}

func (h *Handler) handleMetadata(w http.ResponseWriter, r *http.Request) {
	id, ok := pathULID(w, r, "connectionId")
	if !ok {
		return
	}
	xmlBytes, err := h.svc.MetadataXML(r.Context(), id)
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(xmlBytes)
}

// pathULID parses a chi path parameter into a ULID. On parse failure
// it writes a 400 response and returns ok=false.
func pathULID(w http.ResponseWriter, r *http.Request, name string) (models.ULID, bool) {
	id, err := httpx.ParseULIDParam(chi.URLParam(r, name))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid "+name)
		return models.ULID{}, false
	}
	return id, true
}

// clientIP extracts the remote IP for audit / session annotation. SAML
// uses an XFF-aware variant (since deployments commonly sit behind a
// load balancer for IdP redirects). The unsigned XFF lookup mirrors
// the legacy root clientIP exactly so audit log content is unchanged.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for i := 0; i < len(xff); i++ {
			if xff[i] == ',' {
				return xff[:i]
			}
		}
		return xff
	}
	host := r.RemoteAddr
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			return host[:i]
		}
	}
	return host
}
