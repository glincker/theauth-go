package theauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/go-chi/chi/v5"
)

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
