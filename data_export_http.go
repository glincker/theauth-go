package theauth

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/go-chi/chi/v5"
)

const dataExportPath = "/me/export"

func (a *TheAuth) mountDataExport(r chi.Router) {
	if a.dataExport == nil {
		return
	}
	r.With(a.sessionCallerOnly, a.RateLimitByIP(a.rateLimitPerIP), a.RequireAuth()).Get(dataExportPath, a.handleDataExport)
}

func (a *TheAuth) handleDataExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	// Ahead of the budget: a navigation from another site must not save the file or spend it.
	if !httpsec.DownloadAllowed(r, a.baseURL, a.trustedOrigins) {
		a.jsonError(w, r, http.StatusForbidden, "csrf_origin_rejected", "request origin is not trusted")
		return
	}
	fail := func(err error) {
		slog.Error("theauth: data export failed", "user_id", sess.UserID.String(), "err", err.Error())
		a.jsonError(w, r, http.StatusInternalServerError, "internal", "internal error")
	}
	if _, err := a.recentSession(r.Context(), *sess, a.dataExport.cfg.RecentAuth); err != nil {
		var te *TheAuthError
		switch {
		case errors.Is(err, ErrSessionExpired):
			a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		case errors.As(err, &te) && te.Code == CodeReauthRequired:
			// Same answer as RequireRecentAuth, so clients handle one shape.
			a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+a.pathPrefix+"/step-up", "")
		default:
			fail(err)
		}
		return
	}
	out, err := a.collectUserData(r.Context(), sess.UserID)
	if err != nil {
		fail(err)
		return
	}
	// Encoded before any header is committed, so a bad Extra value is a clean 500.
	body, err := json.Marshal(out)
	if err != nil {
		fail(err)
		return
	}
	// Spent only for a file that can be sent. RateLimitByIP bounds the work of failed and refused tries.
	if allowed, retry := a.allowDataExport(r.Context(), sess.UserID); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(retry.Seconds())))))
		a.jsonError(w, r, http.StatusTooManyRequests, CodeRateLimited, "too many data exports")
		return
	}
	a.auditDataExport(r.Context(), sess.UserID, out)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="theauth-export-`+sess.UserID.String()+`.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}
