// Package connectedapps lets a user list and revoke the OAuth clients of this authorization server
// that hold a grant for them. The grant bookkeeping lives in internal/as; this package adds the
// account facing operations, the audit event and the routes.
package connectedapps

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-chi/chi/v5"
)

// Error codes of the routes and the audit action of a revocation.
const (
	CodeNotFound       = "connected_app_not_found"
	CodeUnavailable    = "connected_apps_unavailable"
	CodeSessionOnly    = "session_required"
	AuditRevoked       = "oauth.connected_app.revoked"
	defaultRevokeLimit = 30
	defaultListLimit   = 60
	// MaxClientIDLength is the width of the narrowest watermark key column.
	MaxClientIDLength = 2048
)

// Limits are the route budgets of the root ConnectedAppsConfig; zero or negative means the default.
type Limits struct {
	ListPerIP     int
	RevokePerIP   int
	RevokePerUser int
}

// Grants is the authorization server side of the feature.
type Grants interface {
	ListConnectedApps(ctx context.Context, userID models.ULID) (models.ConnectedAppList, error)
	BeginUserGrantRevocation(ctx context.Context, userID models.ULID) ([]string, error)
	RevokeConnectedApp(ctx context.Context, userID models.ULID, clientID string) (models.ConnectedAppRevokeResult, error)
}

// Host is what the feature needs from the root package. The Grants methods are read on every call,
// because the authorization server is built after the feature.
type Host interface {
	Grants
	audit.Emitter
	// OnRevoked runs the configured hook, if any, after a successful revocation.
	OnRevoked(ctx context.Context, userID models.ULID, clientID string, res models.ConnectedAppRevokeResult)
	RateLimitByIP(perMinute int) func(http.Handler) http.Handler
	// UserLimiter returns the per-user limiter of the revoke route and its blocked counter.
	UserLimiter(perMinute int) (allow func(ctx context.Context, key string) bool, blocked func())
	RequireAuth() func(http.Handler) http.Handler
	SessionCallerOnly(next http.Handler) http.Handler
	UserFromContext(ctx context.Context) (*models.User, bool)
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
	Unauthenticated(w http.ResponseWriter, r *http.Request, code, detail string)
}

// Service runs the feature.
type Service struct {
	host   Host
	limits Limits
}

// New builds the service.
func New(host Host, limits Limits) *Service {
	return &Service{host: host, limits: limits}
}

// List returns the OAuth clients holding a live refresh token for the user.
func (s *Service) List(ctx context.Context, userID models.ULID) (models.ConnectedAppList, error) {
	return s.host.ListConnectedApps(ctx, userID)
}

// RevokeAll ends everything the user granted to any OAuth client. It returns the ids revoked, also
// beside an error.
func (s *Service) RevokeAll(ctx context.Context, userID models.ULID) ([]string, error) {
	ids, err := s.host.BeginUserGrantRevocation(ctx, userID)
	errs := []error{}
	if err != nil {
		errs = append(errs, fmt.Errorf("theauth: revoke all connected apps: %w", err))
	}
	var revoked []string
	for _, id := range ids {
		switch _, err := s.Revoke(ctx, userID, id); {
		case errors.Is(err, models.ErrConnectedAppNotFound):
		case err != nil:
			errs = append(errs, err)
		default:
			revoked = append(revoked, id)
		}
	}
	return revoked, errors.Join(errs...)
}

// Revoke ends the user's grant to clientID, audits it and runs the hook.
func (s *Service) Revoke(ctx context.Context, userID models.ULID, clientID string) (models.ConnectedAppRevokeResult, error) {
	res, err := s.host.RevokeConnectedApp(ctx, userID, clientID)
	if err != nil {
		if errors.Is(err, models.ErrConnectedAppNotFound) {
			return res, err
		}
		return res, fmt.Errorf("theauth: revoke connected app: %w", err)
	}
	s.host.EmitAudit(ctx, AuditRevoked, models.TargetRef{Type: "oauth_client", ID: clientID}, map[string]any{
		"user_id": userID.String(), "access_tokens": res.AccessTokens,
		"refresh_tokens_revoked": res.RefreshTokensRevoked, "codes_deleted": res.CodesDeleted,
	})
	s.host.OnRevoked(ctx, userID, clientID, res)
	return res, nil
}

func positiveOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// Mount wires the account routes.
func (s *Service) Mount(r chi.Router) {
	h := s.host
	perIP := positiveOr(s.limits.RevokePerIP, defaultRevokeLimit)
	perUser := s.userLimit(positiveOr(s.limits.RevokePerUser, defaultRevokeLimit))
	listIP := h.RateLimitByIP(positiveOr(s.limits.ListPerIP, defaultListLimit))
	auth := h.RequireAuth()
	r.With(h.SessionCallerOnly, listIP, auth).Get("/account/connected-apps", s.handleList)
	r.With(h.SessionCallerOnly, h.RateLimitByIP(perIP), auth, perUser).Delete("/account/connected-apps", s.handleRevoke)
}

// userLimit runs after authentication, so one account cannot spread its budget over many
// addresses.
func (s *Service) userLimit(perMinute int) func(http.Handler) http.Handler {
	allow, blocked := s.host.UserLimiter(perMinute)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if user, ok := s.host.UserFromContext(r.Context()); ok && !allow(r.Context(), user.ID.String()) {
				blocked()
				w.Header().Set("Retry-After", "60")
				s.host.WriteError(w, r, http.StatusTooManyRequests, models.CodeRateLimited, "rate_limited")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request) {
	user, ok := s.host.UserFromContext(r.Context())
	if !ok {
		s.host.Unauthenticated(w, r, "auth.unauthenticated", "Missing or invalid session")
		return
	}
	list, err := s.List(r.Context(), user.ID)
	if err != nil {
		s.failure(w, r, "list", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, list)
}

func (s *Service) handleRevoke(w http.ResponseWriter, r *http.Request) {
	user, ok := s.host.UserFromContext(r.Context())
	if !ok {
		s.host.Unauthenticated(w, r, "auth.unauthenticated", "Missing or invalid session")
		return
	}
	// A query parameter, because CIMD client ids are URLs.
	clientID := r.URL.Query().Get("client_id")
	if clientID == "" {
		s.host.WriteError(w, r, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}
	res, err := s.Revoke(r.Context(), user.ID, clientID)
	switch {
	case errors.Is(err, models.ErrConnectedAppNotFound):
		s.host.WriteError(w, r, http.StatusNotFound, CodeNotFound, "connected app not found")
	case err != nil:
		s.failure(w, r, "revoke", err)
	default:
		httpx.WriteJSON(w, http.StatusOK, res)
	}
}

func (s *Service) failure(w http.ResponseWriter, r *http.Request, op string, err error) {
	slog.Error("theauth: connected apps request failed", "op", op, "err", err.Error())
	w.Header().Set("Retry-After", "1")
	s.host.WriteError(w, r, http.StatusServiceUnavailable, CodeUnavailable, "connected apps are temporarily unavailable, retry")
}
