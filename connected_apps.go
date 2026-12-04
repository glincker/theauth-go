package theauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	internalas "github.com/glincker/theauth-go/v2/internal/as"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-chi/chi/v5"
)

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
	CodeConnectedAppNotFound     = "connected_app_not_found"
	CodeConnectedAppsUnavailable = "connected_apps_unavailable"
	CodeSessionRequired          = "session_required"
)

// AuditConnectedAppRevoked is the audit action of a successful revocation.
const AuditConnectedAppRevoked = "oauth.connected_app.revoked"

// Connected apps errors. Match them with errors.Is.
var (
	ErrConnectedAppNotFound  = models.ErrConnectedAppNotFound
	ErrConnectedAppsDisabled = errors.New("theauth: connected apps are not enabled")
)

const (
	defaultConnectedAppRevokeLimit = 30
	defaultConnectedAppListLimit   = 60
	// maxConnectedClientIDLength is the width of the narrowest watermark key column.
	maxConnectedClientIDLength = 2048
)

type connectedExt struct{ cfg ConnectedAppsConfig }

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
	if c.MaxClientIDLength > maxConnectedClientIDLength {
		return nil, fmt.Errorf("theauth: ConnectedApps.MaxClientIDLength must be at most %d", maxConnectedClientIDLength)
	}
	a.connected = &connectedExt{cfg: *c}
	return &internalas.ConnectedAppsConfig{
		ClockSkew: c.ClockSkew, MaxApps: c.MaxApps, MaxClientIDLength: c.MaxClientIDLength, MetadataTimeout: c.MetadataTimeout,
		MetadataLookupTimeout: c.MetadataLookupTimeout, MetadataConcurrency: c.MetadataConcurrency,
	}, nil
}

// ListConnectedApps returns the OAuth clients holding a live refresh token for the user, most
// recently used first. It never fails because a client's metadata cannot be resolved.
func (a *TheAuth) ListConnectedApps(ctx context.Context, userID ULID) (ConnectedAppList, error) {
	if a.connected == nil {
		return ConnectedAppList{}, ErrConnectedAppsDisabled
	}
	return a.as.ListConnectedApps(ctx, userID)
}

// RevokeAllConnectedApps ends everything the user granted to any OAuth client, for account
// recovery. A user wide watermark refuses all evidence issued so far, access tokens and assertions
// with no stored row included, and every client with stored evidence is revoked like
// RevokeConnectedApp does. It returns the ids revoked, also beside an error; call it again then.
func (a *TheAuth) RevokeAllConnectedApps(ctx context.Context, userID ULID) ([]string, error) {
	if a.connected == nil {
		return nil, ErrConnectedAppsDisabled
	}
	ids, err := a.as.BeginUserGrantRevocation(ctx, userID)
	errs := []error{}
	if err != nil {
		errs = append(errs, fmt.Errorf("theauth: revoke all connected apps: %w", err))
	}
	var revoked []string
	for _, id := range ids {
		switch _, err := a.RevokeConnectedApp(ctx, userID, id); {
		case errors.Is(err, ErrConnectedAppNotFound):
		case err != nil:
			errs = append(errs, err)
		default:
			revoked = append(revoked, id)
		}
	}
	return revoked, errors.Join(errs...)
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
	res, err := a.as.RevokeConnectedApp(ctx, userID, clientID)
	if err != nil {
		if errors.Is(err, ErrConnectedAppNotFound) {
			return res, err
		}
		return res, fmt.Errorf("theauth: revoke connected app: %w", err)
	}
	a.EmitAudit(ctx, AuditConnectedAppRevoked, TargetRef{Type: "oauth_client", ID: clientID}, map[string]any{
		"user_id": userID.String(), "access_tokens": res.AccessTokens,
		"refresh_tokens_revoked": res.RefreshTokensRevoked, "codes_deleted": res.CodesDeleted,
	})
	if hook := a.connected.cfg.OnRevoked; hook != nil {
		hook(ctx, ConnectedAppRevoked{UserID: userID, ClientID: clientID, RevokedAt: res.RevokedAt, AccessTokens: res.AccessTokens})
	}
	return res, nil
}

func (a *TheAuth) mountConnectedApps(r chi.Router) {
	if a.connected == nil {
		return
	}
	c := a.connected.cfg
	perIP := positiveOr(c.RevokeRateLimitPerIP, defaultConnectedAppRevokeLimit)
	perUser := a.rateLimitConnectedUser(positiveOr(c.RevokeRateLimitPerUser, defaultConnectedAppRevokeLimit))
	listIP := a.RateLimitByIP(positiveOr(c.ListRateLimitPerIP, defaultConnectedAppListLimit))
	auth := a.RequireAuth()
	r.With(a.sessionCallerOnly, listIP, auth).Get("/account/connected-apps", a.handleConnectedAppList)
	r.With(a.sessionCallerOnly, a.RateLimitByIP(perIP), auth, perUser).Delete("/account/connected-apps", a.handleConnectedAppRevoke)
}

func positiveOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// rateLimitConnectedUser runs after authentication, so one account cannot spread its budget over
// many addresses.
func (a *TheAuth) rateLimitConnectedUser(perMinute int) func(http.Handler) http.Handler {
	allow := a.newAllower("connected_user", perMinute)
	blocked := a.hooks.Counter(MetricRateLimitBlockedTotal, Labels{AttrRule: "user"})
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if user, ok := UserFromContext(r.Context()); ok && !allow(r.Context(), user.ID.String()) {
				blocked.Inc()
				w.Header().Set("Retry-After", "60")
				a.jsonError(w, r, http.StatusTooManyRequests, CodeRateLimited, "rate_limited")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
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

func (a *TheAuth) handleConnectedAppList(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFromContext(r.Context())
	if !ok {
		a.unauthenticated(w, r, "auth.unauthenticated", "Missing or invalid session")
		return
	}
	list, err := a.ListConnectedApps(r.Context(), user.ID)
	if err != nil {
		a.connectedAppFailure(w, r, "list", err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *TheAuth) handleConnectedAppRevoke(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFromContext(r.Context())
	if !ok {
		a.unauthenticated(w, r, "auth.unauthenticated", "Missing or invalid session")
		return
	}
	// A query parameter, because CIMD client ids are URLs.
	clientID := r.URL.Query().Get("client_id")
	if clientID == "" {
		a.jsonError(w, r, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}
	res, err := a.RevokeConnectedApp(r.Context(), user.ID, clientID)
	switch {
	case errors.Is(err, ErrConnectedAppNotFound):
		a.jsonError(w, r, http.StatusNotFound, CodeConnectedAppNotFound, "connected app not found")
	case err != nil:
		a.connectedAppFailure(w, r, "revoke", err)
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

func (a *TheAuth) connectedAppFailure(w http.ResponseWriter, r *http.Request, op string, err error) {
	slog.Error("theauth: connected apps request failed", "op", op, "err", err.Error())
	w.Header().Set("Retry-After", "1")
	a.jsonError(w, r, http.StatusServiceUnavailable, CodeConnectedAppsUnavailable, "connected apps are temporarily unavailable, retry")
}
