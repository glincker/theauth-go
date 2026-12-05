package ssodomain

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/admin"
	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-chi/chi/v5"
)

// Settings is the root SSODomainsConfig, field for field.
type Settings struct {
	TXTPrefix               string
	Resolver                Resolver
	LookupTimeout           time.Duration
	RecheckInterval         time.Duration
	GraceFailures           int
	MaxDomainsPerConnection int
	RequireVerified         bool
	DiscoveryRateLimitPerIP int
}

const (
	defaultLookupTimeout  = 5 * time.Second
	defaultGraceFailures  = 3
	defaultDiscoveryLimit = 10
	defaultMaxDomains     = 50
	// bodyLimit caps the request bodies of the SSO domain routes.
	bodyLimit    = 1 << 12
	discoverPath = "/sso/discover"
)

// CodeConnectionNotFound is returned, with status 404, by POST /sso/discover.
const CodeConnectionNotFound = "sso_connection_not_found"

// Problem codes of the SSO domain admin routes.
const (
	problemInvalid      = "sso.domain_invalid"
	problemTaken        = "sso.domain_taken"
	problemLimit        = "sso.domain_limit"
	problemUnproven     = "sso.domain_unproven"
	problemLookupFailed = "sso.dns_lookup_failed"
)

// Host is what the routes need from the root package.
type Host interface {
	RateLimitByIP(perMinute int) func(http.Handler) http.Handler
	// AdminRateLimit is the general per-IP budget, used by the verify route.
	AdminRateLimit() func(http.Handler) http.Handler
	RequireSAMLAdmin() func(http.Handler) http.Handler
	SAMLConnectionByID(r *http.Request, id models.ULID) (*models.SAMLConnection, error)
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
	// LoginURL is the absolute SAML login URL of a connection.
	LoginURL(connectionID models.ULID) string
}

// Feature is the SSO domains feature: the service plus its routes.
type Feature struct {
	Settings Settings
	Svc      *Service
	host     Host
}

// NewFeature validates s, applies its defaults and builds the service. The caller has checked that
// SAML is configured and that storage has the capability.
func NewFeature(s Settings, store Store, conns Connections, em audit.Emitter, host Host) (*Feature, error) {
	if s.LookupTimeout < 0 || s.RecheckInterval < 0 || s.GraceFailures < 0 || s.DiscoveryRateLimitPerIP < 0 ||
		s.MaxDomainsPerConnection < 0 {
		return nil, errors.New("theauth: Config.SSODomains durations and limits must not be negative")
	}
	prefix, err := NormalizePrefix(s.TXTPrefix)
	if err != nil {
		return nil, err
	}
	s.TXTPrefix = prefix
	if s.Resolver == nil {
		s.Resolver = NetResolver{}
	}
	if s.LookupTimeout == 0 {
		s.LookupTimeout = defaultLookupTimeout
	}
	if s.GraceFailures == 0 {
		s.GraceFailures = defaultGraceFailures
	}
	if s.MaxDomainsPerConnection == 0 {
		s.MaxDomainsPerConnection = defaultMaxDomains
	}
	if s.DiscoveryRateLimitPerIP == 0 {
		s.DiscoveryRateLimitPerIP = defaultDiscoveryLimit
	}
	return &Feature{Settings: s, host: host, Svc: New(store, conns, em, Config{
		TXTPrefix: s.TXTPrefix, Resolver: s.Resolver, LookupTimeout: s.LookupTimeout,
		RecheckInterval: s.RecheckInterval, GraceFailures: s.GraceFailures, MaxDomains: s.MaxDomainsPerConnection,
	})}, nil
}

// MountDiscovery mounts the public home realm discovery route under PathPrefix.
func (f *Feature) MountDiscovery(r chi.Router) {
	if f == nil {
		return
	}
	r.With(f.host.RateLimitByIP(f.Settings.DiscoveryRateLimitPerIP)).Post(discoverPath, f.handleDiscover)
}

// handleDiscover reveals whether a domain routes to single sign-on, which home realm discovery
// cannot avoid. It never looks at accounts, so it says nothing about the address itself.
func (f *Feature) handleDiscover(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		f.host.WriteError(w, r, http.StatusBadRequest, "invalid_request", "invalid body")
		return
	}
	conn, ok, err := f.Svc.ConnectionForEmail(r.Context(), body.Email)
	if err != nil {
		slog.Error("theauth: sso discovery failed", "err", err.Error())
		f.host.WriteError(w, r, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if !ok {
		f.host.WriteError(w, r, http.StatusNotFound, CodeConnectionNotFound, "no single sign-on connection for this address")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"connectionId": conn.ID.String(),
		"loginUrl":     f.host.LoginURL(conn.ID),
	})
}

// MountAdmin wires the domain routes under the org-scoped admin tree, which already enforces
// authentication and the active organization.
func (f *Feature) MountAdmin(r chi.Router) {
	if f == nil {
		return
	}
	r.Route("/saml/connections/{connectionID}/domains", func(r chi.Router) {
		r.Use(f.host.RequireSAMLAdmin())
		r.Get("/", f.handleAdminList)
		r.Post("/", f.handleAdminAdd)
		r.With(f.host.AdminRateLimit()).Post("/{domainID}/verify", f.handleAdminVerify)
		r.Delete("/{domainID}", f.handleAdminRemove)
	})
}

// adminConnection resolves the path connection and hides those of other organizations.
func (f *Feature) adminConnection(w http.ResponseWriter, r *http.Request) (models.ULID, bool) {
	orgID, okOrg := httpx.ParseULIDPath(r, "orgID")
	id, ok := httpx.ParseULIDPath(r, "connectionID")
	if !okOrg || !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid id", "")
		return models.ULID{}, false
	}
	conn, err := f.host.SAMLConnectionByID(r, id)
	if err != nil && !errors.Is(err, models.ErrStorageNotFound) {
		writeProblem(w, err)
		return models.ULID{}, false
	}
	if err != nil || conn.OrganizationID != orgID {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "connection not found", "")
		return models.ULID{}, false
	}
	return id, true
}

// adminDomain resolves the path domain and hides those of other connections.
func (f *Feature) adminDomain(w http.ResponseWriter, r *http.Request) (models.ULID, bool) {
	connID, ok := f.adminConnection(w, r)
	if !ok {
		return models.ULID{}, false
	}
	id, ok := httpx.ParseULIDPath(r, "domainID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid domainID", "")
		return models.ULID{}, false
	}
	d, err := f.Svc.Get(r.Context(), id)
	if err == nil && d.ConnectionID != connID {
		err = ErrNotFound
	}
	if err != nil {
		writeProblem(w, err)
		return models.ULID{}, false
	}
	return id, true
}

func writeProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "domain not found", "")
	case errors.Is(err, ErrInvalidDomain):
		admin.Write(w, http.StatusBadRequest, problemInvalid, "not a domain that can be claimed", "")
	case errors.Is(err, models.ErrSSODomainTaken):
		admin.Write(w, http.StatusConflict, problemTaken, "domain is verified by another connection", "")
	case errors.Is(err, ErrLimit):
		admin.Write(w, http.StatusConflict, problemLimit, "the connection holds the maximum number of domains", "")
	case errors.Is(err, ErrUnproven):
		admin.Write(w, http.StatusUnprocessableEntity, problemUnproven, "the TXT record is missing or does not match", "")
	case errors.Is(err, ErrLookupFailed):
		admin.Write(w, http.StatusBadGateway, problemLookupFailed, "the DNS lookup failed", "")
	default:
		slog.Error("theauth: sso domain request failed", "err", err.Error())
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
	}
}

func (f *Feature) handleAdminList(w http.ResponseWriter, r *http.Request) {
	connID, ok := f.adminConnection(w, r)
	if !ok {
		return
	}
	list, err := f.Svc.List(r.Context(), connID)
	if err != nil {
		writeProblem(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string][]models.SSODomain{"domains": list})
}

func (f *Feature) handleAdminAdd(w http.ResponseWriter, r *http.Request) {
	connID, ok := f.adminConnection(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Domain == "" {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "domain is required", "")
		return
	}
	d, err := f.Svc.Add(r.Context(), connID, body.Domain)
	if err != nil {
		writeProblem(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, d)
}

func (f *Feature) handleAdminVerify(w http.ResponseWriter, r *http.Request) {
	id, ok := f.adminDomain(w, r)
	if !ok {
		return
	}
	d, err := f.Svc.Verify(r.Context(), id)
	if err != nil {
		writeProblem(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

func (f *Feature) handleAdminRemove(w http.ResponseWriter, r *http.Request) {
	id, ok := f.adminDomain(w, r)
	if !ok {
		return
	}
	if err := f.Svc.Remove(r.Context(), id); err != nil {
		writeProblem(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// LoginURL joins the base URL, path prefix and the connection's login path.
func LoginURL(baseURL, pathPrefix string, connectionID models.ULID) string {
	return strings.TrimRight(baseURL, "/") + pathPrefix + "/saml/" + connectionID.String() + "/login"
}
