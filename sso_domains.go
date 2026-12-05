package theauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/admin"
	"github.com/glincker/theauth-go/v2/internal/doctor"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ssodomain"
	"github.com/go-chi/chi/v5"
)

// SSODomainsConfig turns on domain ownership proof for SAML connections and home realm discovery.
// Nil (the default) mounts no routes and changes nothing. It needs Config.SAML, and storage must
// implement SSODomainStorage. See docs/sso-domains.md.
type SSODomainsConfig struct {
	// TXTPrefix is put in front of the domain to form the record name (default "_theauth-challenge").
	TXTPrefix string
	// Resolver looks up TXT records (default the system resolver through net.Resolver).
	Resolver SSODomainResolver
	// LookupTimeout bounds one lookup (default 5s).
	LookupTimeout time.Duration
	// RecheckInterval is how old a verified domain's last check must be before RecheckSSODomains
	// looks it up again. Zero (the default) never rechecks. Nothing rechecks on its own.
	RecheckInterval time.Duration
	// GraceFailures is how many consecutive rechecks finding no matching record remove verification
	// (default 3). Failed lookups do not count.
	GraceFailures int
	// MaxDomainsPerConnection caps the claims, verified or not, one connection may hold (default 50).
	MaxDomainsPerConnection int
	// RequireVerified refuses any SAML sign-in whose email domain is not verified for that
	// connection. Off by default so existing connections keep working; verify their domains before
	// turning it on. Discovery routes by verified domains whatever this says.
	RequireVerified bool
	// DiscoveryRateLimitPerIP is the per-IP per-minute budget of POST /sso/discover (default 10).
	DiscoveryRateLimitPerIP int
}

// SSODomainResolver looks up TXT records. LookupTXT must honor the context deadline.
type SSODomainResolver = ssodomain.Resolver

// SSORecheckResult counts one RecheckSSODomains pass.
type SSORecheckResult = ssodomain.RecheckResult

// Errors of SSO domain verification.
var (
	// ErrSSODomainsDisabled is returned by the domain methods when Config.SSODomains is nil.
	ErrSSODomainsDisabled = errors.New("theauth: sso domains are not enabled")
	// ErrSSODomainInvalid refuses a name that cannot be claimed.
	ErrSSODomainInvalid = ssodomain.ErrInvalidDomain
	// ErrSSODomainNotFound is returned for an unknown domain id.
	ErrSSODomainNotFound = ssodomain.ErrNotFound
	// ErrSSODomainUnproven means the TXT record is missing or holds another value.
	ErrSSODomainUnproven = ssodomain.ErrUnproven
	// ErrSSODomainLookupFailed means DNS gave no usable answer.
	ErrSSODomainLookupFailed = ssodomain.ErrLookupFailed
	// ErrSSODomainLimit refuses a claim beyond MaxDomainsPerConnection.
	ErrSSODomainLimit = ssodomain.ErrLimit
	// ErrSSODomainTaken means another connection holds the verified claim.
	ErrSSODomainTaken = models.ErrSSODomainTaken
	// ErrSSODomainUnverified is returned by FinishSAMLLogin under RequireVerified.
	ErrSSODomainUnverified = models.ErrSSODomainUnverified
)

// CodeSSOConnectionNotFound is returned, with status 404, by POST /sso/discover for every address
// that routes nowhere.
const CodeSSOConnectionNotFound = "sso_connection_not_found"

// DoctorSSODomainsUnverifiedRouting is the SSO domains doctor finding ID.
const DoctorSSODomainsUnverifiedRouting = doctor.DoctorSSODomainsUnverifiedRouting

const (
	defaultSSOLookupTimeout  = 5 * time.Second
	defaultSSOGraceFailures  = 3
	defaultSSODiscoveryLimit = 10
	defaultSSOMaxDomains     = 50
)

type ssoDomainsExt struct {
	cfg SSODomainsConfig
	svc *ssodomain.Service
}

// setupSSODomains validates Config.SSODomains. It runs before the SAML service is built.
func (a *TheAuth) setupSSODomains(cfg *Config) error {
	if cfg.SSODomains == nil {
		return nil
	}
	c := *cfg.SSODomains
	if cfg.SAML == nil {
		return errors.New("theauth: Config.SSODomains requires Config.SAML")
	}
	store, ok := cfg.storageRaw.(SSODomainStorage)
	if !ok {
		return missingCapability("SSODomainStorage (required by Config.SSODomains)")
	}
	if c.LookupTimeout < 0 || c.RecheckInterval < 0 || c.GraceFailures < 0 || c.DiscoveryRateLimitPerIP < 0 ||
		c.MaxDomainsPerConnection < 0 {
		return errors.New("theauth: Config.SSODomains durations and limits must not be negative")
	}
	prefix, err := ssodomain.NormalizePrefix(c.TXTPrefix)
	if err != nil {
		return err
	}
	c.TXTPrefix = prefix
	if c.Resolver == nil {
		c.Resolver = ssodomain.NetResolver{}
	}
	if c.LookupTimeout == 0 {
		c.LookupTimeout = defaultSSOLookupTimeout
	}
	if c.GraceFailures == 0 {
		c.GraceFailures = defaultSSOGraceFailures
	}
	if c.MaxDomainsPerConnection == 0 {
		c.MaxDomainsPerConnection = defaultSSOMaxDomains
	}
	if c.DiscoveryRateLimitPerIP == 0 {
		c.DiscoveryRateLimitPerIP = defaultSSODiscoveryLimit
	}
	a.ssoDomains = &ssoDomainsExt{cfg: c, svc: ssodomain.New(store, cfg.Storage, a, ssodomain.Config{
		TXTPrefix: c.TXTPrefix, Resolver: c.Resolver, LookupTimeout: c.LookupTimeout,
		RecheckInterval: c.RecheckInterval, GraceFailures: c.GraceFailures, MaxDomains: c.MaxDomainsPerConnection,
	})}
	return nil
}

// AddSSODomain claims an email domain for a SAML connection and returns the TXT record to publish
// (RecordName and RecordValue). Adding it again returns the same token. A new claim beyond
// MaxDomainsPerConnection returns ErrSSODomainLimit. The caller authorizes.
func (a *TheAuth) AddSSODomain(ctx context.Context, connectionID ULID, domain string) (SSODomain, error) {
	if a.ssoDomains == nil {
		return SSODomain{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Add(ctx, connectionID, domain)
}

// VerifySSODomain looks up the TXT record and marks the domain verified on an exact value match.
// It returns ErrSSODomainUnproven, ErrSSODomainLookupFailed or ErrSSODomainTaken otherwise. When
// another connection holds the domain, the holder's record is looked up again and a holder that no
// longer publishes it is released.
func (a *TheAuth) VerifySSODomain(ctx context.Context, id ULID) (SSODomain, error) {
	if a.ssoDomains == nil {
		return SSODomain{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Verify(ctx, id)
}

// ListSSODomains returns the connection's domains.
func (a *TheAuth) ListSSODomains(ctx context.Context, connectionID ULID) ([]SSODomain, error) {
	if a.ssoDomains == nil {
		return nil, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.List(ctx, connectionID)
}

// RemoveSSODomain deletes a domain claim.
func (a *TheAuth) RemoveSSODomain(ctx context.Context, id ULID) error {
	if a.ssoDomains == nil {
		return ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Remove(ctx, id)
}

// SSOConnectionForEmail is home realm discovery: it returns the SAML connection for the address's
// domain. Only the verified holder routes; unverified claims never do. Subdomains do not match.
func (a *TheAuth) SSOConnectionForEmail(ctx context.Context, email string) (SAMLConnection, bool, error) {
	if a.ssoDomains == nil {
		return SAMLConnection{}, false, ErrSSODomainsDisabled
	}
	// Not normalizeEmail: lowercasing first would fold some non ASCII letters into another domain.
	return a.ssoDomains.svc.ConnectionForEmail(ctx, email)
}

// RecheckSSODomains looks up the verified domains due under RecheckInterval. A domain whose record is
// definitely missing or wrong GraceFailures checks in a row loses verification; failed lookups do not
// count. Call it on a schedule.
func (a *TheAuth) RecheckSSODomains(ctx context.Context) (SSORecheckResult, error) {
	if a.ssoDomains == nil {
		return SSORecheckResult{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Recheck(ctx)
}

// ssoBodyLimit caps the request bodies of the SSO domain routes.
const ssoBodyLimit = 1 << 12

const ssoDiscoverPath = "/sso/discover"

// Problem codes of the SSO domain admin routes.
const (
	problemSSODomainInvalid  = "sso.domain_invalid"
	problemSSODomainTaken    = "sso.domain_taken"
	problemSSODomainLimit    = "sso.domain_limit"
	problemSSODomainUnproven = "sso.domain_unproven"
	problemSSOLookupFailed   = "sso.dns_lookup_failed"
)

// mountSSODiscovery mounts the public home realm discovery route under PathPrefix.
func (a *TheAuth) mountSSODiscovery(r chi.Router) {
	if a.ssoDomains == nil {
		return
	}
	r.With(a.RateLimitByIP(a.ssoDomains.cfg.DiscoveryRateLimitPerIP)).Post(ssoDiscoverPath, a.handleSSODiscover)
}

// handleSSODiscover reveals whether a domain routes to single sign-on, which home realm discovery
// cannot avoid. It never looks at accounts, so it says nothing about the address itself.
func (a *TheAuth) handleSSODiscover(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, ssoBodyLimit)
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		a.jsonError(w, r, http.StatusBadRequest, "invalid_request", "invalid body")
		return
	}
	conn, ok, err := a.SSOConnectionForEmail(r.Context(), body.Email)
	if err != nil {
		slog.Error("theauth: sso discovery failed", "err", err.Error())
		a.jsonError(w, r, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if !ok {
		a.jsonError(w, r, http.StatusNotFound, CodeSSOConnectionNotFound, "no single sign-on connection for this address")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"connectionId": conn.ID.String(),
		"loginUrl":     strings.TrimRight(a.baseURL, "/") + a.pathPrefix + "/saml/" + conn.ID.String() + "/login",
	})
}

// mountAdminSSODomains wires the domain routes under the org-scoped admin tree, which already
// enforces authentication and the active organization.
func (a *TheAuth) mountAdminSSODomains(r chi.Router) {
	if a.ssoDomains == nil {
		return
	}
	r.Route("/saml/connections/{connectionID}/domains", func(r chi.Router) {
		r.Use(a.RequirePermission(PermissionSAMLAdmin))
		r.Get("/", a.handleAdminSSODomainList)
		r.Post("/", a.handleAdminSSODomainAdd)
		r.With(a.RateLimitByIP(a.rateLimitPerIP)).Post("/{domainID}/verify", a.handleAdminSSODomainVerify)
		r.Delete("/{domainID}", a.handleAdminSSODomainRemove)
	})
}

// adminSSOConnection resolves the path connection and hides those of other organizations.
func (a *TheAuth) adminSSOConnection(w http.ResponseWriter, r *http.Request) (ULID, bool) {
	orgID, okOrg := httpx.ParseULIDPath(r, "orgID")
	id, ok := httpx.ParseULIDPath(r, "connectionID")
	if !okOrg || !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid id", "")
		return ULID{}, false
	}
	conn, err := a.SAMLConnectionByID(r.Context(), id)
	if err != nil && !errors.Is(err, ErrStorageNotFound) {
		writeSSODomainProblem(w, err)
		return ULID{}, false
	}
	if err != nil || conn.OrganizationID != orgID {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "connection not found", "")
		return ULID{}, false
	}
	return id, true
}

// adminSSODomain resolves the path domain and hides those of other connections.
func (a *TheAuth) adminSSODomain(w http.ResponseWriter, r *http.Request) (ULID, bool) {
	connID, ok := a.adminSSOConnection(w, r)
	if !ok {
		return ULID{}, false
	}
	id, ok := httpx.ParseULIDPath(r, "domainID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid domainID", "")
		return ULID{}, false
	}
	d, err := a.ssoDomains.svc.Get(r.Context(), id)
	if err == nil && d.ConnectionID != connID {
		err = ErrSSODomainNotFound
	}
	if err != nil {
		writeSSODomainProblem(w, err)
		return ULID{}, false
	}
	return id, true
}

func writeSSODomainProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSSODomainNotFound):
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "domain not found", "")
	case errors.Is(err, ErrSSODomainInvalid):
		admin.Write(w, http.StatusBadRequest, problemSSODomainInvalid, "not a domain that can be claimed", "")
	case errors.Is(err, ErrSSODomainTaken):
		admin.Write(w, http.StatusConflict, problemSSODomainTaken, "domain is verified by another connection", "")
	case errors.Is(err, ErrSSODomainLimit):
		admin.Write(w, http.StatusConflict, problemSSODomainLimit, "the connection holds the maximum number of domains", "")
	case errors.Is(err, ErrSSODomainUnproven):
		admin.Write(w, http.StatusUnprocessableEntity, problemSSODomainUnproven, "the TXT record is missing or does not match", "")
	case errors.Is(err, ErrSSODomainLookupFailed):
		admin.Write(w, http.StatusBadGateway, problemSSOLookupFailed, "the DNS lookup failed", "")
	default:
		slog.Error("theauth: sso domain request failed", "err", err.Error())
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
	}
}

func (a *TheAuth) handleAdminSSODomainList(w http.ResponseWriter, r *http.Request) {
	connID, ok := a.adminSSOConnection(w, r)
	if !ok {
		return
	}
	list, err := a.ListSSODomains(r.Context(), connID)
	if err != nil {
		writeSSODomainProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string][]SSODomain{"domains": list})
}

func (a *TheAuth) handleAdminSSODomainAdd(w http.ResponseWriter, r *http.Request) {
	connID, ok := a.adminSSOConnection(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, ssoBodyLimit)
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Domain == "" {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "domain is required", "")
		return
	}
	d, err := a.AddSSODomain(r.Context(), connID, body.Domain)
	if err != nil {
		writeSSODomainProblem(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

func (a *TheAuth) handleAdminSSODomainVerify(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminSSODomain(w, r)
	if !ok {
		return
	}
	d, err := a.VerifySSODomain(r.Context(), id)
	if err != nil {
		writeSSODomainProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *TheAuth) handleAdminSSODomainRemove(w http.ResponseWriter, r *http.Request) {
	id, ok := a.adminSSODomain(w, r)
	if !ok {
		return
	}
	if err := a.RemoveSSODomain(r.Context(), id); err != nil {
		writeSSODomainProblem(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
