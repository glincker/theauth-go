package theauth

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/glincker/theauth-go/v2/admin"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/go-chi/chi/v5"
)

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
