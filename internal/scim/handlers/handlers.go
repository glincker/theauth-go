// Package handlers exposes the /scim/v2/* SCIM 2.0 resource and discovery endpoints, plus the
// per-organization SCIM token CRUD endpoints under /auth/orgs/{orgId}/scim/tokens.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/emailnorm"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	internalscim "github.com/glincker/theauth-go/v2/internal/scim"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
)

// Storage is the resource-layer persistence surface this handler
// needs. Declared here (not imported from root) so the extracted
// package does not import root.
type Storage interface {
	ListUsersByOrganization(ctx context.Context, orgID models.ULID, offset, limit int, f models.SCIMUserFilter) ([]models.User, int, error)
	CreateUser(ctx context.Context, u models.User) (models.User, error)
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	UserByEmail(ctx context.Context, email string) (*models.User, error)
	UserByExternalIDInOrg(ctx context.Context, orgID models.ULID, externalID string) (*models.User, error)
	UpdateUserSCIM(ctx context.Context, u models.User) error
	UpsertOrganizationMember(ctx context.Context, m models.OrganizationMember) error
	DeleteOrganizationMember(ctx context.Context, orgID, userID models.ULID) error
	OrganizationMemberRole(ctx context.Context, orgID, userID models.ULID) (string, error)
	OrganizationsByUser(ctx context.Context, userID models.ULID) ([]models.Organization, error)
	RevokeSession(ctx context.Context, id models.ULID) error
	RevokeUserSessions(ctx context.Context, userID models.ULID) error

	ListGroupsByOrganization(ctx context.Context, orgID models.ULID, offset, limit int, f models.SCIMGroupFilter) ([]models.Group, int, error)
	InsertGroup(ctx context.Context, g models.Group) (models.Group, error)
	UpdateGroup(ctx context.Context, g models.Group) error
	GroupByID(ctx context.Context, id models.ULID) (*models.Group, error)
	GroupByExternalIDInOrg(ctx context.Context, orgID models.ULID, externalID string) (*models.Group, error)
	DeleteGroup(ctx context.Context, id models.ULID) error
	GroupMembers(ctx context.Context, id models.ULID) ([]models.ULID, error)
	SetGroupMembers(ctx context.Context, id models.ULID, userIDs []models.ULID) error
	AddGroupMembers(ctx context.Context, id models.ULID, userIDs []models.ULID) error
	RemoveGroupMembers(ctx context.Context, id models.ULID, userIDs []models.ULID) error
}

// TokenService is the per-org SCIM token CRUD surface the
// /auth/orgs/{orgId}/scim/tokens routes need.
type TokenService interface {
	CreateToken(ctx context.Context, orgID models.ULID, name string) (string, models.SCIMToken, error)
	RevokeToken(ctx context.Context, orgID, id models.ULID) error
	ListTokens(ctx context.Context, orgID models.ULID) ([]models.SCIMToken, error)
}

// Config carries the operator-supplied tunables the handler needs at
// request time: BaseURL is used to build SCIM meta.location URLs;
// MaxPageSize caps the list endpoints.
type Config struct {
	BaseURL     string
	MaxPageSize int
	Email       emailnorm.Normalizer
	// TrustAssertedEmails leaves the verified flag alone on an email change.
	TrustAssertedEmails bool
}

// AuditEmitter is the audit emit shim. Implemented by root so the
// extracted handler does not import the audit package directly.
type AuditEmitter func(ctx context.Context, action string, orgID, resourceID models.ULID, scimTokenID models.ULID, detail string)

// EnsureMembership re-upserts a member row when the user has been
// soft-deleted. Forwarded from root because the SAML service and SCIM
// handler share this code path.
type EnsureMembership func(ctx context.Context, orgID, userID models.ULID) error

// RoleChecker is the request-scoped role-membership predicate used by
// the SCIM token CRUD endpoints (token mints require OrgRoleOwner).
type RoleChecker func(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID, roles ...string) bool

// UserFromCtx pulls the authenticated user out of the request context
// (used by the token CRUD endpoints; SCIM resource endpoints
// authenticate via scimAuth bearer middleware).
type UserFromCtx func(r *http.Request) (*models.User, bool)

// OrgFromCtx returns the organization ID resolved by the bearer
// middleware for a SCIM request, plus a token-row ID for audit.
type OrgFromCtx func(ctx context.Context) (models.ULID, bool)

// TokenIDFromCtx returns the SCIM token row ID resolved by the bearer
// middleware. Used as the audit actor.
type TokenIDFromCtx func(ctx context.Context) models.ULID

// Handler owns both the /scim/v2/* resource endpoints and the
// per-org token CRUD endpoints.
type Handler struct {
	storage          Storage
	tokenSvc         TokenService
	cfg              Config
	emit             AuditEmitter
	ensureMembership EnsureMembership
	roleCheck        RoleChecker
	userFromCtx      UserFromCtx
	orgFromCtx       OrgFromCtx
	tokenIDFromCtx   TokenIDFromCtx
	endAccess        AccessEnder
	removable        RemovalGuard
	disabler         Disabler
	proof            EmailProof
}

// EmailProof reports whether an address asserted for orgID counts as verified.
type EmailProof func(ctx context.Context, orgID models.ULID, email string) (bool, error)

// WithEmailProof installs the check behind the verified flag. Without it nothing counts. It returns h.
func (h *Handler) WithEmailProof(p EmailProof) *Handler {
	h.proof = p
	return h
}

// emailVerifiedStore is the optional storage capability that sets or clears the verified flag.
type emailVerifiedStore interface {
	SetUserEmailVerifiedAt(ctx context.Context, userID models.ULID, at *time.Time) error
}

// Disabler blocks sign-in for a user and revokes everything that would let them back in.
type Disabler func(ctx context.Context, userID models.ULID) error

// WithDisabler installs the account disable deprovisioning runs. It returns h.
func (h *Handler) WithDisabler(d Disabler) *Handler {
	h.disabler = d
	return h
}

// RemovalGuard returns models.ErrLastOwner when userID is the only owner of orgID.
type RemovalGuard func(ctx context.Context, orgID, userID models.ULID) error

// WithRemovalGuard installs the owner check deprovisioning runs first. It returns h.
func (h *Handler) WithRemovalGuard(g RemovalGuard) *Handler {
	h.removable = g
	return h
}

// AccessEnder drops a user's grants and active organization before their membership is removed.
type AccessEnder func(ctx context.Context, orgID, userID models.ULID) error

// WithAccessEnder installs the cleanup deprovisioning runs. It returns h.
func (h *Handler) WithAccessEnder(e AccessEnder) *Handler {
	h.endAccess = e
	return h
}

// New constructs the SCIM Handler with every dependency wired.
func New(
	storage Storage,
	tokenSvc TokenService,
	cfg Config,
	emit AuditEmitter,
	ensureMembership EnsureMembership,
	roleCheck RoleChecker,
	userFromCtx UserFromCtx,
	orgFromCtx OrgFromCtx,
	tokenIDFromCtx TokenIDFromCtx,
) *Handler {
	return &Handler{
		storage:          storage,
		tokenSvc:         tokenSvc,
		cfg:              cfg,
		emit:             emit,
		ensureMembership: ensureMembership,
		roleCheck:        roleCheck,
		userFromCtx:      userFromCtx,
		orgFromCtx:       orgFromCtx,
		tokenIDFromCtx:   tokenIDFromCtx,
	}
}

// Mount wires /scim/v2/* under r. The caller supplies the scimAuth
// middleware that resolves the bearer token to an organization (root
// keeps the middleware because it owns the SCIMConfig.RequireHTTPS
// state and the token-lookup paths through Storage; passing it in
// keeps the dep direction one-way).
func (h *Handler) Mount(r chi.Router, scimAuth func(http.Handler) http.Handler) {
	r.Route("/scim/v2", func(r chi.Router) {
		r.Use(scimAuth)
		r.Get("/ServiceProviderConfig", h.handleSPConfig)
		r.Get("/ResourceTypes", h.handleResourceTypes)
		r.Get("/ResourceTypes/User", h.handleResourceTypeUser)
		r.Get("/ResourceTypes/Group", h.handleResourceTypeGroup)
		r.Get("/Schemas", h.handleSchemas)
		r.Get("/Schemas/{id}", h.handleSchemaByID)

		r.Get("/Users", h.handleUsersList)
		r.Post("/Users", h.handleUserCreate)
		r.Get("/Users/{id}", h.handleUserGet)
		r.Patch("/Users/{id}", h.handleUserPatch)
		r.Put("/Users/{id}", h.handleUserPUT)
		r.Delete("/Users/{id}", h.handleUserDelete)

		r.Get("/Groups", h.handleGroupsList)
		r.Post("/Groups", h.handleGroupCreate)
		r.Get("/Groups/{id}", h.handleGroupGet)
		r.Patch("/Groups/{id}", h.handleGroupPatch)
		r.Put("/Groups/{id}", h.handleGroupPUT)
		r.Delete("/Groups/{id}", h.handleGroupDelete)
	})
}

// MountTokenCRUD registers the three /auth/orgs/{orgId}/scim/tokens
// endpoints under r. The caller is expected to scope r under
// /{orgId}/scim/tokens and wrap requests with the session-auth
// middleware.
func (h *Handler) MountTokenCRUD(r chi.Router) {
	r.Post("/", h.handleTokenCreate)
	r.Get("/", h.handleTokenList)
	r.Delete("/{id}", h.handleTokenDelete)
}

// Discovery

func (h *Handler) handleSPConfig(w http.ResponseWriter, _ *http.Request) {
	maxResults := 200
	if h.cfg.MaxPageSize > 0 {
		maxResults = h.cfg.MaxPageSize
	}
	writeSCIMJSON(w, http.StatusOK, internalscim.ServiceProviderConfig(maxResults))
}

func (h *Handler) handleResourceTypes(w http.ResponseWriter, _ *http.Request) {
	rts := internalscim.ResourceTypes(h.cfg.BaseURL)
	body := map[string]interface{}{
		"schemas":      []string{internalscim.ListSchema},
		"totalResults": len(rts),
		"Resources":    rts,
	}
	writeSCIMJSON(w, http.StatusOK, body)
}

func (h *Handler) handleResourceTypeUser(w http.ResponseWriter, _ *http.Request) {
	writeSCIMJSON(w, http.StatusOK, internalscim.ResourceTypeUser(h.cfg.BaseURL))
}

func (h *Handler) handleResourceTypeGroup(w http.ResponseWriter, _ *http.Request) {
	writeSCIMJSON(w, http.StatusOK, internalscim.ResourceTypeGroup(h.cfg.BaseURL))
}

func (h *Handler) handleSchemas(w http.ResponseWriter, _ *http.Request) {
	schemas := internalscim.Schemas(h.cfg.BaseURL)
	body := map[string]interface{}{
		"schemas":      []string{internalscim.ListSchema},
		"totalResults": len(schemas),
		"Resources":    schemas,
	}
	writeSCIMJSON(w, http.StatusOK, body)
}

func (h *Handler) handleSchemaByID(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	switch id {
	case internalscim.UserSchema:
		writeSCIMJSON(w, http.StatusOK, internalscim.SchemaUser(h.cfg.BaseURL))
	case internalscim.GroupSchema:
		writeSCIMJSON(w, http.StatusOK, internalscim.SchemaGroup(h.cfg.BaseURL))
	default:
		writeSCIMError(w, http.StatusNotFound, "", "unknown schema id")
	}
}

// Users

func (h *Handler) handleUsersList(w http.ResponseWriter, r *http.Request) {
	orgID, ok := h.orgFromCtx(r.Context())
	if !ok {
		writeSCIMError(w, http.StatusUnauthorized, "", "no org")
		return
	}
	start, count := pagination(r, h.cfg.MaxPageSize)
	filter, err := internalscim.ParseUserFilter(r.URL.Query().Get("filter"))
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", "only eq filters on userName, externalId, emails.value are supported")
		return
	}
	users, total, err := h.storage.ListUsersByOrganization(r.Context(), orgID, start-1, count, filter)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	res := make([]json.RawMessage, 0, len(users))
	for _, u := range users {
		b, _ := json.Marshal(internalscim.UserToSCIM(u, h.cfg.BaseURL))
		res = append(res, b)
	}
	writeSCIMJSON(w, http.StatusOK, internalscim.ListResponse{
		Schemas:      []string{internalscim.ListSchema},
		TotalResults: total,
		StartIndex:   start,
		ItemsPerPage: len(res),
		Resources:    res,
	})
}

type userCreateBody struct {
	Schemas     []string                 `json:"schemas"`
	UserName    string                   `json:"userName"`
	ExternalID  string                   `json:"externalId"`
	Name        internalscim.UserName    `json:"name"`
	DisplayName string                   `json:"displayName"`
	Emails      []internalscim.UserEmail `json:"emails"`
	Active      *bool                    `json:"active"`
	Password    string                   `json:"password"`
}

type groupCreateBody struct {
	Schemas     []string                `json:"schemas"`
	DisplayName string                  `json:"displayName"`
	ExternalID  string                  `json:"externalId"`
	Members     []internalscim.GroupRef `json:"members"`
}

func (h *Handler) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	var body userCreateBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<17)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid body")
		return
	}
	if body.Password != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "password is not provisionable via SCIM")
		return
	}
	if body.UserName == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	email := h.cfg.Email.Normalize(body.UserName)
	if e := internalscim.ParsePrimaryEmail(body.Emails); e != "" {
		email = h.cfg.Email.Normalize(e)
	}

	if body.ExternalID != "" {
		existing, err := h.storage.UserByExternalIDInOrg(r.Context(), orgID, body.ExternalID)
		if errors.Is(err, models.ErrStorageNotFound) {
			// Only an account with no organization left (deprovisioned) may be claimed back by email.
			if byEmail, eerr := h.storage.UserByEmail(r.Context(), email); eerr == nil && byEmail.ExternalID == body.ExternalID && h.unaffiliated(r.Context(), byEmail.ID) {
				proven, ok := h.emailProven(w, r, orgID, byEmail.Email)
				if !ok {
					return
				}
				if proven {
					existing = byEmail
					err = nil
				}
			}
		}
		if err == nil && existing != nil {
			before, profile := existing.Email, profileOf(existing)
			if before != email && !h.mayChangeEmail(w, r, orgID, existing.ID, before) {
				return
			}
			existing.Email = email
			existing.GivenName = body.Name.GivenName
			existing.FamilyName = body.Name.FamilyName
			existing.DisplayName = internalscim.NonEmpty(body.DisplayName, body.Name.Formatted)
			existing.Name = internalscim.NonEmpty(body.Name.Formatted, existing.DisplayName)
			if profileOf(existing) != profile && !h.mayChangeProfile(w, r, orgID, existing.ID) {
				return
			}
			if !h.saveUser(w, r, orgID, existing, before) {
				return
			}
			_ = h.ensureMembership(r.Context(), orgID, existing.ID)
			h.emitAudit(r.Context(), "scim.user.create", orgID, existing.ID, "idempotent")
			writeSCIMJSON(w, http.StatusOK, internalscim.UserToSCIM(*existing, h.cfg.BaseURL))
			return
		}
	}

	now := time.Now()
	proven, ok := h.emailProven(w, r, orgID, email)
	if !ok {
		return
	}
	var verified *time.Time
	if proven {
		verified = &now
	}
	u := models.User{
		ID:              ulid.New(),
		Email:           email,
		EmailVerifiedAt: verified,
		Name:            internalscim.NonEmpty(body.Name.Formatted, body.DisplayName),
		GivenName:       body.Name.GivenName,
		FamilyName:      body.Name.FamilyName,
		DisplayName:     internalscim.NonEmpty(body.DisplayName, body.Name.Formatted),
		ExternalID:      body.ExternalID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	created, err := h.storage.CreateUser(r.Context(), u)
	if err != nil {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "email already exists")
		return
	}
	if err := h.storage.UpsertOrganizationMember(r.Context(), models.OrganizationMember{
		OrganizationID: orgID,
		UserID:         created.ID,
		Role:           models.OrgRoleMember,
	}); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "member upsert failed")
		return
	}
	h.emitAudit(r.Context(), "scim.user.create", orgID, created.ID, "created")
	writeSCIMJSON(w, http.StatusCreated, internalscim.UserToSCIM(created, h.cfg.BaseURL))
}

func (h *Handler) handleUserGet(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	id, ok := scimPathID(w, r, "id")
	if !ok {
		return
	}
	user, ok := h.lookupUserInOrg(w, r, orgID, id)
	if !ok {
		return
	}
	writeSCIMJSON(w, http.StatusOK, internalscim.UserToSCIM(*user, h.cfg.BaseURL))
}

func (h *Handler) handleUserPatch(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	id, ok := scimPathID(w, r, "id")
	if !ok {
		return
	}
	user, ok := h.lookupUserInOrg(w, r, orgID, id)
	if !ok {
		return
	}
	var body internalscim.PatchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<17)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid body")
		return
	}
	active := true
	before, profile := user.Email, profileOf(user)
	if err := internalscim.ApplyUserPatch(user, body.Operations, &active); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "unsupported patch op or path")
		return
	}
	if user.Email != before {
		user.Email = h.cfg.Email.Normalize(user.Email)
	}
	if user.Email != before {
		refusal, ok := h.emailChangeRefusal(w, r, orgID, user.ID, before)
		if !ok {
			return
		}
		if refusal != "" {
			if active {
				writeSCIMError(w, http.StatusForbidden, "mutability", refusal)
				return
			}
			// A deactivation still runs; only the refused address change is dropped.
			user.Email = before
		}
	}
	if profileOf(user) != profile {
		shared, ok := h.sharedElsewhere(w, r, orgID, user.ID)
		if !ok {
			return
		}
		if shared {
			if active {
				writeSCIMError(w, http.StatusForbidden, "mutability", sharedProfileRefusal)
				return
			}
			profile.apply(user)
		}
	}
	// Refused before the first write, so a rejected deprovision changes nothing.
	if !active && !h.mayDeprovision(w, r, orgID, user.ID) {
		return
	}
	if !h.saveUser(w, r, orgID, user, before) {
		return
	}
	if !active {
		// Revoke first so a failure leaves the membership in place and the deprovision can be retried.
		if !h.deprovision(w, r, orgID, user.ID) {
			return
		}
	}
	h.emitAudit(r.Context(), "scim.user.patch", orgID, user.ID, "")
	writeSCIMJSON(w, http.StatusOK, internalscim.UserToSCIM(*user, h.cfg.BaseURL))
}

func (h *Handler) handleUserPUT(w http.ResponseWriter, _ *http.Request) {
	writeSCIMError(w, http.StatusMethodNotAllowed, "", "PUT is not supported; use PATCH")
}

func (h *Handler) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	id, ok := scimPathID(w, r, "id")
	if !ok {
		return
	}
	user, ok := h.lookupUserInOrg(w, r, orgID, id)
	if !ok {
		return
	}
	if !h.deprovision(w, r, orgID, user.ID) {
		return
	}
	h.emitAudit(r.Context(), "scim.user.delete", orgID, user.ID, "")
	w.WriteHeader(http.StatusNoContent)
}

// Groups

func (h *Handler) handleGroupsList(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	start, count := pagination(r, h.cfg.MaxPageSize)
	filter, err := internalscim.ParseGroupFilter(r.URL.Query().Get("filter"))
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", "only eq filters on displayName, externalId are supported")
		return
	}
	groups, total, err := h.storage.ListGroupsByOrganization(r.Context(), orgID, start-1, count, filter)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	res := make([]json.RawMessage, 0, len(groups))
	for _, g := range groups {
		members, _ := h.storage.GroupMembers(r.Context(), g.ID)
		b, _ := json.Marshal(internalscim.GroupToSCIM(g, members, h.cfg.BaseURL))
		res = append(res, b)
	}
	writeSCIMJSON(w, http.StatusOK, internalscim.ListResponse{
		Schemas:      []string{internalscim.ListSchema},
		TotalResults: total,
		StartIndex:   start,
		ItemsPerPage: len(res),
		Resources:    res,
	})
}

func (h *Handler) handleGroupCreate(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	var body groupCreateBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid body")
		return
	}
	if body.DisplayName == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	for _, m := range body.Members {
		if strings.EqualFold(m.Type, "Group") {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "nested groups are not supported")
			return
		}
	}
	ids, perr := refsToULIDs(body.Members)
	if perr != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid member ref")
		return
	}
	if !h.membersInOrg(w, r, orgID, ids) {
		return
	}
	if body.ExternalID != "" {
		if existing, err := h.storage.GroupByExternalIDInOrg(r.Context(), orgID, body.ExternalID); err == nil {
			existing.DisplayName = body.DisplayName
			if err := h.storage.UpdateGroup(r.Context(), *existing); err != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", "update failed")
				return
			}
			_ = h.storage.SetGroupMembers(r.Context(), existing.ID, ids)
			members, _ := h.storage.GroupMembers(r.Context(), existing.ID)
			h.emitAudit(r.Context(), "scim.group.create", orgID, existing.ID, "idempotent")
			writeSCIMJSON(w, http.StatusOK, internalscim.GroupToSCIM(*existing, members, h.cfg.BaseURL))
			return
		}
	}
	now := time.Now()
	g := models.Group{
		ID:             ulid.New(),
		OrganizationID: orgID,
		DisplayName:    body.DisplayName,
		ExternalID:     body.ExternalID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	created, err := h.storage.InsertGroup(r.Context(), g)
	if err != nil {
		writeSCIMError(w, http.StatusConflict, "uniqueness", "displayName already exists")
		return
	}
	if err := h.storage.SetGroupMembers(r.Context(), created.ID, ids); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "member assignment failed")
		return
	}
	members, _ := h.storage.GroupMembers(r.Context(), created.ID)
	h.emitAudit(r.Context(), "scim.group.create", orgID, created.ID, "")
	writeSCIMJSON(w, http.StatusCreated, internalscim.GroupToSCIM(created, members, h.cfg.BaseURL))
}

func (h *Handler) handleGroupGet(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	id, ok := scimPathID(w, r, "id")
	if !ok {
		return
	}
	g, err := h.storage.GroupByID(r.Context(), id)
	if err != nil || g.OrganizationID != orgID {
		writeSCIMError(w, http.StatusNotFound, "", "not found")
		return
	}
	members, _ := h.storage.GroupMembers(r.Context(), g.ID)
	writeSCIMJSON(w, http.StatusOK, internalscim.GroupToSCIM(*g, members, h.cfg.BaseURL))
}

func (h *Handler) handleGroupPatch(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	id, ok := scimPathID(w, r, "id")
	if !ok {
		return
	}
	g, err := h.storage.GroupByID(r.Context(), id)
	if err != nil || g.OrganizationID != orgID {
		writeSCIMError(w, http.StatusNotFound, "", "not found")
		return
	}
	var body internalscim.PatchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<17)).Decode(&body); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid body")
		return
	}
	adds, removes, err := internalscim.ApplyGroupPatch(g, body.Operations)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "unsupported patch")
		return
	}
	if !h.membersInOrg(w, r, orgID, adds) {
		return
	}
	if err := h.storage.UpdateGroup(r.Context(), *g); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "update failed")
		return
	}
	hasReplace := false
	cleanRemoves := make([]models.ULID, 0, len(removes))
	for _, u := range removes {
		if u == internalscim.SentinelClearAll {
			hasReplace = true
			continue
		}
		cleanRemoves = append(cleanRemoves, u)
	}
	if hasReplace {
		if err := h.storage.SetGroupMembers(r.Context(), g.ID, adds); err != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "member assignment failed")
			return
		}
	} else {
		if len(adds) > 0 {
			if err := h.storage.AddGroupMembers(r.Context(), g.ID, adds); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "member assignment failed")
				return
			}
		}
		if len(cleanRemoves) > 0 {
			if err := h.storage.RemoveGroupMembers(r.Context(), g.ID, cleanRemoves); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "member removal failed")
				return
			}
		}
	}
	members, _ := h.storage.GroupMembers(r.Context(), g.ID)
	h.emitAudit(r.Context(), "scim.group.patch", orgID, g.ID, "")
	writeSCIMJSON(w, http.StatusOK, internalscim.GroupToSCIM(*g, members, h.cfg.BaseURL))
}

func (h *Handler) handleGroupPUT(w http.ResponseWriter, _ *http.Request) {
	writeSCIMError(w, http.StatusMethodNotAllowed, "", "PUT is not supported; use PATCH")
}

func (h *Handler) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := h.orgFromCtx(r.Context())
	id, ok := scimPathID(w, r, "id")
	if !ok {
		return
	}
	g, err := h.storage.GroupByID(r.Context(), id)
	if err != nil || g.OrganizationID != orgID {
		writeSCIMError(w, http.StatusNotFound, "", "not found")
		return
	}
	if err := h.storage.DeleteGroup(r.Context(), id); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "delete failed")
		return
	}
	h.emitAudit(r.Context(), "scim.group.delete", orgID, id, "")
	w.WriteHeader(http.StatusNoContent)
}

// SCIM token CRUD

func (h *Handler) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	orgID, ok := httpx.PathULID(w, r, "orgId")
	if !ok || user == nil {
		return
	}
	if !h.roleCheck(w, r, orgID, user.ID, models.OrgRoleOwner) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return
	}
	token, rec, err := h.tokenSvc.CreateToken(r.Context(), orgID, body.Name)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal error")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		Token     string    `json:"token"`
		CreatedAt time.Time `json:"createdAt"`
	}{
		ID:        rec.ID.String(),
		Name:      rec.Name,
		Token:     token,
		CreatedAt: rec.CreatedAt,
	})
}

func (h *Handler) handleTokenList(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	orgID, ok := httpx.PathULID(w, r, "orgId")
	if !ok || user == nil {
		return
	}
	if !h.roleCheck(w, r, orgID, user.ID, models.OrgRoleAdmin, models.OrgRoleOwner) {
		return
	}
	tokens, err := h.tokenSvc.ListTokens(r.Context(), orgID)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal error")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, tokens)
}

func (h *Handler) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	orgID, ok := httpx.PathULID(w, r, "orgId")
	id, ok2 := httpx.PathULID(w, r, "id")
	if !ok || !ok2 || user == nil {
		return
	}
	if !h.roleCheck(w, r, orgID, user.ID, models.OrgRoleOwner) {
		return
	}
	if err := h.tokenSvc.RevokeToken(r.Context(), orgID, id); err != nil {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// helpers

// unaffiliated reports whether the user belongs to no organization. Lookup errors count as affiliated.
func (h *Handler) unaffiliated(ctx context.Context, userID models.ULID) bool {
	orgs, err := h.storage.OrganizationsByUser(ctx, userID)
	return err == nil && len(orgs) == 0
}

const sharedProfileRefusal = "profile of a user shared with another organization cannot be changed"

// userProfile holds the SCIM fields that are global to a user, not scoped to one organization.
type userProfile struct {
	externalID, name, givenName, familyName, displayName string
}

func profileOf(u *models.User) userProfile {
	return userProfile{u.ExternalID, u.Name, u.GivenName, u.FamilyName, u.DisplayName}
}

func (p userProfile) apply(u *models.User) {
	u.ExternalID, u.Name, u.GivenName, u.FamilyName, u.DisplayName = p.externalID, p.name, p.givenName, p.familyName, p.displayName
}

// sharedElsewhere reports whether another organization holds the user. It returns ok false after
// writing an error.
func (h *Handler) sharedElsewhere(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID) (shared, ok bool) {
	orgs, err := h.storage.OrganizationsByUser(r.Context(), userID)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "update failed")
		return false, false
	}
	for _, o := range orgs {
		if o.ID != orgID {
			return true, true
		}
	}
	return false, true
}

// mayChangeProfile writes the SCIM error when the user is shared.
func (h *Handler) mayChangeProfile(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID) bool {
	shared, ok := h.sharedElsewhere(w, r, orgID, userID)
	if ok && shared {
		writeSCIMError(w, http.StatusForbidden, "mutability", sharedProfileRefusal)
	}
	return ok && !shared
}

// mayChangeEmail writes the SCIM error when emailChangeRefusal refuses.
func (h *Handler) mayChangeEmail(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID, current string) bool {
	refusal, ok := h.emailChangeRefusal(w, r, orgID, userID, current)
	if ok && refusal != "" {
		writeSCIMError(w, http.StatusForbidden, "mutability", refusal)
	}
	return ok && refusal == ""
}

// emailChangeRefusal allows moving a sign-in email only for a user no other organization holds, at
// an address the organization has proven. It returns why not, or ok false after writing an error.
func (h *Handler) emailChangeRefusal(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID, current string) (string, bool) {
	shared, ok := h.sharedElsewhere(w, r, orgID, userID)
	if !ok {
		return "", false
	}
	if shared {
		return "email of a user shared with another organization cannot be changed", true
	}
	proven, ok := h.emailProven(w, r, orgID, current)
	if ok && !proven {
		return "email domain is not verified for this organization", true
	}
	return "", ok
}

// emailProven runs the proof for orgID. It writes the SCIM error when the check itself fails.
func (h *Handler) emailProven(w http.ResponseWriter, r *http.Request, orgID models.ULID, email string) (bool, bool) {
	if h.proof == nil {
		return false, true
	}
	proven, err := h.proof(r.Context(), orgID, email)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "email domain check failed")
		return false, false
	}
	return proven, true
}

// saveUser writes the SCIM attributes. A new address does not inherit the old one's verification:
// the flag follows the proof for the new domain, and is cleared before the address moves so a
// partial failure never leaves an unproven address verified. It writes the SCIM error on failure.
func (h *Handler) saveUser(w http.ResponseWriter, r *http.Request, orgID models.ULID, u *models.User, before string) bool {
	ctx := r.Context()
	var verifiedAt *time.Time
	set := false
	if !h.cfg.TrustAssertedEmails && !strings.EqualFold(before, u.Email) {
		proven, ok := h.emailProven(w, r, orgID, u.Email)
		if !ok {
			return false
		}
		store, capable := h.storage.(emailVerifiedStore)
		switch {
		case proven && u.EmailVerifiedAt == nil && capable:
			now := time.Now().UTC()
			verifiedAt, set = &now, true
		case !proven && u.EmailVerifiedAt != nil:
			if !capable {
				writeSCIMError(w, http.StatusNotImplemented, "", "storage cannot clear email verification")
				return false
			}
			if err := store.SetUserEmailVerifiedAt(ctx, u.ID, nil); err != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", "update failed")
				return false
			}
			u.EmailVerifiedAt = nil
		}
	}
	if err := h.storage.UpdateUserSCIM(ctx, *u); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "update failed")
		return false
	}
	if set {
		if err := h.storage.(emailVerifiedStore).SetUserEmailVerifiedAt(ctx, u.ID, verifiedAt); err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "update failed")
			return false
		}
		u.EmailVerifiedAt = verifiedAt
	}
	return true
}

func (h *Handler) lookupUserInOrg(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID) (*models.User, bool) {
	user, err := h.storage.UserByID(r.Context(), userID)
	if err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "not found")
		return nil, false
	}
	if _, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID); err != nil {
		writeSCIMError(w, http.StatusNotFound, "", "not found")
		return nil, false
	}
	return user, true
}

// membersInOrg passes when every id is a member of orgID. It writes the SCIM error on refusal.
func (h *Handler) membersInOrg(w http.ResponseWriter, r *http.Request, orgID models.ULID, ids []models.ULID) bool {
	for _, id := range ids {
		_, err := h.storage.OrganizationMemberRole(r.Context(), orgID, id)
		if errors.Is(err, models.ErrStorageNotFound) {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "member is not in this organization")
			return false
		}
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "member lookup failed")
			return false
		}
	}
	return true
}

func (h *Handler) emitAudit(ctx context.Context, action string, orgID, resourceID models.ULID, detail string) {
	if h.emit == nil {
		return
	}
	tokenID := h.tokenIDFromCtx(ctx)
	h.emit(ctx, action, orgID, resourceID, tokenID, detail)
}

func scimPathID(w http.ResponseWriter, r *http.Request, name string) (models.ULID, bool) {
	raw := chi.URLParam(r, name)
	id, err := oklogulid.Parse(raw)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid id")
		return models.ULID{}, false
	}
	return id, true
}

func pagination(r *http.Request, maxPageSize int) (start, count int) {
	start = 1
	count = 100
	if v := r.URL.Query().Get("startIndex"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			start = n
		}
	}
	if v := r.URL.Query().Get("count"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			count = n
		}
	}
	if maxPageSize > 0 && count > maxPageSize {
		count = maxPageSize
	}
	return start, count
}

func refsToULIDs(refs []internalscim.GroupRef) ([]models.ULID, error) {
	out := make([]models.ULID, 0, len(refs))
	for _, r := range refs {
		if strings.EqualFold(r.Type, "Group") {
			return nil, errors.New("nested groups not supported")
		}
		if r.Value == "" {
			continue
		}
		id, err := oklogulid.Parse(r.Value)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func writeSCIMJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", internalscim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	w.Header().Set("Content-Type", internalscim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(internalscim.NewError(status, scimType, detail))
}

// sessionLister is the optional session-management capability.
type sessionLister interface {
	ListUserSessions(ctx context.Context, userID models.ULID) ([]models.Session, error)
}

// ownerTokenRevoker is the optional storage capability that revokes every
// live API token an owner holds.
type ownerTokenRevoker interface {
	RevokeAPITokensByOwner(ctx context.Context, ownerID models.ULID, at time.Time) (int, error)
}

// deprovision removes userID from the organization and cuts their access. A
// user whose last organization this was is disabled with DisableUser (sign-in
// blocked, sessions, API tokens and remembered devices revoked) and a
// scim.user.deactivated audit event fires so the revocation bus cuts live
// streams. Otherwise only the sessions active in this organization end and a
// scim.user.org_deactivated event cuts the streams scoped to this organization. It
// writes the SCIM error response and reports false on failure; every step is
// idempotent so the IdP can retry.
func (h *Handler) deprovision(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID) bool {
	ctx := r.Context()
	if !h.mayDeprovision(w, r, orgID, userID) {
		return false
	}
	orgs, err := h.storage.OrganizationsByUser(ctx, userID)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "session revocation failed")
		return false
	}
	last := true
	for _, o := range orgs {
		if o.ID != orgID {
			last = false
			break
		}
	}
	// The whole account is disabled only for an address the organization has proven. Otherwise the
	// user just leaves this organization.
	if last {
		user, err := h.storage.UserByID(ctx, userID)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "user disable failed")
			return false
		}
		proven, ok := h.emailProven(w, r, orgID, user.Email)
		if !ok {
			return false
		}
		last = proven
		// Leaving the only organization still ends the tokens, without disabling the account.
		if t, ok := h.storage.(ownerTokenRevoker); ok && !proven {
			if _, err := t.RevokeAPITokensByOwner(ctx, userID, time.Now().UTC()); err != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", "token revocation failed")
				return false
			}
		}
	}
	if last {
		if err := h.disableUser(ctx, userID); err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "user disable failed")
			return false
		}
	} else if err := h.revokeSessionsForOrg(ctx, orgID, userID); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "session revocation failed")
		return false
	}
	if h.endAccess != nil {
		if err := h.endAccess(ctx, orgID, userID); err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", "access removal failed")
			return false
		}
	}
	if err := h.leaveGroups(ctx, orgID, userID); err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "group removal failed")
		return false
	}
	if err := h.storage.DeleteOrganizationMember(ctx, orgID, userID); err != nil && !errors.Is(err, models.ErrStorageNotFound) {
		writeSCIMError(w, http.StatusInternalServerError, "", "membership removal failed")
		return false
	}
	if last {
		h.emitAudit(ctx, "scim.user.deactivated", orgID, userID, "")
	} else {
		// The user stays active elsewhere: cut only this organization's
		// streams. The organization ID rides in the detail field, which the
		// revocation bus mapping reads.
		h.emitAudit(ctx, "scim.user.org_deactivated", orgID, userID, orgID.String())
	}
	return true
}

// mayDeprovision refuses to remove the only owner. It writes the SCIM error on refusal.
func (h *Handler) mayDeprovision(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID) bool {
	if h.removable == nil {
		return true
	}
	err := h.removable(r.Context(), orgID, userID)
	switch {
	case err == nil, errors.Is(err, models.ErrStorageNotFound):
		return true
	case errors.Is(err, models.ErrLastOwner):
		writeSCIMError(w, http.StatusConflict, "", "cannot deprovision the last owner of the organization")
	default:
		writeSCIMError(w, http.StatusInternalServerError, "", "membership lookup failed")
	}
	return false
}

// groupPageSize bounds one page of the group sweep on deprovision.
const groupPageSize = 100

// leaveGroups removes userID from every SCIM group of orgID.
func (h *Handler) leaveGroups(ctx context.Context, orgID, userID models.ULID) error {
	for offset := 0; ; {
		groups, total, err := h.storage.ListGroupsByOrganization(ctx, orgID, offset, groupPageSize, models.SCIMGroupFilter{})
		if err != nil {
			return err
		}
		for _, g := range groups {
			members, err := h.storage.GroupMembers(ctx, g.ID)
			if errors.Is(err, models.ErrStorageNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if !slices.Contains(members, userID) {
				continue
			}
			if err := h.storage.RemoveGroupMembers(ctx, g.ID, []models.ULID{userID}); err != nil {
				return err
			}
		}
		offset += len(groups)
		if len(groups) == 0 || offset >= total {
			return nil
		}
	}
}

// disableUser runs the account disable. Without one the store cannot block sign-in: sessions and
// API tokens are still revoked, and the error keeps the IdP from recording a success.
func (h *Handler) disableUser(ctx context.Context, userID models.ULID) error {
	if h.disabler != nil {
		if err := h.disabler(ctx, userID); err != nil && !errors.Is(err, models.ErrStorageNotFound) {
			return err
		}
		return nil
	}
	if err := h.storage.RevokeUserSessions(ctx, userID); err != nil {
		return err
	}
	if t, ok := h.storage.(ownerTokenRevoker); ok {
		if _, err := t.RevokeAPITokensByOwner(ctx, userID, time.Now().UTC()); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: SCIM deprovisioning needs AccountStateStorage", models.ErrStorageMissingCapability)
}

// revokeSessionsForOrg ends the sessions a user loses with this organization:
// all of them when it was their last organization or sessions cannot be
// listed (fail closed), otherwise only those active in this organization.
func (h *Handler) revokeSessionsForOrg(ctx context.Context, orgID, userID models.ULID) error {
	orgs, err := h.storage.OrganizationsByUser(ctx, userID)
	if err != nil {
		return err
	}
	others := 0
	for _, o := range orgs {
		if o.ID != orgID {
			others++
		}
	}
	lister, ok := h.storage.(sessionLister)
	if others == 0 || !ok {
		return h.storage.RevokeUserSessions(ctx, userID)
	}
	sessions, err := lister.ListUserSessions(ctx, userID)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		if s.ActiveOrganizationID != nil && *s.ActiveOrganizationID == orgID {
			if err := h.storage.RevokeSession(ctx, s.ID); err != nil {
				return err
			}
		}
	}
	return nil
}
