// Package admin serves the /admin/v1 organization-scoped API: user, session, role, audit and OAuth
// account management. The agent and delegation admin routes live in a sibling package and mount as
// a subtree.
package admin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/admin"
	"github.com/glincker/theauth-go/v2/internal/emailnorm"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
	"github.com/oklog/ulid/v2"
)

// Storage is the persistence surface this handler needs. It is declared here so the package does
// not import root.
type Storage interface {
	ListUsersByOrganization(ctx context.Context, orgID models.ULID, offset, limit int, f models.SCIMUserFilter) ([]models.User, int, error)
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	UserByEmail(ctx context.Context, email string) (*models.User, error)
	CreateUser(ctx context.Context, u models.User) (models.User, error)
	UpsertOrganizationMember(ctx context.Context, m models.OrganizationMember) error
	DeleteOrganizationMember(ctx context.Context, orgID, userID models.ULID) error
	OrganizationMemberRole(ctx context.Context, orgID, userID models.ULID) (string, error)
	RolesForUser(ctx context.Context, userID models.ULID, orgID *models.ULID) ([]models.Role, error)
	RoleByID(ctx context.Context, id models.ULID) (*models.Role, error)
	RolesByOrganization(ctx context.Context, orgID *models.ULID) ([]models.Role, error)
	PermissionsByRole(ctx context.Context, roleID models.ULID) ([]string, error)
	PermissionsForUser(ctx context.Context, userID models.ULID, orgID *models.ULID) ([]string, error)
	SessionByID(ctx context.Context, id models.ULID) (*models.Session, error)
	RevokeSession(ctx context.Context, id models.ULID) error
}

// sessionLister is the optional session-list capability; storages without it
// list nothing.
type sessionLister interface {
	ListUserSessions(ctx context.Context, userID models.ULID) ([]models.Session, error)
}

// RBACService is the role-mutation surface used by the user / role
// endpoints.
type RBACService interface {
	GrantRole(ctx context.Context, actorID, userID, roleID models.ULID) error
	RevokeRole(ctx context.Context, actorID, userID, roleID models.ULID) error
	CreateRole(ctx context.Context, orgID models.ULID, name, description string, permissions []string) (models.Role, error)
	UpdateRole(ctx context.Context, roleID models.ULID, name, description string, permissions []string) (models.Role, error)
	DeleteRole(ctx context.Context, roleID models.ULID) error
}

// AuditService is the audit query + emit surface.
type AuditService interface {
	QueryAudit(ctx context.Context, q models.AuditQuery) ([]models.AuditEvent, string, error)
	EmitAudit(ctx context.Context, action string, target models.TargetRef, meta map[string]any)
	HashEmailForAudit(email string) string
}

// UserFromCtx pulls the authenticated user from the request context.
type UserFromCtx func(r *http.Request) (*models.User, bool)

// SessionFromCtx pulls the authenticated session from the request
// context.
type SessionFromCtx func(r *http.Request) (*models.Session, bool)

// PermissionGate returns a middleware that rejects requests whose
// session lacks the named permission.
type PermissionGate func(permission string) func(http.Handler) http.Handler

// MountAgents wires the agent and delegation subroutes under /admin/v1/organizations/{orgID}. Root
// supplies it.
type MountAgents func(r chi.Router)

// Lifecycle is the optional account lifecycle surface. With it, PATCH /users/{userID} accepts
// mustChangePassword and disabled, and DELETE /users/{userID}/account deletes the account.
// Disabling and deleting require super_admin.
type Lifecycle interface {
	SetMustChangePassword(ctx context.Context, userID models.ULID, required bool) error
	DisableUser(ctx context.Context, userID models.ULID) error
	EnableUser(ctx context.Context, userID models.ULID) error
	DeleteUser(ctx context.Context, userID models.ULID) error
}

// WithLifecycle enables the account lifecycle endpoints. It returns h.
func (h *Handler) WithLifecycle(l Lifecycle) *Handler {
	h.lifecycle = l
	return h
}

// AttachGate reports whether userID may be added to orgID with role.
type AttachGate func(ctx context.Context, orgID, actorID, userID models.ULID, role string) (bool, error)

// WithAttachGate sets who may attach existing accounts. Without it only super_admin may. It returns h.
func (h *Handler) WithAttachGate(g AttachGate) *Handler {
	h.mayAttach = g
	return h
}

// WithPermissionCatalog lets a refused unknown permission name report as invalid input. It returns h.
func (h *Handler) WithPermissionCatalog(known func(name string) bool) *Handler {
	h.knownPermission = known
	return h
}

// MemberRemover ends a membership, returning models.ErrLastOwner for the only owner.
type MemberRemover func(ctx context.Context, orgID, userID models.ULID) error

// WithMemberRemover routes member removal through the organization rules. Without it owners cannot
// be removed here. It returns h.
func (h *Handler) WithMemberRemover(m MemberRemover) *Handler {
	h.remover = m
	return h
}

// Handler owns the 12 /admin/v1 endpoints (plus the requireOrgMatch
// middleware that gates the entire /organizations/{orgID} subtree).
type Handler struct {
	storage     Storage
	rbac        RBACService
	audit       AuditService
	pathPrefix  string
	userFromCtx UserFromCtx
	sessFromCtx SessionFromCtx
	lifecycle   Lifecycle
	mayAttach   AttachGate

	knownPermission func(name string) bool
	remover         MemberRemover
	normalizeEmail  func(raw string) string
}

// WithEmailNormalizer sets the canonical form of invited addresses. The default trims and
// lowercases. It returns h.
func (h *Handler) WithEmailNormalizer(fn func(raw string) string) *Handler {
	h.normalizeEmail = fn
	return h
}

// inviteEmail returns the canonical address, or false when raw is not a bare email address.
func (h *Handler) inviteEmail(raw string) (string, bool) {
	norm := emailnorm.Normalizer{}.Normalize
	if h.normalizeEmail != nil {
		norm = h.normalizeEmail
	}
	return emailnorm.Canonical(raw, norm)
}

// New constructs a Handler. pathPrefix is the operator-supplied
// /admin path override (defaults to /admin/v1 when empty).
func New(
	storage Storage,
	rbac RBACService,
	audit AuditService,
	pathPrefix string,
	userFromCtx UserFromCtx,
	sessFromCtx SessionFromCtx,
) *Handler {
	if pathPrefix == "" {
		pathPrefix = "/admin/v1"
	} else {
		pathPrefix = strings.TrimRight(pathPrefix, "/")
	}
	return &Handler{
		storage:     storage,
		rbac:        rbac,
		audit:       audit,
		pathPrefix:  pathPrefix,
		userFromCtx: userFromCtx,
		sessFromCtx: sessFromCtx,
	}
}

// Mount wires the whole /admin/v1 tree under r. Each endpoint is gated by requirePermission, per
// the RBAC seed table.
func (h *Handler) Mount(r chi.Router, requireAuth func(http.Handler) http.Handler, requirePermission PermissionGate, mountAgents MountAgents) {
	r.Route(h.pathPrefix, func(r chi.Router) {
		r.Use(requireAuth)
		r.Route("/organizations/{orgID}", func(r chi.Router) {
			r.Use(h.requireOrgMatch())
			r.With(requirePermission(models.PermissionUsersRead)).Get("/users", h.listUsers)
			r.With(requirePermission(models.PermissionUsersRead)).Get("/users/{userID}", h.getUser)
			r.With(requirePermission(models.PermissionUsersInvite)).Post("/users", h.inviteUser)
			r.With(requirePermission(models.PermissionUsersAdmin)).Patch("/users/{userID}", h.patchUser)
			r.With(requirePermission(models.PermissionUsersAdmin)).Delete("/users/{userID}", h.removeUser)
			if h.lifecycle != nil {
				r.With(requirePermission(models.PermissionUsersAdmin)).Delete("/users/{userID}/account", h.deleteUserAccount)
			}

			r.With(requirePermission(models.PermissionSessionsRevoke)).Get("/sessions", h.listSessions)
			r.With(requirePermission(models.PermissionSessionsRevoke)).Delete("/sessions/{sessionID}", h.revokeSession)

			r.With(requirePermission(models.PermissionRolesRead)).Get("/roles", h.listRoles)
			r.With(requirePermission(models.PermissionRolesAdmin)).Post("/roles", h.createRole)
			r.With(requirePermission(models.PermissionRolesAdmin)).Patch("/roles/{roleID}", h.updateRole)
			r.With(requirePermission(models.PermissionRolesAdmin)).Delete("/roles/{roleID}", h.deleteRole)

			r.With(requirePermission(models.PermissionAuditRead)).Get("/audit", h.queryAudit)
			r.With(requirePermission(models.PermissionUsersRead)).Get("/oauth_accounts", h.listOAuthAccounts)

			if mountAgents != nil {
				mountAgents(r)
			}
		})
	})
}

// requireOrgMatch enforces that the session's active_organization_id equals the path's {orgID} and
// that the caller is still a member. super_admin bypasses both checks.
func (h *Handler) requireOrgMatch() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			orgID, ok := httpx.ParseULIDPath(r, "orgID")
			if !ok {
				admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid orgID", "")
				return
			}
			user, _ := h.userFromCtx(r)
			if user != nil {
				roles, err := h.storage.RolesForUser(r.Context(), user.ID, nil)
				if err == nil {
					for _, role := range roles {
						if role.Name == models.SystemRoleSuperAdmin {
							next.ServeHTTP(w, r)
							return
						}
					}
				}
			}
			sess, ok := h.sessFromCtx(r)
			if !ok || sess == nil {
				admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
				return
			}
			if sess.ActiveOrganizationID == nil {
				admin.Write(w, http.StatusForbidden, admin.CodeNoActiveOrg, "session has no active organization", "")
				return
			}
			if *sess.ActiveOrganizationID != orgID {
				admin.Write(w, http.StatusForbidden, admin.CodeOrgMismatch, "session organization does not match path organization", "")
				return
			}
			if user == nil {
				admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
				return
			}
			if _, err := h.storage.OrganizationMemberRole(r.Context(), orgID, user.ID); err != nil {
				if errors.Is(err, models.ErrStorageNotFound) {
					admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "not a member of this organization", "")
					return
				}
				admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// users

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	limit := parseLimit(r)
	offset := parseOffset(r)
	users, _, err := h.storage.ListUsersByOrganization(r.Context(), orgID, offset, limit, models.SCIMUserFilter{})
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	type response struct {
		Users []models.User `json:"users"`
		Next  string        `json:"next,omitempty"`
	}
	resp := response{Users: users}
	if len(users) == limit {
		resp.Next = strconv.Itoa(offset + limit)
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) getUser(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	userID, ok := httpx.ParseULIDPath(r, "userID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid userID", "")
		return
	}
	if _, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID); err != nil {
		admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "user is not a member of this organization", "")
		return
	}
	u, err := h.storage.UserByID(r.Context(), userID)
	if err != nil {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, err.Error(), "")
		return
	}
	orgIDCp := orgID
	roles, err := h.storage.RolesForUser(r.Context(), userID, &orgIDCp)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	type response struct {
		models.User
		Roles []models.Role `json:"roles"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{User: *u, Roles: roles})
}

func (h *Handler) inviteUser(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	var body struct {
		Email  string `json:"email"`
		RoleID string `json:"roleId,omitempty"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	if body.Email == "" {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "email required", "")
		return
	}
	actor, _ := h.userFromCtx(r)
	actorID := models.ULID{}
	if actor != nil {
		actorID = actor.ID
	}
	// Validate the role before any write: it must belong to the path organization.
	var roleID models.ULID
	if body.RoleID != "" {
		parsed, err := ulid.Parse(body.RoleID)
		if err != nil {
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid roleId", "")
			return
		}
		if _, ok := h.roleInOrg(w, r, orgID, parsed); !ok {
			return
		}
		if !h.mayHandle(w, r, orgID, parsed) {
			return
		}
		roleID = parsed
	}
	email, ok := h.inviteEmail(body.Email)
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "email is not a valid address", "")
		return
	}
	body.Email = email
	now := time.Now()
	u, err := h.storage.UserByEmail(r.Context(), body.Email)
	if err == nil && !h.isSuperAdmin(r) && !h.attachAllowed(w, r, orgID, actorID, u.ID) {
		return
	}
	if err != nil {
		if !errors.Is(err, models.ErrStorageNotFound) {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
		newUser := models.User{ID: internalulid.New(), Email: body.Email, CreatedAt: now, UpdatedAt: now}
		created, err := h.storage.CreateUser(r.Context(), newUser)
		if err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
		u = &created
	}
	// Inviting an existing member keeps their membership role.
	if _, err := h.storage.OrganizationMemberRole(r.Context(), orgID, u.ID); errors.Is(err, models.ErrStorageNotFound) {
		if err := h.storage.UpsertOrganizationMember(r.Context(), models.OrganizationMember{
			OrganizationID: orgID,
			UserID:         u.ID,
			Role:           models.OrgRoleMember,
			JoinedAt:       now,
		}); err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
	} else if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	if body.RoleID != "" {
		if err := h.rbac.GrantRole(r.Context(), actorID, u.ID, roleID); err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
	}
	meta := map[string]any{"email_hash": h.audit.HashEmailForAudit(body.Email)}
	if body.RoleID != "" {
		meta["role_id"] = body.RoleID
	}
	h.audit.EmitAudit(r.Context(), "user.invited", models.TargetRef{Type: "user", ID: u.ID.String()}, meta)
	httpx.WriteJSON(w, http.StatusCreated, u)
}

// userInOrg passes for a member of the path organization, or any user for super_admin.
func (h *Handler) userInOrg(w http.ResponseWriter, r *http.Request, userID models.ULID) bool {
	if h.isSuperAdmin(r) {
		return true
	}
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	_, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID)
	if errors.Is(err, models.ErrStorageNotFound) {
		admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "user is not a member of this organization", "")
		return false
	}
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return false
	}
	return true
}

// attachAllowed passes an existing member; others need the gate. It writes the refusal.
func (h *Handler) attachAllowed(w http.ResponseWriter, r *http.Request, orgID, actorID, userID models.ULID) bool {
	_, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID)
	if err == nil {
		return true
	}
	allowed := false
	if errors.Is(err, models.ErrStorageNotFound) {
		err = nil
	}
	if err == nil && h.mayAttach != nil {
		allowed, err = h.mayAttach(r.Context(), orgID, actorID, userID, models.OrgRoleMember)
	}
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return false
	}
	if !allowed {
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "adding this account needs the account holder's approval", "")
		return false
	}
	return true
}

// roleInOrg loads a role the path organization owns; super_admin may reach any. It writes the error.
func (h *Handler) roleInOrg(w http.ResponseWriter, r *http.Request, orgID, roleID models.ULID) (*models.Role, bool) {
	role, err := h.storage.RoleByID(r.Context(), roleID)
	if err != nil && !errors.Is(err, models.ErrStorageNotFound) {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return nil, false
	}
	if err != nil || role == nil || (!h.isSuperAdmin(r) && (role.OrganizationID == nil || *role.OrganizationID != orgID)) {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "role not found", "")
		return nil, false
	}
	return role, true
}

func (h *Handler) patchUser(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	userID, ok := httpx.ParseULIDPath(r, "userID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid userID", "")
		return
	}
	if _, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID); err != nil {
		admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "user is not a member of this organization", "")
		return
	}
	var body struct {
		Status             string   `json:"status,omitempty"`
		RoleIDs            []string `json:"roleIds,omitempty"`
		MustChangePassword *bool    `json:"mustChangePassword,omitempty"`
		Disabled           *bool    `json:"disabled,omitempty"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	actor, _ := h.userFromCtx(r)
	actorID := models.ULID{}
	if actor != nil {
		actorID = actor.ID
	}
	// Every role change is checked before the first write.
	var grant, revoke []models.ULID
	if body.RoleIDs != nil {
		var ok bool
		if grant, revoke, ok = h.roleChanges(w, r, orgID, userID, body.RoleIDs); !ok {
			return
		}
	}
	if !h.applyLifecycle(w, r, orgID, userID, body.MustChangePassword, body.Disabled) {
		return
	}
	for _, id := range grant {
		if err := h.rbac.GrantRole(r.Context(), actorID, userID, id); err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
	}
	for _, id := range revoke {
		if err := h.rbac.RevokeRole(r.Context(), actorID, userID, id); err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
	}
	u, err := h.storage.UserByID(r.Context(), userID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	orgIDCp := orgID
	roles, _ := h.storage.RolesForUser(r.Context(), userID, &orgIDCp)
	type response struct {
		models.User
		Roles []models.Role `json:"roles"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{User: *u, Roles: roles})
}

// roleChanges validates the wanted role set and returns what to grant and revoke. It writes the refusal.
func (h *Handler) roleChanges(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID, roleIDs []string) (grant, revoke []models.ULID, ok bool) {
	if !h.isSuperAdmin(r) && h.userHoldsSuperAdmin(r, userID) {
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "only a super_admin can change a super_admin", "")
		return nil, nil, false
	}
	current, err := h.storage.RolesForUser(r.Context(), userID, &orgID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return nil, nil, false
	}
	have := map[models.ULID]struct{}{}
	for _, role := range current {
		have[role.ID] = struct{}{}
	}
	want := map[models.ULID]struct{}{}
	for _, rid := range roleIDs {
		parsed, err := ulid.Parse(rid)
		if err != nil {
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid roleId: "+rid, "")
			return nil, nil, false
		}
		role, err := h.storage.RoleByID(r.Context(), parsed)
		if err != nil || role == nil {
			admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "role not found: "+rid, "")
			return nil, nil, false
		}
		if role.OrganizationID == nil || *role.OrganizationID != orgID {
			admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "role does not belong to this organization", "")
			return nil, nil, false
		}
		if _, dup := want[parsed]; dup {
			continue
		}
		want[parsed] = struct{}{}
		if _, held := have[parsed]; !held {
			if !h.mayHandle(w, r, orgID, parsed) {
				return nil, nil, false
			}
			grant = append(grant, parsed)
		}
	}
	for id := range have {
		if _, keep := want[id]; !keep {
			if !h.mayHandle(w, r, orgID, id) {
				return nil, nil, false
			}
			revoke = append(revoke, id)
		}
	}
	return grant, revoke, true
}

// mayHandle passes when the caller holds everything the role grants, which is needed to grant,
// revoke or delete it. It writes the refusal.
func (h *Handler) mayHandle(w http.ResponseWriter, r *http.Request, orgID, roleID models.ULID) bool {
	perms, err := h.storage.PermissionsByRole(r.Context(), roleID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
		return false
	}
	return h.withinCeiling(w, r, orgID, perms)
}

// mayRewrite applies the ceiling to the permissions the role would gain or lose. It writes the refusal.
func (h *Handler) mayRewrite(w http.ResponseWriter, r *http.Request, orgID, roleID models.ULID, perms []string) bool {
	current, err := h.storage.PermissionsByRole(r.Context(), roleID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
		return false
	}
	var changed []string
	for _, p := range perms {
		if !slices.Contains(current, p) {
			changed = append(changed, p)
		}
	}
	for _, p := range current {
		if !slices.Contains(perms, p) {
			changed = append(changed, p)
		}
	}
	return h.withinCeiling(w, r, orgID, changed)
}

// withinCeiling passes super_admin, or a caller who holds every permission in perms in orgID. It
// writes the refusal.
func (h *Handler) withinCeiling(w http.ResponseWriter, r *http.Request, orgID models.ULID, perms []string) bool {
	if len(perms) == 0 || h.isSuperAdmin(r) {
		return true
	}
	user, _ := h.userFromCtx(r)
	if user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return false
	}
	list, err := h.storage.PermissionsForUser(r.Context(), user.ID, &orgID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
		return false
	}
	held := make(map[string]bool, len(list))
	for _, p := range list {
		held[p] = true
	}
	for _, p := range perms {
		if held[p] {
			continue
		}
		if h.knownPermission != nil && !h.knownPermission(p) {
			admin.Write(w, http.StatusBadRequest, admin.CodeUnknownPermission, "unknown permission", "")
			return false
		}
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "caller cannot grant or remove a permission they do not hold", "")
		return false
	}
	return true
}

// isSuperAdmin reports whether the caller holds the global super_admin role.
func (h *Handler) isSuperAdmin(r *http.Request) bool {
	user, _ := h.userFromCtx(r)
	if user == nil {
		return false
	}
	roles, err := h.storage.RolesForUser(r.Context(), user.ID, nil)
	if err != nil {
		return false
	}
	for _, role := range roles {
		if role.Name == models.SystemRoleSuperAdmin {
			return true
		}
	}
	return false
}

// mayForceReset passes super_admin, an owner of orgID, or a caller whose permissions cover the target's.
// Only super_admin may act on a super_admin. It writes the refusal.
func (h *Handler) mayForceReset(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID) bool {
	if h.isSuperAdmin(r) {
		return true
	}
	if h.userHoldsSuperAdmin(r, userID) {
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "only a super_admin can change a super_admin", "")
		return false
	}
	if h.callerOwnsOrg(r, orgID) {
		return true
	}
	perms, err := h.storage.PermissionsForUser(r.Context(), userID, &orgID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
		return false
	}
	return h.withinCeiling(w, r, orgID, perms)
}

func (h *Handler) userHoldsSuperAdmin(r *http.Request, userID models.ULID) bool {
	roles, err := h.storage.RolesForUser(r.Context(), userID, nil)
	if err != nil {
		return true // fail closed: treat an unreadable target as protected
	}
	for _, role := range roles {
		if role.Name == models.SystemRoleSuperAdmin {
			return true
		}
	}
	return false
}

// applyLifecycle applies the optional mustChangePassword and disabled fields
// of a PATCH body. It writes the error response and returns false on failure.
func (h *Handler) applyLifecycle(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID, must, disabled *bool) bool {
	if must == nil && disabled == nil {
		return true
	}
	if h.lifecycle == nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeUnsupportedAction, "account lifecycle is not enabled", "")
		return false
	}
	if disabled != nil && !h.isSuperAdmin(r) {
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "disabling an account requires the super_admin role", "")
		return false
	}
	ctx := r.Context()
	if must != nil {
		// Forcing a reset locks the account out everywhere, so it passes the same ceiling as a role change.
		if !h.mayForceReset(w, r, orgID, userID) {
			return false
		}
		if err := h.lifecycle.SetMustChangePassword(ctx, userID, *must); err != nil {
			h.lifecycleError(w, err)
			return false
		}
	}
	if disabled != nil {
		var err error
		if *disabled {
			err = h.lifecycle.DisableUser(ctx, userID)
		} else {
			err = h.lifecycle.EnableUser(ctx, userID)
		}
		if err != nil {
			h.lifecycleError(w, err)
			return false
		}
	}
	return true
}

func (h *Handler) lifecycleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, models.ErrStorageNotFound):
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "user not found", "")
	case errors.Is(err, models.ErrLastOwner):
		admin.Write(w, http.StatusConflict, admin.CodeRoleInUse, "user is the last owner of an organization", "")
	case errors.Is(err, models.ErrStorageMissingCapability), errors.Is(err, models.ErrAccountStateDisabled):
		admin.Write(w, http.StatusNotImplemented, admin.CodeUnsupportedAction, "storage does not support this action", "")
	default:
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
	}
}

// deleteUserAccount permanently deletes the account and everything that
// belongs to it. Unlike removeUser it is global, so it needs super_admin.
func (h *Handler) deleteUserAccount(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	userID, ok := httpx.ParseULIDPath(r, "userID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid userID", "")
		return
	}
	if !h.isSuperAdmin(r) {
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "deleting an account requires the super_admin role", "")
		return
	}
	if actor, _ := h.userFromCtx(r); actor != nil && actor.ID == userID {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "use DELETE /account to delete your own account", "")
		return
	}
	if _, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID); err != nil {
		admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "user is not a member of this organization", "")
		return
	}
	if err := h.lifecycle.DeleteUser(r.Context(), userID); err != nil {
		h.lifecycleError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) removeUser(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	userID, ok := httpx.ParseULIDPath(r, "userID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid userID", "")
		return
	}
	role, err := h.storage.OrganizationMemberRole(r.Context(), orgID, userID)
	if errors.Is(err, models.ErrStorageNotFound) {
		admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "user not in organization", "")
		return
	}
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
		return
	}
	if !h.isSuperAdmin(r) && h.userHoldsSuperAdmin(r, userID) {
		admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "only a super_admin can remove a super_admin", "")
		return
	}
	if role == models.OrgRoleOwner && !h.mayRemoveOwner(w, r, orgID) {
		return
	}
	// Removal takes away the member's permissions, so it passes the same ceiling as revoking them.
	// An org owner may remove any member, as on the organizations route, so the ceiling applies to other callers.
	if !h.callerOwnsOrg(r, orgID) {
		perms, err := h.storage.PermissionsForUser(r.Context(), userID, &orgID)
		if err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
			return
		}
		if !h.withinCeiling(w, r, orgID, perms) {
			return
		}
	}
	if err := h.removeMember(r.Context(), orgID, userID, role); err != nil {
		if errors.Is(err, models.ErrLastOwner) {
			admin.Write(w, http.StatusConflict, admin.CodeRoleInUse, "cannot remove the last owner", "")
			return
		}
		if errors.Is(err, models.ErrStorageNotFound) {
			admin.Write(w, http.StatusNotFound, admin.CodeUserNotInOrg, "user not in organization", "")
			return
		}
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	h.audit.EmitAudit(r.Context(), "organization.member.removed", models.TargetRef{Type: "user", ID: userID.String()}, map[string]any{
		"org_id": orgID.String(),
	})
	w.WriteHeader(http.StatusNoContent)
}

// callerOwnsOrg reports whether the caller is super_admin or an owner of orgID, without writing a response.
func (h *Handler) callerOwnsOrg(r *http.Request, orgID models.ULID) bool {
	if h.isSuperAdmin(r) {
		return true
	}
	actor, _ := h.userFromCtx(r)
	if actor == nil {
		return false
	}
	role, err := h.storage.OrganizationMemberRole(r.Context(), orgID, actor.ID)
	return err == nil && role == models.OrgRoleOwner
}

// mayRemoveOwner passes super_admin or an owner of orgID. It writes the refusal.
func (h *Handler) mayRemoveOwner(w http.ResponseWriter, r *http.Request, orgID models.ULID) bool {
	if h.isSuperAdmin(r) {
		return true
	}
	if actor, _ := h.userFromCtx(r); actor != nil {
		role, err := h.storage.OrganizationMemberRole(r.Context(), orgID, actor.ID)
		if err != nil && !errors.Is(err, models.ErrStorageNotFound) {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, "internal error", "")
			return false
		}
		if err == nil && role == models.OrgRoleOwner {
			return true
		}
	}
	admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "only an owner can remove an owner", "")
	return false
}

func (h *Handler) removeMember(ctx context.Context, orgID, userID models.ULID, role string) error {
	if h.remover != nil {
		return h.remover(ctx, orgID, userID)
	}
	if role == models.OrgRoleOwner {
		return models.ErrLastOwner
	}
	return h.storage.DeleteOrganizationMember(ctx, orgID, userID)
}

// sessions

func (h *Handler) listSessions(w http.ResponseWriter, r *http.Request) {
	userIDStr := r.URL.Query().Get("user_id")
	if userIDStr == "" {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "user_id query param required", "")
		return
	}
	userID, err := ulid.Parse(userIDStr)
	if err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid user_id", "")
		return
	}
	if !h.userInOrg(w, r, userID) {
		return
	}
	type response struct {
		Sessions []models.Session `json:"sessions"`
		Next     string           `json:"next,omitempty"`
	}
	sessions := []models.Session{}
	if l, ok := h.storage.(sessionLister); ok {
		rows, err := l.ListUserSessions(r.Context(), userID)
		if err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
		if rows != nil {
			sessions = rows
		}
	}
	httpx.WriteJSON(w, http.StatusOK, response{Sessions: sessions})
}

func (h *Handler) revokeSession(w http.ResponseWriter, r *http.Request) {
	sessionID, ok := httpx.ParseULIDPath(r, "sessionID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid sessionID", "")
		return
	}
	if !h.isSuperAdmin(r) {
		sess, err := h.storage.SessionByID(r.Context(), sessionID)
		if errors.Is(err, models.ErrStorageNotFound) || (err == nil && sess == nil) {
			admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "session not found", "")
			return
		}
		if err != nil {
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
			return
		}
		if !h.userInOrg(w, r, sess.UserID) {
			return
		}
		if h.userHoldsSuperAdmin(r, sess.UserID) {
			admin.Write(w, http.StatusForbidden, admin.CodeForbidden, "only a super_admin can revoke a super_admin session", "")
			return
		}
	}
	if err := h.storage.RevokeSession(r.Context(), sessionID); err != nil {
		if errors.Is(err, models.ErrStorageNotFound) {
			admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "session not found", "")
			return
		}
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	h.audit.EmitAudit(r.Context(), "session.revoked", models.TargetRef{Type: "session", ID: sessionID.String()}, nil)
	w.WriteHeader(http.StatusNoContent)
}

// roles

func (h *Handler) listRoles(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	orgIDCp := orgID
	roles, err := h.storage.RolesByOrganization(r.Context(), &orgIDCp)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	type response struct {
		Roles []models.Role `json:"roles"`
		Next  string        `json:"next,omitempty"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{Roles: roles})
}

func (h *Handler) createRole(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	var body struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	if body.Name == "" {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "name required", "")
		return
	}
	if !h.withinCeiling(w, r, orgID, body.Permissions) {
		return
	}
	role, err := h.rbac.CreateRole(r.Context(), orgID, body.Name, body.Description, body.Permissions)
	if err != nil {
		if errors.Is(err, models.ErrUnknownPermission) {
			admin.Write(w, http.StatusBadRequest, admin.CodeUnknownPermission, err.Error(), "")
			return
		}
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, role)
}

func (h *Handler) updateRole(w http.ResponseWriter, r *http.Request) {
	roleID, ok := httpx.ParseULIDPath(r, "roleID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid roleID", "")
		return
	}
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	if _, ok := h.roleInOrg(w, r, orgID, roleID); !ok {
		return
	}
	var body struct {
		Name        string   `json:"name,omitempty"`
		Description string   `json:"description,omitempty"`
		Permissions []string `json:"permissions,omitempty"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	if body.Permissions != nil && !h.mayRewrite(w, r, orgID, roleID, body.Permissions) {
		return
	}
	role, err := h.rbac.UpdateRole(r.Context(), roleID, body.Name, body.Description, body.Permissions)
	if err != nil {
		if errors.Is(err, models.ErrUnknownPermission) {
			admin.Write(w, http.StatusBadRequest, admin.CodeUnknownPermission, err.Error(), "")
			return
		}
		if errors.Is(err, models.ErrStorageNotFound) {
			admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "role not found", "")
			return
		}
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, role)
}

func (h *Handler) deleteRole(w http.ResponseWriter, r *http.Request) {
	roleID, ok := httpx.ParseULIDPath(r, "roleID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid roleID", "")
		return
	}
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	if _, ok := h.roleInOrg(w, r, orgID, roleID); !ok {
		return
	}
	if !h.mayHandle(w, r, orgID, roleID) {
		return
	}
	if err := h.rbac.DeleteRole(r.Context(), roleID); err != nil {
		if errors.Is(err, models.ErrRoleInUse) {
			admin.Write(w, http.StatusConflict, admin.CodeRoleInUse, "role is the sole grantor of users:admin", "")
			return
		}
		if errors.Is(err, models.ErrStorageNotFound) {
			admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "role not found", "")
			return
		}
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// audit

func (h *Handler) queryAudit(w http.ResponseWriter, r *http.Request) {
	orgID, _ := httpx.ParseULIDPath(r, "orgID")
	q := models.AuditQuery{
		Action:     r.URL.Query().Get("action"),
		TargetType: r.URL.Query().Get("target_type"),
		TargetID:   r.URL.Query().Get("target_id"),
		Event:      r.URL.Query().Get("event"),
		Order:      r.URL.Query().Get("order"),
		After:      r.URL.Query().Get("cursor"),
		Limit:      parseLimit(r),
	}
	orgIDCp := orgID
	q.OrganizationID = &orgIDCp
	if v := r.URL.Query().Get("actor"); v != "" {
		id, err := ulid.Parse(v)
		if err != nil {
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid actor", "")
			return
		}
		q.ActorUserID = &id
	}
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid since", "")
			return
		}
		q.Since = &t
	}
	if v := r.URL.Query().Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid until", "")
			return
		}
		q.Until = &t
	}
	if kind, hash := r.URL.Query().Get("provenance_kind"), r.URL.Query().Get("provenance_hash"); kind != "" || hash != "" {
		q.Provenance = &models.ProvenanceFilter{Kind: kind, Hash: hash}
	}
	events, next, err := h.audit.QueryAudit(r.Context(), q)
	if err != nil {
		switch {
		case errors.Is(err, models.ErrBadProvenanceFilter):
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid provenance filter: kind must be user_message, tool_output, retrieved_document or agent, and hash 64 lowercase hex characters", "")
		case errors.Is(err, models.ErrAuditProvenanceUnsupported):
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "this storage backend does not support the provenance filter", "")
		case errors.Is(err, models.ErrBadCursor):
			admin.Write(w, http.StatusBadRequest, admin.CodeBadCursor, err.Error(), "")
		case errors.Is(err, models.ErrBadAuditOrder):
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid order: use asc or desc", "")
		case errors.Is(err, models.ErrAuditOrderUnsupported):
			admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "this storage backend does not support order=asc, the event filter or c1 cursors", "")
		default:
			admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		}
		return
	}
	h.audit.EmitAudit(r.Context(), "audit.queried", models.TargetRef{Type: "audit"}, map[string]any{
		"result_count": len(events),
		"filters": map[string]any{
			"action":      q.Action,
			"target_type": q.TargetType,
			"target_id":   q.TargetID,
			"event":       q.Event,
			"order":       q.Order,
			"provenance":  q.Provenance != nil,
		},
	})
	type response struct {
		Events []models.AuditEvent `json:"events"`
		// Next is the original name of NextCursor and carries the same value.
		Next       string `json:"next,omitempty"`
		NextCursor string `json:"next_cursor,omitempty"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{Events: events, Next: next, NextCursor: next})
}

// oauth accounts

func (h *Handler) listOAuthAccounts(w http.ResponseWriter, _ *http.Request) {
	// v1.0 returns an empty list here because Storage has no OAuth account listing. Custom adapters
	// can shadow this endpoint.
	type response struct {
		Accounts []models.OAuthAccount `json:"accounts"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{Accounts: []models.OAuthAccount{}})
}

// helpers

func parseLimit(r *http.Request) int {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 50
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 50
	}
	if n > 200 {
		return 200
	}
	return n
}

func parseOffset(r *http.Request) int {
	v := r.URL.Query().Get("cursor")
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
