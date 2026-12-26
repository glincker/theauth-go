// Package handlers exposes the /auth/orgs/* HTTP endpoints for
// multi-tenant organization create / read / membership management.
//
// Routes are mounted by the root *theauth.TheAuth through the thin mountOrganizationsHandlers forwarder.
//
// Sub-route mounting for SAML connection CRUD and SCIM token CRUD
// stays in root because those CRUDs depend on services this handler
// does not own; the root forwarder wires those subroutes after this
// Handler's Mount returns by walking the same chi router.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-chi/chi/v5"
	"github.com/oklog/ulid/v2"
)

// Service is the minimum organization surface the handler needs.
// Implemented by root *TheAuth via an adapter so this package does not
// import root.
type Service interface {
	Create(ctx context.Context, name, slug string, ownerUserID models.ULID) (models.Organization, error)
	ByID(ctx context.Context, id models.ULID) (*models.Organization, error)
	AddMember(ctx context.Context, orgID, userID models.ULID, role string) error
	RemoveMember(ctx context.Context, orgID, userID models.ULID) error
	ListUserOrganizations(ctx context.Context, userID models.ULID) ([]models.Organization, error)
	SetActive(ctx context.Context, sessionID models.ULID, orgID *models.ULID) error
}

// RoleChecker is a context-aware role-membership predicate. Returns
// true when the user holds at least one of the supplied roles inside
// the organization. The implementation owns the HTTP error response on
// failure (writes 403 / 404 + returns false) so the handler signature
// matches the legacy root requireOrgRole exactly.
type RoleChecker func(w http.ResponseWriter, r *http.Request, orgID, userID models.ULID, roles ...string) bool

// UserFromCtx pulls the authenticated *models.User out of the request
// context. Supplied by root so this package does not need to import the
// root ctxKey type.
type UserFromCtx func(r *http.Request) (*models.User, bool)

// SessionFromCtx pulls the authenticated *models.Session out of the
// request context. Same rationale as UserFromCtx.
type SessionFromCtx func(r *http.Request) (*models.Session, bool)

// AttachGate reports whether actorID may add userID to orgID, or change its role, to role.
type AttachGate func(ctx context.Context, orgID, actorID, userID models.ULID, role string) (bool, error)

// Handler owns the seven /auth/orgs/* endpoints.
type Handler struct {
	writeGate   func(http.Handler) http.Handler
	svc         Service
	requireRole RoleChecker
	userFromCtx UserFromCtx
	sessFromCtx SessionFromCtx
	mayAttach   AttachGate
}

// New constructs a Handler with all of its callable dependencies.
func New(svc Service, requireRole RoleChecker, userFromCtx UserFromCtx, sessFromCtx SessionFromCtx, mayAttach AttachGate) *Handler {
	return &Handler{
		svc:         svc,
		requireRole: requireRole,
		userFromCtx: userFromCtx,
		sessFromCtx: sessFromCtx,
		mayAttach:   mayAttach,
	}
}

// RequireRole exposes the constructor-supplied RoleChecker so the root
// forwarder can re-use it for SAML and SCIM CRUD subroutes mounted on
// the same /auth/orgs tree.
func (h *Handler) RequireRole() RoleChecker { return h.requireRole }

// WithWriteGate runs gate, after authentication, on creating an organization and on adding or
// removing a member. It returns h.
func (h *Handler) WithWriteGate(gate func(http.Handler) http.Handler) *Handler {
	h.writeGate = gate
	return h
}

// Mount registers /orgs/* under r. requireAuth wraps every endpoint
// (matches the legacy root which called .With(a.RequireAuth()) on each
// route). The caller is expected to mount subroute trees (SAML
// connections, SCIM tokens) after Mount returns, using the same chi
// router and any additional handlers the root owns.
func (h *Handler) Mount(r chi.Router, requireAuth func(http.Handler) http.Handler, mountSub func(r chi.Router)) {
	gate := h.writeGate
	if gate == nil {
		gate = func(next http.Handler) http.Handler { return next }
	}
	r.Route("/orgs", func(r chi.Router) {
		r.With(requireAuth, gate).Post("/", h.handleCreate)
		r.With(requireAuth).Get("/", h.handleList)
		r.With(requireAuth).Get("/{id}", h.handleGet)
		r.With(requireAuth, gate).Post("/{id}/members", h.handleAddMember)
		r.With(requireAuth, gate).Delete("/{id}/members/{userId}", h.handleRemoveMember)
		r.With(requireAuth).Post("/{id}/activate", h.handleActivate)
		r.With(requireAuth).Post("/clear-active", h.handleClearActive)
		if mountSub != nil {
			mountSub(r)
		}
	})
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	if user == nil {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var body struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return
	}
	org, err := h.svc.Create(r.Context(), body.Name, body.Slug, user.ID)
	if err != nil {
		if errors.Is(err, models.ErrSlugTaken) {
			httpx.Error(w, http.StatusConflict, "slug already taken")
			return
		}
		httpx.Error(w, http.StatusBadRequest, "invalid organization")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, org)
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	if user == nil {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	orgs, err := h.svc.ListUserOrganizations(r.Context(), user.ID)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal error")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, orgs)
}

func (h *Handler) handleGet(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	id, ok := httpx.PathULID(w, r, "id")
	if !ok || user == nil {
		return
	}
	if !h.requireRole(w, r, id, user.ID, models.OrgRoleMember, models.OrgRoleAdmin, models.OrgRoleOwner) {
		return
	}
	org, err := h.svc.ByID(r.Context(), id)
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, org)
}

func (h *Handler) handleAddMember(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	id, ok := httpx.PathULID(w, r, "id")
	if !ok || user == nil {
		return
	}
	if !h.requireRole(w, r, id, user.ID, models.OrgRoleAdmin, models.OrgRoleOwner) {
		return
	}
	var body struct {
		UserID string `json:"userId"`
		Role   string `json:"role"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid body")
		return
	}
	uid, err := ulid.Parse(body.UserID)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid user id")
		return
	}
	allowed, err := h.mayAttach(r.Context(), id, user.ID, uid, body.Role)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !allowed {
		httpx.Error(w, http.StatusForbidden, "not allowed to add or change this member")
		return
	}
	if err := h.svc.AddMember(r.Context(), id, uid, body.Role); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid role")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	user, _ := h.userFromCtx(r)
	id, ok := httpx.PathULID(w, r, "id")
	uid, ok2 := httpx.PathULID(w, r, "userId")
	if !ok || !ok2 || user == nil {
		return
	}
	if !h.requireRole(w, r, id, user.ID, models.OrgRoleOwner) {
		return
	}
	if err := h.svc.RemoveMember(r.Context(), id, uid); err != nil {
		if errors.Is(err, models.ErrLastOwner) {
			httpx.Error(w, http.StatusConflict, "cannot remove the last owner")
			return
		}
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleActivate(w http.ResponseWriter, r *http.Request) {
	sess, _ := h.sessFromCtx(r)
	user, _ := h.userFromCtx(r)
	id, ok := httpx.PathULID(w, r, "id")
	if !ok || sess == nil || user == nil {
		return
	}
	if !h.requireRole(w, r, id, user.ID, models.OrgRoleMember, models.OrgRoleAdmin, models.OrgRoleOwner) {
		return
	}
	orgID := id
	if err := h.svc.SetActive(r.Context(), sess.ID, &orgID); err != nil {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleClearActive(w http.ResponseWriter, r *http.Request) {
	sess, _ := h.sessFromCtx(r)
	if sess == nil {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := h.svc.SetActive(r.Context(), sess.ID, nil); err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
