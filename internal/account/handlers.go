// Package account serves the /account/* self-service endpoints: the agents and delegation grants a
// user owns. Every route is session gated, and every action is scoped to the caller's own records.
package account

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/admin"
	"github.com/glincker/theauth-go/v2/internal/httpx"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-chi/chi/v5"
	"github.com/oklog/ulid/v2"
)

// AgentService is the subset of the agent service the account handler needs. Root *TheAuth implements it.
type AgentService interface {
	ListAgentsByOwner(ctx context.Context, owner models.AgentOwner) ([]models.Agent, error)
	CreateAgent(ctx context.Context, in models.CreateAgentInput) (models.Agent, models.AgentSecret, error)
	AgentByID(ctx context.Context, id models.ULID) (*models.Agent, error)
	RevokeAgent(ctx context.Context, agentID models.ULID, reason string) error
}

// DelegationService is the subset of the delegation service the
// account handler needs.
type DelegationService interface {
	ListDelegationsForUser(ctx context.Context, userID models.ULID) ([]models.DelegationGrant, error)
	GrantDelegation(ctx context.Context, in models.GrantDelegationInput) (models.DelegationGrant, error)
	GrantByID(ctx context.Context, grantID models.ULID) (*models.DelegationGrant, error)
	RevokeDelegation(ctx context.Context, grantID models.ULID, reason string) error
}

// UserFromCtx pulls the authenticated user out of the request
// context (every endpoint here runs through RequireAuth).
type UserFromCtx func(r *http.Request) (*models.User, bool)

// Handler owns the /account/* endpoints.
type Handler struct {
	mayAddCredentials func(*http.Request) bool
	agents            AgentService
	delegations       DelegationService
	userFromCtx       UserFromCtx
	// v2.3 identity-linking fields. Both are optional; routes are mounted
	// only when identityLink is non-nil.
	identityLink       IdentityLinkService
	oauthLinkInitiator OAuthLinkInitiator
	sessionToken       SessionTokenFromRequest
	// selfDelete serves DELETE /account when set; selfDeleteGate wraps it
	// (recent-auth check).
	selfDelete     http.HandlerFunc
	selfDeleteGate func(http.Handler) http.Handler
}

// WithSelfDelete mounts DELETE /account behind gate. It returns h.
func (h *Handler) WithSelfDelete(handler http.HandlerFunc, gate func(http.Handler) http.Handler) *Handler {
	h.selfDelete, h.selfDeleteGate = handler, gate
	return h
}

// New constructs a Handler with agent + delegation services.
func New(agents AgentService, delegations DelegationService, userFromCtx UserFromCtx) *Handler {
	return &Handler{agents: agents, delegations: delegations, userFromCtx: userFromCtx}
}

// WithIdentityLink attaches the identity-linking service. oauthInit is optional and enables the
// OAuth link routes.
func (h *Handler) WithIdentityLink(svc IdentityLinkService, sessToken SessionTokenFromRequest, oauthInit OAuthLinkInitiator) *Handler {
	h.identityLink = svc
	h.sessionToken = sessToken
	h.oauthLinkInitiator = oauthInit
	return h
}

// WithCredentialGate refuses identity changes and agent and delegation creation when may reports false. It returns h.
func (h *Handler) WithCredentialGate(may func(*http.Request) bool) *Handler {
	h.mayAddCredentials = may
	return h
}

func (h *Handler) credentialGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.mayAddCredentials != nil && !h.mayAddCredentials(r) {
			httpx.WriteProblemJSON(w, http.StatusForbidden, "auth.interactive_session_required", "Sign in directly to add a credential", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Mount wires /account/* under r. requireAuth is supplied by root
// since the session middleware owns the cookie / RBAC plumbing.
func (h *Handler) Mount(r chi.Router, requireAuth func(http.Handler) http.Handler) {
	r.Route("/account", func(r chi.Router) {
		r.Use(requireAuth)
		if h.selfDelete != nil && h.selfDeleteGate != nil {
			r.With(h.selfDeleteGate).Delete("/", h.selfDelete)
		}
		r.Get("/agents", h.listAgents)
		r.With(h.credentialGate).Post("/agents", h.createAgent)
		r.Delete("/agents/{agentID}", h.revokeAgent)
		r.Get("/delegations", h.listDelegations)
		r.With(h.credentialGate).Post("/delegations", h.createDelegation)
		r.Post("/delegations/{grantID}/revoke", h.revokeDelegation)
	})
	// Identity-linking routes (v2.3). Mounted outside /account so the path
	// prefix is /account/identities as specified.
	h.mountIdentityLink(r, requireAuth)
}

// agents

func (h *Handler) listAgents(w http.ResponseWriter, r *http.Request) {
	user, ok := h.userFromCtx(r)
	if !ok || user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return
	}
	uid := user.ID
	agents, err := h.agents.ListAgentsByOwner(r.Context(), models.AgentOwner{UserID: &uid})
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	type response struct {
		Agents []models.Agent `json:"agents"`
		Next   string         `json:"next,omitempty"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{Agents: agents})
}

func (h *Handler) createAgent(w http.ResponseWriter, r *http.Request) {
	user, ok := h.userFromCtx(r)
	if !ok || user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return
	}
	var body struct {
		Name        string   `json:"name"`
		Description string   `json:"description,omitempty"`
		Scope       []string `json:"scope,omitempty"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "name required", "")
		return
	}
	uid := user.ID
	agent, secret, err := h.agents.CreateAgent(r.Context(), models.CreateAgentInput{
		Owner:       models.AgentOwner{UserID: &uid},
		Name:        body.Name,
		Description: body.Description,
		Scope:       body.Scope,
	})
	if err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	type response struct {
		Agent       models.Agent       `json:"agent"`
		Credential  models.AgentSecret `json:"credential"`
		ContextHint string             `json:"_note"`
	}
	httpx.WriteJSON(w, http.StatusCreated, response{
		Agent:       agent,
		Credential:  secret,
		ContextHint: "Save the credential.secret value now: it is shown exactly once.",
	})
}

func (h *Handler) revokeAgent(w http.ResponseWriter, r *http.Request) {
	user, ok := h.userFromCtx(r)
	if !ok || user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return
	}
	agentID, ok := httpx.ParseULIDPath(r, "agentID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid agentID", "")
		return
	}
	ag, err := h.agents.AgentByID(r.Context(), agentID)
	if err != nil || ag == nil {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "agent not found", "")
		return
	}
	if ag.OwnerUserID == nil || *ag.OwnerUserID != user.ID {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "agent not found", "")
		return
	}
	reason := r.URL.Query().Get("reason")
	if err := h.agents.RevokeAgent(r.Context(), agentID, reason); err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// delegations

func (h *Handler) listDelegations(w http.ResponseWriter, r *http.Request) {
	user, ok := h.userFromCtx(r)
	if !ok || user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return
	}
	grants, err := h.delegations.ListDelegationsForUser(r.Context(), user.ID)
	if err != nil {
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	type response struct {
		Delegations []models.DelegationGrant `json:"delegations"`
		Next        string                   `json:"next,omitempty"`
	}
	httpx.WriteJSON(w, http.StatusOK, response{Delegations: grants})
}

func (h *Handler) createDelegation(w http.ResponseWriter, r *http.Request) {
	user, ok := h.userFromCtx(r)
	if !ok || user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return
	}
	var body struct {
		AgentID            string     `json:"agentId"`
		Scope              []string   `json:"scope"`
		Resource           string     `json:"resource"`
		MaxDurationSeconds int        `json:"maxDurationSeconds"`
		ExpiresAt          *time.Time `json:"expiresAt,omitempty"`
	}
	if err := httpx.DecodeJSON(r, &body); err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	agentID, err := ulid.Parse(body.AgentID)
	if err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid agentId", "")
		return
	}
	in := models.GrantDelegationInput{
		UserID:             user.ID,
		AgentID:            agentID,
		Scope:              body.Scope,
		Resource:           body.Resource,
		MaxDurationSeconds: body.MaxDurationSeconds,
	}
	in.ExpiresAt = body.ExpiresAt
	grant, err := h.delegations.GrantDelegation(r.Context(), in)
	if err != nil {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, err.Error(), "")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, grant)
}

func (h *Handler) revokeDelegation(w http.ResponseWriter, r *http.Request) {
	user, ok := h.userFromCtx(r)
	if !ok || user == nil {
		admin.Write(w, http.StatusUnauthorized, admin.CodeUnauthorized, "no session", "")
		return
	}
	grantID, ok := httpx.ParseULIDPath(r, "grantID")
	if !ok {
		admin.Write(w, http.StatusBadRequest, admin.CodeValidationInvalid, "invalid grantID", "")
		return
	}
	grant, err := h.delegations.GrantByID(r.Context(), grantID)
	if err != nil || grant == nil {
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "delegation grant not found", "")
		return
	}
	if grant.UserID != user.ID {
		// Cross-user revocation is refused with 404, so grant existence does not leak. Only the granting
		// user or an org admin may revoke.
		admin.Write(w, http.StatusNotFound, admin.CodeNotFound, "delegation grant not found", "")
		return
	}
	reason := r.URL.Query().Get("reason")
	if err := h.delegations.RevokeDelegation(r.Context(), grantID, reason); err != nil {
		if errors.Is(err, models.ErrDelegationNotFound) {
			admin.Write(w, http.StatusNotFound, admin.CodeNotFound, err.Error(), "")
			return
		}
		admin.Write(w, http.StatusInternalServerError, admin.CodeInternal, err.Error(), "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
