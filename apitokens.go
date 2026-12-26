package theauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2/internal/agent"
	"github.com/glincker/theauth-go/v2/internal/apitokens"
	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/revocation"
	"github.com/glincker/theauth-go/v2/kv"
	"github.com/glincker/theauth-go/v2/policy/hook"
	oklogulid "github.com/oklog/ulid/v2"
)

const (
	AbilityRoot             = apitokens.AbilityRoot
	OwnerKindUser           = apitokens.OwnerKindUser
	OwnerKindServiceAccount = apitokens.OwnerKindServiceAccount
	APITokenKindPersonal    = apitokens.APITokenKindPersonal
	APITokenKindAgent       = apitokens.APITokenKindAgent
	DeviceStatusPending     = apitokens.DeviceStatusPending
	DeviceStatusApproved    = apitokens.DeviceStatusApproved
	DeviceStatusDenied      = apitokens.DeviceStatusDenied
	DeviceStatusRedeemed    = apitokens.DeviceStatusRedeemed
)

const (
	PrincipalSession = apitokens.PrincipalSession
	PrincipalToken   = apitokens.PrincipalToken
	ActorKindUser    = apitokens.ActorKindUser
	ActorKindAgent   = apitokens.ActorKindAgent
)

type (
	APIToken             = apitokens.APIToken
	DeviceCode           = apitokens.DeviceCode
	DeviceDecision       = apitokens.DeviceDecision
	APITokenStorage      = apitokens.APITokenStorage
	DeviceCodeStorage    = apitokens.DeviceCodeStorage
	DevicePendingFilter  = apitokens.DevicePendingFilter
	DeviceCodeLister     = apitokens.DeviceCodeLister
	APITokenAgentStorage = apitokens.APITokenAgentStorage
	APITokensConfig      = apitokens.Config
	DeviceConfig         = apitokens.DeviceConfig
	MintAPITokenInput    = apitokens.MintAPITokenInput
	ImportedToken        = apitokens.ImportedToken
	DeviceAuthStart      = apitokens.DeviceAuthStart
	StartDeviceAuthInput = apitokens.StartDeviceAuthInput
	DeviceRequestInfo    = apitokens.DeviceRequestInfo
	DeviceToken          = apitokens.DeviceToken
	DeviceRequestSummary = apitokens.DeviceRequestSummary
	PrincipalKind        = apitokens.PrincipalKind
	Principal            = apitokens.Principal
	Actor                = apitokens.Actor
	MintAgentTokenInput  = apitokens.MintAgentTokenInput
	RegisterAgentInput   = agent.RegisterInput
	AgentRegistration    = agent.Registration
)

var (
	ErrAPITokensDisabled          = apitokens.ErrAPITokensDisabled
	ErrAPITokenInvalid            = apitokens.ErrAPITokenInvalid
	ErrAbilityInvalid             = apitokens.ErrAbilityInvalid
	ErrAbilityNotHeld             = apitokens.ErrAbilityNotHeld
	ErrTokenTTLInvalid            = apitokens.ErrTokenTTLInvalid
	ErrDeviceUserCodeTaken        = apitokens.ErrDeviceUserCodeTaken
	ErrDeviceDisabled             = apitokens.ErrDeviceDisabled
	ErrDeviceAuthorizationPending = apitokens.ErrDeviceAuthorizationPending
	ErrDeviceSlowDown             = apitokens.ErrDeviceSlowDown
	ErrDeviceExpired              = apitokens.ErrDeviceExpired
	ErrDeviceDenied               = apitokens.ErrDeviceDenied
	ErrDeviceInvalid              = apitokens.ErrDeviceInvalid
	ErrDeviceAttemptsExceeded     = apitokens.ErrDeviceAttemptsExceeded
	ErrDeviceListUnsupported      = apitokens.ErrDeviceListUnsupported
	ErrAgentIdentityDisabled      = agent.ErrIdentityDisabled
)

// FormatUserCode renders a user code as XXXX-XXXX for display.
func FormatUserCode(code string) string { return apitokens.FormatUserCode(code) }

// PrincipalFromContext returns the Principal attached by RequireAbility.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	return apitokens.PrincipalFromContext(ctx)
}

// ImportAPITokenTo inserts an existing token by hash into store without a TheAuth instance.
// Abilities are checked for syntax only, since there is no configured allowlist.
func ImportAPITokenTo(ctx context.Context, store APITokenStorage, in ImportedToken) (APIToken, error) {
	return apitokens.ImportTo(ctx, store, in)
}

type tokenHost struct{ a *TheAuth }

func (h tokenHost) CookieName() string { return h.a.cookieName }
func (h tokenHost) PathPrefix() string { return h.a.pathPrefix }
func (h tokenHost) ValidateSession(ctx context.Context, token string) (*Session, *User, error) {
	return h.a.validateSession(ctx, token)
}
func (h tokenHost) PublishRevocation(ctx context.Context, ev revocation.Event) {
	h.a.publishRevocation(ctx, ev)
}
func (h tokenHost) RecordTokenMinted(ctx context.Context, userID ULID, kind string) {
	h.a.RecordTokenMinted(ctx, userID, kind)
}
func (h tokenHost) RecordTokenRevoked(ctx context.Context, userID ULID, kind string) {
	h.a.RecordTokenRevoked(ctx, userID, kind)
}
func (h tokenHost) EmitAudit(ctx context.Context, action string, target models.TargetRef, md map[string]any) {
	h.a.EmitAudit(ctx, action, target, md)
}
func (h tokenHost) ClientIP(r *http.Request) string {
	return extractClientIPTrusting(r, h.a.trustedProxies)
}
func (h tokenHost) RequireAuth() func(http.Handler) http.Handler { return h.a.RequireAuth() }
func (h tokenHost) MayAddCredentials(ctx context.Context) bool {
	sess, ok := SessionFromContext(ctx)
	return !ok || h.a.mayChangeCredentials(sess)
}
func (h tokenHost) RateLimitByIP(n int) func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(n)
}
func (h tokenHost) UserFromContext(ctx context.Context) (*User, bool) { return UserFromContext(ctx) }
func (h tokenHost) WithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

func (a *TheAuth) apiSvc() (*apitokens.Service, error) {
	if a.apiTokens == nil {
		return nil, ErrAPITokensDisabled
	}
	return a.apiTokens, nil
}

// MintAPIToken creates a token and returns the secret, which is never retrievable again.
func (a *TheAuth) MintAPIToken(ctx context.Context, in MintAPITokenInput) (string, APIToken, error) {
	s, err := a.apiSvc()
	if err != nil {
		return "", APIToken{}, err
	}
	return s.Mint(ctx, in)
}

// ImportAPIToken inserts an existing token by its SHA-256 hash, which must cover the full raw secret
// as clients present it. Tokens lacking the configured prefix authenticate only when
// Config.APITokens.AcceptUnprefixed is set.
func (a *TheAuth) ImportAPIToken(ctx context.Context, in ImportedToken) (APIToken, error) {
	s, err := a.apiSvc()
	if err != nil {
		return APIToken{}, err
	}
	return s.Import(ctx, in)
}

// AuthenticateAPIToken resolves a raw bearer secret to a Principal, re-checking expiry, revocation,
// owner status and the owner's current abilities.
func (a *TheAuth) AuthenticateAPIToken(ctx context.Context, raw string) (*Principal, error) {
	s, err := a.apiSvc()
	if err != nil {
		return nil, err
	}
	return s.Authenticate(ctx, raw)
}

// ListAPITokens returns the owner's tokens, newest first.
func (a *TheAuth) ListAPITokens(ctx context.Context, ownerID ULID) ([]APIToken, error) {
	s, err := a.apiSvc()
	if err != nil {
		return nil, err
	}
	return s.List(ctx, ownerID)
}

// ListAllAPITokens returns every token. Intended for admin tooling.
func (a *TheAuth) ListAllAPITokens(ctx context.Context) ([]APIToken, error) {
	s, err := a.apiSvc()
	if err != nil {
		return nil, err
	}
	return s.ListAll(ctx)
}

// RevokeAPIToken revokes one token by ID without an ownership check.
func (a *TheAuth) RevokeAPIToken(ctx context.Context, id ULID) error {
	s, err := a.apiSvc()
	if err != nil {
		return err
	}
	return s.Revoke(ctx, id)
}

// RevokeOwnerAPITokens revokes every live token of an owner. Call it when a
// user is deleted or a service account is retired.
func (a *TheAuth) RevokeOwnerAPITokens(ctx context.Context, ownerID ULID) (int, error) {
	s, err := a.apiSvc()
	if err != nil {
		return 0, err
	}
	return s.RevokeOwner(ctx, ownerID)
}

// RequireAbility accepts either a full session or an API bearer token and
// rejects callers that do not currently hold ability. A presented bearer
// token never falls back to the cookie. Needs Config.APITokens.
func (a *TheAuth) RequireAbility(ability string) func(http.Handler) http.Handler {
	s, err := a.apiSvc()
	if err != nil {
		return func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a.problem(w, r, http.StatusInternalServerError, "apitokens.disabled", "API tokens are not enabled in Config", "")
			})
		}
	}
	return s.RequireAbility(ability)
}

// AuthenticatePrincipal resolves the request's session or API bearer token into a Principal with its
// current abilities, writing the 401 or 500 response itself on failure. Needs Config.APITokens.
func (a *TheAuth) AuthenticatePrincipal(w http.ResponseWriter, r *http.Request) (*http.Request, *Principal, bool) {
	s, err := a.apiSvc()
	if err != nil {
		a.problem(w, r, http.StatusInternalServerError, "apitokens.disabled", "API tokens are not enabled in Config", "")
		return r, nil, false
	}
	return s.AuthenticatePrincipal(w, r)
}

func (a *TheAuth) deviceSvc() (*apitokens.Service, error) {
	if a.apiTokens == nil || !a.apiTokens.DeviceEnabled() {
		return nil, ErrDeviceDisabled
	}
	return a.apiTokens, nil
}

// StartDeviceAuth opens a device authorization request.
func (a *TheAuth) StartDeviceAuth(ctx context.Context, in StartDeviceAuthInput) (DeviceAuthStart, error) {
	s, err := a.deviceSvc()
	if err != nil {
		return DeviceAuthStart{}, err
	}
	return s.StartDeviceAuth(ctx, in)
}

// LookupDeviceRequest returns the pending request behind a user code so the approver can review it.
// Failed lookups count against a per-approver budget (ErrDeviceAttemptsExceeded once spent).
func (a *TheAuth) LookupDeviceRequest(ctx context.Context, approver *User, ip, userCode string) (*DeviceRequestInfo, error) {
	s, err := a.deviceSvc()
	if err != nil {
		return nil, err
	}
	return s.LookupDeviceRequest(ctx, approver, ip, userCode)
}

// DecideDeviceRequest approves or denies a pending request as approver. On
// approval the abilities are the requested set (or the narrower subset in
// abilities) capped to what the approver holds now. Root is granted only when
// requested and the approver holds root; it is never downgraded silently.
func (a *TheAuth) DecideDeviceRequest(ctx context.Context, approver *User, ip, userCode string, approve bool, abilities []string) error {
	s, err := a.deviceSvc()
	if err != nil {
		return err
	}
	return s.DecideDeviceRequest(ctx, approver, ip, userCode, approve, abilities)
}

// RedeemDeviceCode exchanges an approved device code for a token. The
// approved to redeemed transition is one atomic claim, so concurrent polls
// mint at most one token. Polling faster than the interval returns
// ErrDeviceSlowDown and widens the interval.
func (a *TheAuth) RedeemDeviceCode(ctx context.Context, deviceCode string) (DeviceToken, error) {
	s, err := a.deviceSvc()
	if err != nil {
		return DeviceToken{}, err
	}
	return s.RedeemDeviceCode(ctx, deviceCode)
}

// PurgeExpiredDeviceCodes deletes requests that expired before the cutoff.
func (a *TheAuth) PurgeExpiredDeviceCodes(ctx context.Context, before time.Time) (int, error) {
	s, err := a.deviceSvc()
	if err != nil {
		return 0, err
	}
	return s.PurgeExpiredDeviceCodes(ctx, before)
}

// ListDeviceRequests returns the pending, unexpired device requests, newest
// first, without any device or user code.
func (a *TheAuth) ListDeviceRequests(ctx context.Context) ([]DeviceRequestSummary, error) {
	s, err := a.deviceSvc()
	if err != nil {
		return nil, err
	}
	return s.ListDeviceRequests(ctx)
}

// DecideDeviceRequestByID approves or denies a pending request by its ID with
// the same rules as DecideDeviceRequest. An unknown, expired or already
// decided ID returns ErrDeviceInvalid or ErrDeviceExpired.
func (a *TheAuth) DecideDeviceRequestByID(ctx context.Context, approver *User, id ULID, approve bool, abilities []string) error {
	s, err := a.deviceSvc()
	if err != nil {
		return err
	}
	return s.DecideDeviceRequestByID(ctx, approver, id, approve, abilities)
}

// MintAgentToken mints an API token with kind=agent acting for UserID. It
// returns ErrAbilityNotHeld when Abilities exceeds what the user holds now.
// Needs Config.APITokens.
func (a *TheAuth) MintAgentToken(ctx context.Context, in MintAgentTokenInput) (string, APIToken, error) {
	s, err := a.apiSvc()
	if err != nil {
		return "", APIToken{}, err
	}
	return s.MintAgentToken(ctx, in)
}

// DelegatedAbilities returns the intersection of an agent's allowed scopes and what the user holds now,
// for resource servers that authenticate agents another way (for example an OAuth access token).
// Needs Config.APITokens.
func (a *TheAuth) DelegatedAbilities(ctx context.Context, userID ULID, agentScopes []string) ([]string, error) {
	s, err := a.apiSvc()
	if err != nil {
		return nil, err
	}
	return s.DelegatedAbilities(ctx, userID, agentScopes)
}

// RegisterAgent creates an agent owned by a user and, when Resource is set,
// the delegation grant that lets it exchange tokens for that user. Needs
// Config.AgentIdentity and Config.AuthorizationServer.
func (a *TheAuth) RegisterAgent(ctx context.Context, in RegisterAgentInput) (AgentRegistration, error) {
	if a.agentCfg == nil {
		return AgentRegistration{}, ErrAgentIdentityDisabled
	}
	return agent.Register(ctx, a.agentSvc, a.delegationSvc, a.agentCfg.DefaultDelegatedTokenTTL, in)
}

// RevocationKind says what was revoked.
type RevocationKind = revocation.Kind

const (
	RevocationSession         = revocation.Session
	RevocationAPIToken        = revocation.APIToken
	RevocationAgent           = revocation.Agent
	RevocationAgentCredential = revocation.AgentCredential
	RevocationDelegation      = revocation.Delegation
	// RevocationOwner means a user was disabled or deleted: every credential
	// that user owns or delegated is void.
	RevocationOwner = revocation.Owner
	// RevocationOrgMember means a user lost access to one organization (for example an org-scoped SCIM
	// deactivation); only credentials scoped to that organization are void.
	RevocationOrgMember = revocation.OrgMember
)

// RevocationEvent reports one revocation. An empty ID means "every credential
// of this kind belonging to UserID".
type RevocationEvent = revocation.Event

// RevocationBus fans revocation events out to subscribers.
type RevocationBus = revocation.Bus

// MemoryRevocationBus is the in-process RevocationBus.
type MemoryRevocationBus = revocation.MemoryBus

// RevocationTarget names the credential a stream was opened with.
type RevocationTarget = revocation.Target

// WatchOptions tunes WatchRevocation.
type WatchOptions = revocation.WatchOptions

// NewMemoryRevocationBus returns an empty in-process bus.
func NewMemoryRevocationBus() *MemoryRevocationBus { return revocation.NewMemoryBus() }

// PublishRevocation sends ev on the revocation bus, stamping At when zero.
func (a *TheAuth) PublishRevocation(ctx context.Context, ev RevocationEvent) error {
	return revocation.Publish(ctx, a.revocations, ev)
}

func (a *TheAuth) publishRevocation(ctx context.Context, ev RevocationEvent) {
	revocation.PublishQuiet(ctx, a.revocations, ev)
}

// SubscribeRevocations registers fn for every revocation event.
func (a *TheAuth) SubscribeRevocations(fn func(RevocationEvent)) (func(), error) {
	return a.revocations.Subscribe(fn)
}

// NotifyOwnerDisabled tells watchers that a user was disabled or deleted. The
// library cannot see host-side disable flags, so the host calls this when it
// flips them (the same flag Config.APITokens.OwnerActive reads).
func (a *TheAuth) NotifyOwnerDisabled(ctx context.Context, userID ULID, reason string) error {
	return a.PublishRevocation(ctx, RevocationEvent{Kind: RevocationOwner, UserID: userID.String(), Reason: reason})
}

func (a *TheAuth) revocationFromAudit(ctx context.Context, action string, target TargetRef, md map[string]any) {
	if ev, ok := revocation.FromAudit(action, target, md); ok {
		a.publishRevocation(ctx, ev)
	}
}

func (a *TheAuth) revocationWatcher() revocation.Watcher {
	w := revocation.Watcher{Bus: a.revocations}
	if a.sessionSvc != nil {
		w.WatchSession = a.WatchSession
	}
	if a.apiTokens != nil {
		w.CheckBearer = func(ctx context.Context, raw string) error {
			_, err := a.apiTokens.Authenticate(ctx, raw)
			return err
		}
	}
	return w
}

// WatchRevocation returns a context cancelled with an error wrapping ErrCredentialRevoked when an event
// matches target or a poll finds the credential invalid. Call the cancel func when the stream ends.
func (a *TheAuth) WatchRevocation(ctx context.Context, target RevocationTarget, opts WatchOptions) (context.Context, context.CancelCauseFunc) {
	return a.revocationWatcher().Watch(ctx, target, opts)
}

// TargetForPrincipal builds the watch target for an authenticated principal.
func TargetForPrincipal(p *Principal) RevocationTarget {
	t := RevocationTarget{UserID: p.UserID.String()}
	if p.TokenID != nil {
		t.TokenID = p.TokenID.String()
	}
	return t
}

// WatchRevocationMiddleware cancels the request context when the presented
// credential is revoked, so SSE, MCP and other long-lived handlers drop within
// seconds. Place it after RequireAbility, which supplies the Principal; a
// session cookie is used when no bearer token was presented.
func (a *TheAuth) WatchRevocationMiddleware(opts WatchOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			target := TargetForPrincipal(p)
			o := opts
			o.SessionToken, o.BearerToken = "", ""
			if raw, ok := apitokens.BearerToken(r); ok && p.TokenID != nil {
				o.BearerToken = raw
			} else if c, err := r.Cookie(a.cookieName); err == nil && c.Value != "" {
				o.SessionToken = c.Value
				if sess, _, err := a.validateSession(r.Context(), c.Value); err == nil {
					target.SessionID = sess.ID.String()
				}
			}
			if strings.TrimSpace(o.BearerToken) == "" && o.SessionToken == "" && p.TokenID == nil {
				next.ServeHTTP(w, r)
				return
			}
			ctx, cancel := a.WatchRevocation(r.Context(), target, o)
			defer cancel(nil)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

const (
	// VaultStatusActive means the credential can be used and refreshed.
	VaultStatusActive = "active"
	// VaultStatusNeedsReauth means the provider rejected the refresh token; the user must connect again.
	VaultStatusNeedsReauth = "needs_reauth"
)

// VaultCredential is one stored third party OAuth credential, keyed by (UserID, Provider). AccessCT
// and RefreshCT are sealed by the tokenvault package; a store never sees a plaintext token.
type VaultCredential struct {
	ID              string
	UserID          string
	Provider        string
	AccountID       string
	Scopes          []string
	AccessCT        []byte
	RefreshCT       []byte
	AccessExpiresAt time.Time
	Status          string
	// Version is maintained by the store: 1 on first insert, then incremented on each write. It backs
	// compare and swap.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TokenVaultStorage is the optional storage capability behind the tokenvault package.
// Implementations copy slices on the way in and out, and report a missing row as
// storage.ErrNotFound. There is one credential per (UserID, Provider).
type TokenVaultStorage interface {
	// PutVaultCredential inserts or replaces the credential for (UserID, Provider). Replacement keeps
	// the ID and CreatedAt and bumps Version.
	PutVaultCredential(ctx context.Context, c VaultCredential) (VaultCredential, error)
	VaultCredentialByUserProvider(ctx context.Context, userID, provider string) (*VaultCredential, error)
	// SwapVaultCredential replaces the row only when its stored Version equals expectedVersion. It
	// must be one atomic conditional write and reports false on a version mismatch or a missing row.
	SwapVaultCredential(ctx context.Context, c VaultCredential, expectedVersion int64) (bool, error)
	ListVaultCredentials(ctx context.Context, userID string) ([]VaultCredential, error)
	// ScanVaultCredentials pages through credentials in ID order, for key rotation sweeps.
	ScanVaultCredentials(ctx context.Context, afterID string, limit int) ([]VaultCredential, error)
	DeleteVaultCredential(ctx context.Context, userID, provider string) error
}

// ToolApproval is one approval request for a guarded agent tool call, bound to the agent, action
// and resource it was opened for.
type ToolApproval struct {
	ID          string
	AgentID     string
	Action      string
	Resource    string
	Requirement string
	Tier        string
	Reason      string
	Approver    string
	// OpenedBy is the human or service that opened the request, used for the four-eyes check in
	// the approvals package. Empty means unknown, so no self-approval check applies.
	OpenedBy string
	DeniedBy string
	// ArgumentsHash binds the request to the arguments the approver saw: a hex SHA-256 of the
	// canonical JSON of action, resource and arguments (toolguard.HashApprovalAction). It is never
	// edited after the request is opened. Empty means the request is not argument bound (a row
	// opened before the column existed), which any presented arguments satisfy.
	ArgumentsHash string
	// RequiredApprovals is how many distinct approvers the request needs before ApprovedAt is
	// set. 0 and 1 both mean one approver, the ordinary flow. Above 1 only VoteToolApproval can
	// approve the request: ApproveToolApproval refuses it, so the quorum cannot be skipped.
	RequiredApprovals int
	// Approvers lists the approvers counted so far, oldest first. Only the stores fill it, and
	// only for a request with RequiredApprovals above 1.
	Approvers  []string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ApprovedAt time.Time
	ConsumedAt time.Time
	DeniedAt   time.Time
	// ExpiredAt is set once by ExpireToolApproval, the first time an overdue undecided request
	// is noticed. Expiry is also derived from ExpiresAt, so a request past ExpiresAt is expired
	// whether or not this is set.
	ExpiredAt time.Time
}

// ToolApprovalStorage is the optional storage capability behind single-use approvals for agent tool
// calls. The consume step must be one atomic conditional write (for example UPDATE ... WHERE
// consumed_at IS NULL, deciding the winner by rows affected), so an approval is spent exactly once
// across the deployment.
type ToolApprovalStorage interface {
	OpenToolApproval(ctx context.Context, a ToolApproval) error
	ApproveToolApproval(ctx context.Context, id, approver string, now time.Time) (bool, error)
	// ConsumeToolApproval spends id when it is approved, unexpired, unspent and opened for the same
	// agent, action and resource.
	ConsumeToolApproval(ctx context.Context, id, agentID, action, resource string, now time.Time) (bool, error)
}

// ToolApprovalAdminStorage is the optional capability behind the approvals inbox
// (the approvals package). Every built in store implements it.
// A store that implements it must make ApproveToolApproval fail for a denied request, and
// DenyToolApproval must be one atomic conditional write deciding the winner by rows affected.
type ToolApprovalAdminStorage interface {
	ToolApprovalStorage
	GetToolApproval(ctx context.Context, id string) (ToolApproval, bool, error)
	// ListToolApprovals returns requests created newest first, at most limit (0 means 100).
	ListToolApprovals(ctx context.Context, limit int) ([]ToolApproval, error)
	// DenyToolApproval denies id when it is still undecided, unspent and unexpired.
	DenyToolApproval(ctx context.Context, id, denier string, now time.Time) (bool, error)
}

// ToolApprovalExpiryStorage is the optional capability that marks overdue requests expired, so
// the expiry is recorded once (one audit row, one event). Every built in store implements it.
type ToolApprovalExpiryStorage interface {
	// ExpireToolApproval flips id to expired when it is undecided, unspent, not yet marked and past
	// its ExpiresAt. Exactly one concurrent caller sees true.
	ExpireToolApproval(ctx context.Context, id string, now time.Time) (bool, error)
	// ListOverdueToolApprovals returns undecided, unmarked requests past ExpiresAt, oldest first,
	// at most limit (0 means 100).
	ListOverdueToolApprovals(ctx context.Context, now time.Time, limit int) ([]ToolApproval, error)
}

// ToolApprovalVoteOutcome is what VoteToolApproval did with one approver's approval.
type ToolApprovalVoteOutcome string

// Vote outcomes.
const (
	// VoteCounted means the approval was recorded and the quorum is not complete yet.
	VoteCounted ToolApprovalVoteOutcome = "counted"
	// VoteCompleted means the approval was recorded and the request is now approved.
	VoteCompleted ToolApprovalVoteOutcome = "completed"
	// VoteDuplicate means this approver already approved the request. Nothing was recorded.
	VoteDuplicate ToolApprovalVoteOutcome = "duplicate"
	// VoteRequester means the approver opened the request. Nothing was recorded.
	VoteRequester ToolApprovalVoteOutcome = "requester"
	// VoteNotPending means the request is unknown, decided, spent, expired, or needs only one
	// approver (use ApproveToolApproval for those). Nothing was recorded.
	VoteNotPending ToolApprovalVoteOutcome = "not_pending"
)

// ToolApprovalVote is the result of VoteToolApproval. Approvers lists every approver counted
// after the call, oldest first.
type ToolApprovalVote struct {
	Outcome   ToolApprovalVoteOutcome
	Approvers []string
}

// ToolApprovalQuorumStorage is the optional capability behind quorum (two person) approvals.
// Every built in store implements it. VoteToolApproval counts approver's approval toward a
// request with RequiredApprovals above 1 and approves it when the last one lands. It must be
// atomic: each approver counts once even under concurrent calls (a primary key on
// (approval_id, approver)), a vote is accepted only while the request is undecided, unspent and
// unexpired (so expiry covers the whole quorum), the requester (OpenedBy, when set) never counts,
// and exactly one concurrent caller completes the quorum.
type ToolApprovalQuorumStorage interface {
	VoteToolApproval(ctx context.Context, id, approver string, now time.Time) (ToolApprovalVote, error)
}

// AgentHookRunner runs AgentConfig.BeforeAuthorize: a before authorize hook or
// external guard with a timeout, panic recovery and fail closed. Build it with
// the policy/hook package, for example
// &hook.Runner{Hook: guard, Timeout: 1500 * time.Millisecond}.
type AgentHookRunner = hook.Runner

// AgentPolicyEngine resolves and evaluates the policies attached to an agent. Hosts normally use the
// agentpolicy package rather than implementing it.
type AgentPolicyEngine = agent.PolicyEngine

// AgentRateLimit bounds how often one agent may mint tokens or call Authorize:
// Requests per Per, with Burst as the bucket size (default Requests). The zero
// value disables the limit.
type AgentRateLimit struct {
	Requests int
	Per      time.Duration
	Burst    int
}

// Policy refusals and limits surfaced by AuthorizeAgent.
type (
	// AgentPolicyDeniedError is returned when an agent's policy refuses an
	// action. errors.Is(err, ErrAgentPolicyDenied) matches it.
	AgentPolicyDeniedError = models.AgentPolicyDeniedError
	// AgentRateLimitedError is returned when an agent used up its budget.
	AgentRateLimitedError = models.AgentRateLimitedError
)

// ErrAgentPolicyDenied is wrapped by every refusal caused by agent policy.
var ErrAgentPolicyDenied = models.ErrAgentPolicyDenied

// ErrAgentRateLimit is the sentinel for an invalid AgentConfig.RateLimit.
var ErrAgentRateLimit = errors.New("theauth: invalid AgentConfig.RateLimit")

func (r AgentRateLimit) window() ratelimit.Window {
	return ratelimit.Window{Requests: r.Requests, Per: r.Per, Burst: r.Burst}
}

func validateAgentRateLimit(r *AgentRateLimit) error {
	if *r == (AgentRateLimit{}) {
		return nil
	}
	n, err := r.Normalize()
	if err != nil {
		return err
	}
	*r = n
	return nil
}

// Normalize applies defaults (Per one minute, Burst equal to Requests) and rejects negative values and
// a non-positive Requests. The zero value is invalid: use a nil pointer for "no override".
func (r AgentRateLimit) Normalize() (AgentRateLimit, error) {
	if r.Requests < 0 || r.Per < 0 || r.Burst < 0 {
		return AgentRateLimit{}, fmt.Errorf("%w: negative value", ErrAgentRateLimit)
	}
	if r.Requests == 0 {
		return AgentRateLimit{}, fmt.Errorf("%w: Requests must be positive", ErrAgentRateLimit)
	}
	if r.Per == 0 {
		r.Per = time.Minute
	}
	if r.Burst == 0 {
		r.Burst = r.Requests
	}
	return r, nil
}

// AuthorizeAgent checks whether the agent may perform action on resource under its attached policies,
// spending one unit of its rate budget. It returns nil when allowed, *AgentPolicyDeniedError on refusal,
// *AgentRateLimitedError (with RetryAfter) when the budget is spent, and an error for an unresolvable
// policy. Without PolicyEngine, RateLimit and BeforeAuthorize it returns nil.
//
// With AgentConfig.BeforeAuthorize set, the hook runs after the policy and rate limit allowed the
// call. A refusal from it wraps ErrAgentPolicyDenied and a *hook.BlockedError carrying the decision
// code (hook_denied, hook_timeout, hook_error or approval_required), and emits an
// agent.authorize_denied audit event with decision_code.
func (a *TheAuth) AuthorizeAgent(ctx context.Context, agentID, action, resource string) error {
	if a == nil {
		return nil
	}
	if a.agentGate != nil {
		if err := a.agentGate.Authorize(ctx, agentID, action, resource); err != nil {
			return err
		}
	}
	return a.runBeforeAuthorize(ctx, agentID, action, resource)
}

// runBeforeAuthorize runs the configured hook. The agent is resolved first; an
// unknown or inactive agent, or a storage failure, refuses the call without
// asking the hook.
func (a *TheAuth) runBeforeAuthorize(ctx context.Context, agentID, action, resource string) error {
	if a.agentCfg == nil || a.agentCfg.BeforeAuthorize == nil {
		return nil
	}
	info, chain, err := a.AgentHookSubject(ctx, agentID)
	if err != nil {
		return err
	}
	out := a.agentCfg.BeforeAuthorize.Run(ctx, hook.Input{
		AgentID: agentID, Action: action, Resource: resource,
		Agent: info, Delegation: chain, Source: hook.SourceAuthorize,
	})
	if out.Allowed() {
		return nil
	}
	a.EmitAudit(ctx, "agent.authorize_denied", TargetRef{Type: "agent", ID: agentID}, map[string]any{
		"agent_id":      agentID,
		"action":        action,
		"resource":      resource,
		"effect":        string(out.Decision),
		"reason":        out.Reason,
		"decision_code": string(out.Code),
		"hook":          out.AuditRecord(),
	})
	return fmt.Errorf("%w: %w", ErrAgentPolicyDenied, out.Err())
}

// AgentHookSubject returns the agent and delegation fields of a hook input for agentID. The
// delegation path is the agent alone; Inbound lists the agent's active delegation grants. A Go grant
// runs from a user to an agent, so FromAgent holds "user:<id>". It fits toolguard.Guard.HookSubject.
// An unknown agent wraps ErrAgentNotFound and a suspended or revoked one ErrAgentInactive.
func (a *TheAuth) AgentHookSubject(ctx context.Context, agentID string) (hook.AgentInfo, hook.Delegation, error) {
	if a == nil || a.agentSvc == nil {
		return hook.AgentInfo{}, hook.Delegation{}, fmt.Errorf("%w: agent identity is not configured", ErrAgentNotFound)
	}
	id, err := oklogulid.Parse(agentID)
	if err != nil {
		return hook.AgentInfo{}, hook.Delegation{}, fmt.Errorf("%w: malformed agent id", ErrAgentNotFound)
	}
	ag, err := a.agentSvc.GetAgent(ctx, id)
	if err != nil {
		return hook.AgentInfo{}, hook.Delegation{}, err
	}
	if ag == nil {
		return hook.AgentInfo{}, hook.Delegation{}, ErrAgentNotFound
	}
	if ag.Status != AgentStatusActive {
		return hook.AgentInfo{}, hook.Delegation{}, fmt.Errorf("%w: %s", ErrAgentInactive, agentID)
	}
	info := hook.AgentInfo{ID: agentID, Name: ag.Name}
	switch {
	case ag.OwnerUserID != nil:
		info.OwnerID = ag.OwnerUserID.String()
		if ag.OrganizationID != nil {
			info.TenantID = ag.OrganizationID.String()
		}
	case ag.OrganizationID != nil:
		info.OwnerID = ag.OrganizationID.String()
		info.TenantID = info.OwnerID
	}
	chain := hook.Delegation{RootOwnerID: info.OwnerID, Path: []string{agentID}, Links: []hook.Link{}, Inbound: []hook.Link{}}
	if a.delegationSvc == nil {
		return info, chain, nil
	}
	grants, err := a.delegationSvc.ListDelegationsForAgent(ctx, id)
	if err != nil {
		return hook.AgentInfo{}, hook.Delegation{}, fmt.Errorf("theauth: load delegations for agent %s: %w", agentID, err)
	}
	maxDepth := 0
	if a.agentCfg != nil {
		maxDepth = a.agentCfg.MaxChainDepth
	}
	now := time.Now()
	for _, g := range grants {
		if g.RevokedAt != nil || (g.ExpiresAt != nil && !now.Before(*g.ExpiresAt)) {
			continue
		}
		chain.Inbound = append(chain.Inbound, hook.Link{
			DelegationID: g.ID.String(),
			FromAgent:    "user:" + g.UserID.String(),
			ToAgent:      agentID,
			Permissions:  []hook.Permission{{Resource: g.Resource, Actions: append([]string{}, g.Scope...)}},
			Depth:        1,
			MaxDepth:     maxDepth,
			ExpiresAt:    g.ExpiresAt,
			CreatedAt:    g.CreatedAt,
		})
	}
	return info, chain, nil
}

// CheckAgentRate spends one unit of the agent's rate budget without evaluating policy; it suits
// toolguard.Guard.Limit.
func (a *TheAuth) CheckAgentRate(ctx context.Context, agentID string) error {
	if a == nil || a.agentGate == nil {
		return nil
	}
	return a.agentGate.CheckRate(ctx, agentID)
}

// Error codes the TypeScript library and client SDKs key on (IsCSRFRejected, IsRateLimited).
const (
	// CodeAdmissionRateLimited is the 429 code written by Admission.
	CodeAdmissionRateLimited = "RATE_LIMITED"
	// CodeAdmissionCSRFRejected is the 403 code written by Admission.
	CodeAdmissionCSRFRejected = "CSRF_REJECTED"
)

// AdmissionLimit is one tier's budget: Max requests per Window per client.
// A zero field takes the tier default.
type AdmissionLimit struct {
	Max    int
	Window time.Duration
}

// AdmissionLimits are the per-tier budgets: 30, 120 and 300 requests per 60 seconds by default.
type AdmissionLimits struct {
	// Strict covers token, registration and authorization endpoints.
	Strict AdmissionLimit
	// Mutation covers every other POST, PUT, PATCH and DELETE route.
	Mutation AdmissionLimit
	// Read covers GET, HEAD and OPTIONS routes.
	Read AdmissionLimit
}

// AdmissionOptions configures Admission. The zero value enables the default tiered limits and the
// cross-site check.
type AdmissionOptions struct {
	// DisableRateLimit turns rate limiting off (for example when a gateway already does it). The
	// cross-site check still applies.
	DisableRateLimit bool
	Limits           AdmissionLimits
	// Skip returns true to leave a request out of rate limiting (health
	// checks, your own network). The cross-site check still applies.
	Skip func(r *http.Request) bool
	// Key replaces the default client key (client IP, then credential digest).
	// Return "" to fall back to the default for that request.
	Key func(r *http.Request) string
	// TrustedOrigins are extra origins (scheme://host[:port]) allowed to send
	// cookie-authenticated writes, on top of Config.BaseURL, the request's own
	// origin and Config.TrustedOrigins.
	TrustedOrigins []string
	DisableCSRF    bool
}

type admissionTier int

const (
	tierStrict admissionTier = iota
	tierMutation
	tierRead
)

func (t admissionTier) String() string {
	switch t {
	case tierStrict:
		return "strict"
	case tierMutation:
		return "mutation"
	default:
		return "read"
	}
}

// admissionStrictPaths are matched case-insensitively as an exact path, a
// prefix followed by "/", or a suffix, so a mount prefix does not matter.
var admissionStrictPaths = []string{
	"/mcp/token", "/mcp/register", "/mcp/authorize", "/authorize",
	"/oauth/token", "/oauth/register", "/oauth/par", "/oauth/revoke",
	"/oauth/introspect", "/oauth/device_authorization", "/oauth/bc-authorize",
}

func admissionTierOf(method, path string) admissionTier {
	p := strings.ToLower(path)
	for _, s := range admissionStrictPaths {
		if p == s || strings.HasPrefix(p, s+"/") || strings.HasSuffix(p, s) {
			return tierStrict
		}
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return tierRead
	}
	return tierMutation
}

func (l AdmissionLimit) orDefault(max int) AdmissionLimit {
	if l.Max <= 0 {
		l.Max = max
	}
	if l.Window <= 0 {
		l.Window = time.Minute
	}
	return l
}

// admissionKey picks the bucket: client IP, then a credential digest, then
// "unknown". The digest keeps raw credentials out of the counter store.
func admissionKey(r *http.Request, ip string) string {
	if ip != "" {
		return "ip:" + ip
	}
	cred := r.Header.Get("Authorization")
	if cred == "" {
		cred = r.Header.Get("Cookie")
	}
	if cred == "" {
		return "unknown"
	}
	sum := sha256.Sum256([]byte(cred))
	return "cred:" + hex.EncodeToString(sum[:8])
}

// Admission returns net/http middleware that runs before authentication and refuses anonymous floods.
// It applies tiered per-client rate limits (429 with Retry-After) and a cross-site check for
// cookie-authenticated unsafe methods (403). Counters use Config.Stores.RateLimiter when set so
// replicas share budgets; a store failure lets the request through.
func (a *TheAuth) Admission(opts AdmissionOptions) func(http.Handler) http.Handler {
	limits := [3]AdmissionLimit{
		tierStrict:   opts.Limits.Strict.orDefault(30),
		tierMutation: opts.Limits.Mutation.orDefault(120),
		tierRead:     opts.Limits.Read.orDefault(300),
	}
	var (
		once    sync.Once
		limiter kv.RateLimiter
	)
	getLimiter := func() kv.RateLimiter {
		once.Do(func() {
			if a.stores.RateLimiter != nil {
				limiter = a.stores.RateLimiter
				return
			}
			limiter = kv.WindowLimiter{Cache: kv.NewMemory()}
		})
		return limiter
	}
	trusted := append([]string(nil), a.trustedOrigins...)
	if extra, err := httpsec.NormalizeOrigins(opts.TrustedOrigins); err == nil {
		trusted = append(trusted, extra...)
	} else {
		slog.Warn("theauth: Admission ignoring invalid TrustedOrigins", "err", err.Error())
	}
	blocked := a.hooks.Counter(MetricRateLimitBlockedTotal, Labels{AttrRule: "admission"})

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tier := admissionTierOf(r.Method, r.URL.Path)
			if !opts.DisableRateLimit && (opts.Skip == nil || !opts.Skip(r)) {
				key := ""
				if opts.Key != nil {
					key = opts.Key(r)
				}
				if key == "" {
					key = admissionKey(r, ratelimit.Key(ratelimit.ClientIP(r, a.trustedProxies)))
				}
				lim := limits[tier]
				d, err := getLimiter().Allow(r.Context(), "admit:"+tier.String()+":"+key, lim.Max, lim.Window)
				switch {
				case err != nil:
					slog.Warn("theauth: admission store failed, allowing request", "err", err.Error())
				case !d.Allowed:
					blocked.Inc()
					secs := int(math.Ceil(d.RetryAfter.Seconds()))
					if secs < 1 {
						secs = 1
					}
					w.Header().Set("Retry-After", strconv.Itoa(secs))
					a.jsonError(w, r, http.StatusTooManyRequests, CodeAdmissionRateLimited, "Too many requests")
					return
				}
			}
			if !opts.DisableCSRF && !a.admissionSameSite(r, trusted) {
				a.jsonError(w, r, http.StatusForbidden, CodeAdmissionCSRFRejected,
					"Cross-site request rejected for a cookie session")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// admissionSameSite reports whether r may proceed past the cross-site check. Safe methods, bearer
// callers and cookie-less requests are exempt; otherwise Origin (or Referer) must match the request
// origin, BaseURL or a trusted origin.
func (a *TheAuth) admissionSameSite(r *http.Request, trusted []string) bool {
	switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
	case "same-origin", "none":
		return true
	}
	scheme := "http"
	if a.requestIsSecure(r) {
		scheme = "https"
	}
	own := scheme + "://" + r.Host
	all := make([]string, 0, len(trusted)+1)
	all = append(all, trusted...)
	if norm, err := httpsec.NormalizeOrigins([]string{own}); err == nil {
		all = append(all, norm...)
	}
	return httpsec.OriginAllowed(r, a.baseURL, all)
}

const (
	// GitHubActionsIssuerURL is the iss value of GitHub Actions OIDC tokens.
	GitHubActionsIssuerURL = "https://token.actions.githubusercontent.com"
	// GitHubActionsJWKSURL is the jwks_uri from GitHub's OIDC discovery document.
	GitHubActionsJWKSURL = GitHubActionsIssuerURL + "/.well-known/jwks"
)

// ErrGitHubActionsUnrestricted is returned by GitHubActionsIssuer when neither Repository nor
// RepositoryOwner is set.
var ErrGitHubActionsUnrestricted = errors.New("theauth: GitHubActionsIssuer needs Repository or RepositoryOwner: an unrestricted GitHub issuer lets any GitHub repository mint tokens")

// GitHubActionsOptions configures GitHubActionsIssuer.
type GitHubActionsOptions struct {
	Repository      string
	RepositoryOwner string
	Refs            []string
	Environment     string
	Audience        string
	SubjectMapper   SubjectMapper
}

// GitHubActionsIssuer returns a TrustedJWTIssuer for GitHub Actions OIDC tokens, with claim
// matchers built from opts. It returns ErrGitHubActionsUnrestricted unless Repository or
// RepositoryOwner is set, because GitHub signs tokens for every repository with one key. Append
// further matchers such as job_workflow_ref to RequiredClaims.
func GitHubActionsIssuer(opts GitHubActionsOptions) (TrustedJWTIssuer, error) {
	if opts.Repository == "" && opts.RepositoryOwner == "" {
		return TrustedJWTIssuer{}, ErrGitHubActionsUnrestricted
	}
	var req []ClaimMatcher
	if opts.RepositoryOwner != "" {
		if strings.ContainsAny(opts.RepositoryOwner, "*/") {
			return TrustedJWTIssuer{}, fmt.Errorf("theauth: GitHubActionsOptions.RepositoryOwner %q must be a bare owner name: %w", opts.RepositoryOwner, ErrInvalidClaimMatcher)
		}
		req = append(req, ClaimMatcher{Claim: "repository_owner", Equals: opts.RepositoryOwner})
	}
	if opts.Repository != "" {
		owner, name, ok := strings.Cut(opts.Repository, "/")
		if !ok || owner == "" || name == "" || strings.ContainsAny(opts.Repository, "*") || strings.Contains(name, "/") {
			return TrustedJWTIssuer{}, fmt.Errorf("theauth: GitHubActionsOptions.Repository %q must be exactly owner/name: %w", opts.Repository, ErrInvalidClaimMatcher)
		}
		req = append(req, ClaimMatcher{Claim: "repository", Equals: opts.Repository})
	}
	switch len(opts.Refs) {
	case 0:
	case 1:
		if strings.Contains(opts.Refs[0], "*") {
			req = append(req, ClaimMatcher{Claim: "ref", Pattern: opts.Refs[0]})
		} else {
			req = append(req, ClaimMatcher{Claim: "ref", Equals: opts.Refs[0]})
		}
	default:
		for _, r := range opts.Refs {
			if strings.Contains(r, "*") {
				return TrustedJWTIssuer{}, fmt.Errorf("theauth: GitHubActionsOptions.Refs mixes %d entries with a glob; use one glob or exact refs: %w", len(opts.Refs), ErrInvalidClaimMatcher)
			}
		}
		req = append(req, ClaimMatcher{Claim: "ref", OneOf: append([]string(nil), opts.Refs...)})
	}
	if opts.Environment != "" {
		req = append(req, ClaimMatcher{Claim: "environment", Equals: opts.Environment})
	}
	for _, m := range req {
		if err := m.Validate(); err != nil {
			return TrustedJWTIssuer{}, err
		}
	}
	return TrustedJWTIssuer{
		Issuer:            GitHubActionsIssuerURL,
		JWKSURL:           GitHubActionsJWKSURL,
		AllowedAlgorithms: []string{"RS256"},
		SubjectMapper:     opts.SubjectMapper,
		RequiredClaims:    req,
		Audience:          opts.Audience,
	}, nil
}
