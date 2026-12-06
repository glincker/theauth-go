package theauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/doctor"
	"github.com/glincker/theauth-go/v2/internal/jwt"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/organizations"
	"github.com/glincker/theauth-go/v2/internal/persist"
	"github.com/glincker/theauth-go/v2/internal/rbac"
	internalscim "github.com/glincker/theauth-go/v2/internal/scim"
	"github.com/glincker/theauth-go/v2/internal/ssodomain"
	"github.com/glincker/theauth-go/v2/signals"
	"github.com/go-chi/chi/v5"
	oklogulid "github.com/oklog/ulid/v2"
)

// CreateSCIMToken mints a 256-bit token and returns the plaintext once. Only its sha256 hash is stored.
func (a *TheAuth) CreateSCIMToken(ctx context.Context, orgID ULID, name string) (string, SCIMToken, error) {
	token, rec, err := a.scimSvc.CreateToken(ctx, orgID, name)
	if errors.Is(err, internalscim.ErrSCIMDisabled) {
		return "", SCIMToken{}, errors.New("theauth: SCIM not enabled")
	}
	return token, rec, err
}

// RevokeSCIMToken marks the token revoked. Revoked tokens still resolve by hash, but the middleware
// refuses them.
func (a *TheAuth) RevokeSCIMToken(ctx context.Context, id ULID) error {
	return a.scimSvc.RevokeToken(ctx, id)
}

// ListSCIMTokens returns every token for the org, revoked or not.
func (a *TheAuth) ListSCIMTokens(ctx context.Context, orgID ULID) ([]SCIMToken, error) {
	return a.scimSvc.ListTokens(ctx, orgID)
}

// SCIMAuthResult is returned by AuthenticateSCIMToken. Bundling OrgID and TokenID avoids a second
// storage lookup.
type SCIMAuthResult struct {
	OrgID   ULID
	TokenID ULID
}

// AuthenticateSCIMToken is the entry point of the SCIM bearer middleware, run on every request. It
// resolves the org and token in one storage round trip and touches last_used_at asynchronously.
func (a *TheAuth) AuthenticateSCIMToken(ctx context.Context, presented string) (SCIMAuthResult, error) {
	res, err := a.scimSvc.Authenticate(ctx, presented)
	if err != nil {
		return SCIMAuthResult{}, err
	}
	return SCIMAuthResult{OrgID: res.OrganizationID, TokenID: res.TokenID}, nil
}

// CreateOrganization writes a new org and makes the user its owner. The slug is lowercased and
// validated; storage enforces uniqueness.
func (a *TheAuth) CreateOrganization(ctx context.Context, name, slug string, ownerUserID ULID) (Organization, error) {
	org, err := a.orgsSvc.Create(ctx, name, slug, ownerUserID)
	if errors.Is(err, organizations.ErrOrganizationsDisabled) {
		return Organization{}, errors.New("theauth: organizations not enabled")
	}
	return org, err
}

// OrganizationBySlug looks up an organization by URL-safe slug.
func (a *TheAuth) OrganizationBySlug(ctx context.Context, slug string) (*Organization, error) {
	return a.orgsSvc.BySlug(ctx, slug)
}

// OrganizationByID looks up an organization by ULID.
func (a *TheAuth) OrganizationByID(ctx context.Context, id ULID) (*Organization, error) {
	return a.orgsSvc.ByID(ctx, id)
}

// AddOrganizationMember adds a user to an organization or updates their role ("owner", "admin" or
// "member"). It refuses to demote the last owner (ErrLastOwner).
func (a *TheAuth) AddOrganizationMember(ctx context.Context, orgID, userID ULID, role string) error {
	return a.orgsSvc.AddMember(ctx, orgID, userID, role)
}

// RemoveOrganizationMember removes a user. It refuses to remove the last owner (ErrLastOwner).
func (a *TheAuth) RemoveOrganizationMember(ctx context.Context, orgID, userID ULID) error {
	return a.orgsSvc.RemoveMember(ctx, orgID, userID)
}

// ListOrganizationMembers returns every member of the organization.
func (a *TheAuth) ListOrganizationMembers(ctx context.Context, orgID ULID) ([]OrganizationMember, error) {
	return a.orgsSvc.ListMembers(ctx, orgID)
}

// ListUserOrganizations returns every organization the user belongs to.
func (a *TheAuth) ListUserOrganizations(ctx context.Context, userID ULID) ([]Organization, error) {
	return a.orgsSvc.ListUserOrganizations(ctx, userID)
}

// SetActiveOrganization sets (or with a nil orgID clears) the session's active organization. The
// caller must verify membership first. OnOrgSwitch fires on success in both directions, with an
// empty string when clearing.
func (a *TheAuth) SetActiveOrganization(ctx context.Context, sessionID ULID, orgID *ULID) error {
	if err := a.orgsSvc.SetActive(ctx, sessionID, orgID); err != nil {
		return err
	}
	if sess, serr := a.storage.SessionByID(ctx, sessionID); serr == nil && sess != nil {
		if user, uerr := a.storage.UserByID(ctx, sess.UserID); uerr == nil {
			orgIDStr := ""
			if orgID != nil {
				orgIDStr = orgID.String()
			}
			a.fireOnOrgSwitch(ctx, user, orgIDStr)
		}
	}
	return nil
}

// autoProvisionPersonalOrg creates a personal organization for a freshly created user and makes it
// active. It is a silent no-op unless Tenancy.AutoCreatePersonalOrg and Organizations are enabled.
// Errors are logged, never returned, since the user already exists.
func (a *TheAuth) autoProvisionPersonalOrg(ctx context.Context, user *User, sessionToken string) {
	if a.tenancyCfg == nil || !a.tenancyCfg.AutoCreatePersonalOrg || a.orgsSvc == nil || user == nil {
		return
	}
	name := user.Email
	if a.tenancyCfg.PersonalOrgNameFn != nil {
		name = a.tenancyCfg.PersonalOrgNameFn(user)
	}
	if name == "" {
		name = "Personal"
	}
	slug := "personal-" + strings.ToLower(user.ID.String())
	if a.tenancyCfg.PersonalOrgSlugFn != nil {
		slug = a.tenancyCfg.PersonalOrgSlugFn(user)
	}
	org, err := a.orgsSvc.Create(ctx, name, slug, user.ID)
	if err != nil {
		slog.WarnContext(ctx, "theauth: auto-create personal org failed", "user_id", user.ID.String(), "err", err.Error())
		return
	}
	if sessionToken == "" {
		return
	}
	sess := a.sessionFromToken(ctx, sessionToken)
	if sess == nil {
		return
	}
	orgID := org.ID
	if err := a.orgsSvc.SetActive(ctx, sess.ID, &orgID); err != nil {
		slog.WarnContext(ctx, "theauth: set active personal org failed", "user_id", user.ID.String(), "org_id", org.ID.String(), "err", err.Error())
	}
}

// SeedPermissions ensures every seeded and consumer-extended permission row exists. It is
// idempotent and runs lazily on the first role seeding, so apps may call it eagerly at startup.
func (a *TheAuth) SeedPermissions(ctx context.Context) ([]Permission, error) {
	return a.rbacSvc.SeedPermissions(ctx)
}

// SeedOrganizationRoles creates the default roles for one organization. It is idempotent on
// (organization_id, name) and reconciles existing roles' permissions against the seed.
func (a *TheAuth) SeedOrganizationRoles(ctx context.Context, orgID ULID) error {
	return a.rbacSvc.SeedOrgRoles(ctx, orgID)
}

// PermissionsForUser returns the user's permissions in orgID, sorted. A nil orgID returns
// system-role permissions only.
func (a *TheAuth) PermissionsForUser(ctx context.Context, userID ULID, orgID *ULID) ([]string, error) {
	return a.rbacSvc.PermissionsForUser(ctx, userID, orgID)
}

// HasPermission reports whether the user holds perm in orgID, or is a super_admin (which bypasses
// every check).
func (a *TheAuth) HasPermission(ctx context.Context, userID ULID, orgID *ULID, perm string) (bool, error) {
	return a.rbacSvc.HasPermission(ctx, userID, orgID, perm)
}

// GrantRole assigns roleID to target. The actor must already be allowed to grant; run
// RequirePermission upstream. It is idempotent and emits role.granted.
func (a *TheAuth) GrantRole(ctx context.Context, actor, target, roleID ULID) error {
	return a.rbacSvc.GrantRole(ctx, actor, target, roleID)
}

// RevokeRole removes roleID from target and emits role.revoked.
func (a *TheAuth) RevokeRole(ctx context.Context, actor, target, roleID ULID) error {
	return a.rbacSvc.RevokeRole(ctx, actor, target, roleID)
}

// CreateRole adds a role with the listed permissions. Names are unique per organization and emit
// role.created.
func (a *TheAuth) CreateRole(ctx context.Context, orgID ULID, name, description string, perms []string) (Role, error) {
	return a.rbacSvc.CreateRole(ctx, orgID, name, description, perms)
}

// UpdateRole rewrites a role's name, description and permissions. Emits role.updated.
func (a *TheAuth) UpdateRole(ctx context.Context, roleID ULID, name, description string, perms []string) (Role, error) {
	return a.rbacSvc.UpdateRole(ctx, roleID, name, description, perms)
}

// DeleteRole removes a role. It returns ErrRoleInUse when the role is the sole grantor of
// users:admin in its organization.
func (a *TheAuth) DeleteRole(ctx context.Context, roleID ULID) error {
	return a.rbacSvc.DeleteRole(ctx, roleID)
}

// GrantDelegation persists a delegation grant. Scope must be a subset of the resource's scopes,
// resource must be a known ProtectedResource, and max_duration_seconds must be within
// AgentConfig.MaxDelegationDuration.
func (a *TheAuth) GrantDelegation(ctx context.Context, in GrantDelegationInput) (DelegationGrant, error) {
	return a.delegationSvc.GrantDelegation(ctx, in)
}

// ListDelegationsForUser returns every grant the user issued, including revoked ones.
func (a *TheAuth) ListDelegationsForUser(ctx context.Context, userID ULID) ([]DelegationGrant, error) {
	return a.delegationSvc.ListDelegationsForUser(ctx, userID)
}

// ListDelegationsForAgent returns every grant naming the agent.
func (a *TheAuth) ListDelegationsForAgent(ctx context.Context, agentID ULID) ([]DelegationGrant, error) {
	return a.delegationSvc.ListDelegationsForAgent(ctx, agentID)
}

// RevokeDelegation marks a grant revoked. Tokens minted under it become invalid at the next
// introspection refresh (worst case IntrospectionCacheTTL).
func (a *TheAuth) RevokeDelegation(ctx context.Context, grantID ULID, reason string) error {
	return a.delegationSvc.RevokeDelegation(ctx, grantID, reason)
}

// The seeded permission catalog. Consumers extend it and never shrink it. New fails if a custom
// permission duplicates a seeded name with a different description. The list is intentionally
// finite; wildcards and ABAC are not supported.
const (
	PermissionBillingRead    = models.PermissionBillingRead
	PermissionBillingWrite   = models.PermissionBillingWrite
	PermissionBillingAdmin   = models.PermissionBillingAdmin
	PermissionUsersRead      = models.PermissionUsersRead
	PermissionUsersInvite    = models.PermissionUsersInvite
	PermissionUsersAdmin     = models.PermissionUsersAdmin
	PermissionRolesRead      = models.PermissionRolesRead
	PermissionRolesAdmin     = models.PermissionRolesAdmin
	PermissionAuditRead      = models.PermissionAuditRead
	PermissionSAMLAdmin      = models.PermissionSAMLAdmin
	PermissionSCIMAdmin      = models.PermissionSCIMAdmin
	PermissionSessionsRevoke = models.PermissionSessionsRevoke

	// agents:admin and delegations:admin grant agent and delegation CRUD under /admin/v1 (seeded into
	// owner and admin roles).
	PermissionAgentsAdmin      = models.PermissionAgentsAdmin
	PermissionDelegationsAdmin = models.PermissionDelegationsAdmin

	// PermissionAccountLink and its siblings are user-scoped; admin overrides go through /admin/v1.
	PermissionAccountLink  = models.PermissionAccountLink
	PermissionAccountMerge = models.PermissionAccountMerge
)

// SeededPermissions returns the canonical permission catalog by value, so callers cannot mutate
// library state.
func SeededPermissions() []Permission { return rbac.SeededPermissions() }

// DefaultRoleSeeds returns the three default organization roles seeded into every new organization.
// The reserved names "owner", "admin" and "member" must stay present when Config.RBAC.DefaultRoles
// overrides them.
func DefaultRoleSeeds() []RoleSeed { return rbac.DefaultRoleSeeds() }

func validateRBAC(cfg *RBACConfig) ([]Permission, map[string]Permission, []RoleSeed, error) {
	if cfg == nil {
		return rbac.Validate(nil, nil)
	}
	return rbac.Validate(cfg.Permissions, cfg.DefaultRoles)
}

// SharedSignalsConfig enables the OpenID Shared Signals Framework 1.0 transmitter (CAEP and RISC
// events) and optionally a receiver. See docs/shared-signals.md. Nil adds no routes, goroutines or
// per-event work.
type SharedSignalsConfig struct {
	// Authenticate resolves the calling receiver of the stream management and poll endpoints,
	// typically from an access token. It returns a stable receiver id that owns the streams it
	// creates.
	Authenticate func(r *http.Request) (receiverID string, ok bool)

	// Issuer is the SET issuer (default AuthorizationServer.Issuer). SETs are signed with the AS keys.
	Issuer string
	// BaseURL is the public URL the handler is mounted at, used in the metadata document (default Issuer).
	BaseURL string
	// Store holds streams and the delivery queue. The default is in memory and loses queued events on
	// restart; use the sqlite or postgres SignalsStore in production.
	Store signals.Store

	// EmitFromAudit emits SSF events from the library's own audit actions (session revoke, password
	// change, passkey and TOTP changes, account disable).
	EmitFromAudit bool
	// SubjectFor builds the subject identifier of a local user (default: an iss_sub subject).
	SubjectFor signals.SubjectFunc

	// AllowPrivateNetworks and AllowInsecureHTTP relax push URL validation. Leave both false in production.
	AllowPrivateNetworks bool
	AllowInsecureHTTP    bool
	// MaxAttempts, BackoffBase and BackoffMax tune push retries (defaults 8, 2s and 15m).
	MaxAttempts int
	BackoffBase time.Duration
	BackoffMax  time.Duration

	// Receiver, when non-nil, builds a receiver for incoming SETs.
	Receiver *SharedSignalsReceiverConfig
}

// SharedSignalsReceiverConfig configures the receiver half.
type SharedSignalsReceiverConfig struct {
	Audience     string
	Issuers      map[string]string
	Authenticate func(r *http.Request) bool
	// ResolveUser maps a subject to a local user id for the default revocation handler. Only email
	// subjects are resolved by default.
	ResolveUser func(ctx context.Context, sub signals.Subject) (userID ULID, ok bool, err error)
	Handlers    []signals.Handler
	// DisableDefaultRevocation turns off the default revocation handler.
	DisableDefaultRevocation bool

	AllowPrivateNetworks bool
	AllowInsecureHTTP    bool
}

type sharedSignals struct {
	tx       *signals.Transmitter
	rx       *signals.Receiver
	emit     bool
	subjects signals.SubjectFunc
	cancel   context.CancelFunc
}

// sharedSignalsVia marks received revocations so they are not re-emitted and ping-ponged between peers.
const sharedSignalsVia = "shared_signals"

func (a *TheAuth) setupSharedSignals(cfg *Config) error {
	c := cfg.SharedSignals
	if c == nil {
		return nil
	}
	if a.as == nil || cfg.AuthorizationServer == nil {
		return errors.New("theauth: Config.SharedSignals requires Config.AuthorizationServer (SETs are signed with its keys)")
	}
	if c.Authenticate == nil {
		return errors.New("theauth: Config.SharedSignals.Authenticate is required")
	}
	issuer := c.Issuer
	if issuer == "" {
		issuer = cfg.AuthorizationServer.Issuer
	}
	base := c.BaseURL
	if base == "" {
		base = issuer
	}
	asvc := a.as
	signer := signals.SignerFunc(func(payload map[string]any) (string, error) {
		key, sig, err := asvc.SigningKeyFor(context.Background(), jwt.AlgEdDSA)
		if err != nil {
			return "", fmt.Errorf("shared signals: signing key: %w", err)
		}
		return jwt.SignPayloadWith(payload, signals.TypeSET, key.KID, jwt.AlgEdDSA, sig)
	})
	tx, err := signals.NewTransmitter(signals.TransmitterConfig{
		Issuer: issuer, BaseURL: base, JWKSURI: strings.TrimRight(issuer, "/") + "/oauth/jwks",
		Signer: signer, Store: c.Store, Authenticate: c.Authenticate,
		AllowPrivateNetworks: c.AllowPrivateNetworks, AllowInsecureHTTP: c.AllowInsecureHTTP,
		MaxAttempts: c.MaxAttempts, BackoffBase: c.BackoffBase, BackoffMax: c.BackoffMax,
		Logger: slog.Default(), ExtraEvents: extraSignalEvents(cfg),
	})
	if err != nil {
		return err
	}
	ss := &sharedSignals{tx: tx, emit: c.EmitFromAudit, subjects: c.SubjectFor}
	if ss.subjects == nil {
		ss.subjects = signals.IssSubSubjects(issuer)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ss.cancel = cancel
	go tx.Start(ctx)

	if r := c.Receiver; r != nil {
		handlers := make([]signals.Handler, 0, len(r.Handlers)+1)
		if !r.DisableDefaultRevocation {
			handlers = append(handlers, signals.SessionRevocationHandler(signals.SessionRevocationConfig{
				ResolveUser: func(ctx context.Context, sub signals.Subject) (string, bool, error) {
					id, ok, err := a.resolveSignalUser(ctx, r, sub)
					return id.String(), ok, err
				},
				RevokeSessions: func(ctx context.Context, userID string) error {
					id, err := oklogulid.ParseStrict(userID)
					if err != nil {
						return err
					}
					ferr := a.endFamiliesForUser(ctx, id, persist.ReasonRevoked)
					if err := a.storage.RevokeUserSessions(ctx, id); err != nil {
						return errors.Join(ferr, err)
					}
					a.EmitAudit(ctx, "session.revoked", TargetRef{Type: "user", ID: userID},
						map[string]any{"scope": "all", "via": sharedSignalsVia})
					return ferr
				},
			}))
		}
		handlers = append(handlers, r.Handlers...)
		rx, err := signals.NewReceiver(signals.ReceiverConfig{
			Audience: r.Audience, Issuers: r.Issuers, Authenticate: r.Authenticate, Handlers: handlers,
			AllowPrivateNetworks: r.AllowPrivateNetworks, AllowInsecureHTTP: r.AllowInsecureHTTP,
		})
		if err != nil {
			cancel()
			return err
		}
		ss.rx = rx
	}
	a.signalsSvc = ss
	return nil
}

func extraSignalEvents(cfg *Config) []string {
	if cfg.EmailChange == nil {
		return nil
	}
	return []string{signals.EventIdentifierChanged}
}

func (a *TheAuth) resolveSignalUser(ctx context.Context, r *SharedSignalsReceiverConfig, sub signals.Subject) (ULID, bool, error) {
	if r.ResolveUser != nil {
		return r.ResolveUser(ctx, sub)
	}
	if sub.Format != signals.FormatEmail {
		return ULID{}, false, nil
	}
	u, err := a.storage.UserByEmail(ctx, strings.ToLower(sub.Email))
	if err != nil {
		if errors.Is(err, ErrStorageNotFound) {
			return ULID{}, false, nil
		}
		return ULID{}, false, err
	}
	return u.ID, true, nil
}

// SharedSignalsHandler returns the transmitter routes (/.well-known/ssf-configuration and /ssf/*),
// or nil when unset. Mount it at the issuer origin root.
func (a *TheAuth) SharedSignalsHandler() http.Handler {
	if a.signalsSvc == nil {
		return nil
	}
	return a.signalsSvc.tx.Handler()
}

// SharedSignalsTransmitter returns the transmitter, so host code can emit custom events with Emit.
// Nil when off.
func (a *TheAuth) SharedSignalsTransmitter() *signals.Transmitter {
	if a.signalsSvc == nil {
		return nil
	}
	return a.signalsSvc.tx
}

// SharedSignalsReceiverHandler returns the RFC 8935 push endpoint, or nil when no receiver is configured.
func (a *TheAuth) SharedSignalsReceiverHandler() http.Handler {
	if a.signalsSvc == nil || a.signalsSvc.rx == nil {
		return nil
	}
	return a.signalsSvc.rx
}

// sharedSignalsTap runs from EmitAudit. Emission happens off the request goroutine so a slow store
// never delays sign-out.
func (a *TheAuth) sharedSignalsTap(ctx context.Context, action string, target TargetRef, metadata map[string]any) {
	ss := a.signalsSvc
	if ss == nil || !ss.emit {
		return
	}
	if v, _ := metadata["via"].(string); v == sharedSignalsVia {
		return
	}
	actor := ""
	if u, ok := UserFromContext(ctx); ok && u != nil {
		actor = u.ID.String()
	}
	events := signals.EventsFromAudit(ctx, ss.subjects, action, target.Type, target.ID, metadata, actor, time.Now())
	if len(events) == 0 {
		return
	}
	go func() {
		bg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := ss.tx.Emit(bg, events...); err != nil {
			slog.Warn("theauth: shared signals emit failed", "action", action, "error", err)
		}
	}()
}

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
const CodeSSOConnectionNotFound = ssodomain.CodeConnectionNotFound

// DoctorSSODomainsUnverifiedRouting is the SSO domains doctor finding ID.
const DoctorSSODomainsUnverifiedRouting = doctor.DoctorSSODomainsUnverifiedRouting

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
	f, err := ssodomain.NewFeature(ssodomain.Settings{
		TXTPrefix: c.TXTPrefix, Resolver: c.Resolver, LookupTimeout: c.LookupTimeout, RecheckInterval: c.RecheckInterval,
		GraceFailures: c.GraceFailures, MaxDomainsPerConnection: c.MaxDomainsPerConnection,
		RequireVerified: c.RequireVerified, DiscoveryRateLimitPerIP: c.DiscoveryRateLimitPerIP,
	}, store, cfg.Storage, a, ssoDomainHost{a})
	if err != nil {
		return err
	}
	a.ssoDomains = f
	return nil
}

// assertedEmailVerified reports whether an address asserted by orgID's IdP or SCIM token counts as
// verified. Without Config.SSODomains nothing can be proven.
func (a *TheAuth) assertedEmailVerified(ctx context.Context, orgID ULID, email string) (bool, error) {
	if a.trustAssertedEmails {
		return true, nil
	}
	if a.ssoDomains == nil {
		return false, nil
	}
	return a.ssoDomains.Svc.OrgHoldsEmail(ctx, orgID, email)
}

// ssoDomainHost is the unexported adapter internal/ssodomain reaches the root through.
type ssoDomainHost struct{ a *TheAuth }

func (h ssoDomainHost) RateLimitByIP(n int) func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(n)
}
func (h ssoDomainHost) AdminRateLimit() func(http.Handler) http.Handler {
	return h.a.RateLimitByIP(h.a.rateLimitPerIP)
}
func (h ssoDomainHost) RequireSAMLAdmin() func(http.Handler) http.Handler {
	return h.a.RequirePermission(PermissionSAMLAdmin)
}
func (h ssoDomainHost) SAMLConnectionByID(r *http.Request, id ULID) (*SAMLConnection, error) {
	return h.a.SAMLConnectionByID(r.Context(), id)
}
func (h ssoDomainHost) WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	h.a.jsonError(w, r, status, code, message)
}
func (h ssoDomainHost) LoginURL(id ULID) string {
	return ssodomain.LoginURL(h.a.baseURL, h.a.pathPrefix, id)
}

// AddSSODomain claims an email domain for a SAML connection and returns the TXT record to publish
// (RecordName and RecordValue). Adding it again returns the same token. A new claim beyond
// MaxDomainsPerConnection returns ErrSSODomainLimit. The caller authorizes.
func (a *TheAuth) AddSSODomain(ctx context.Context, connectionID ULID, domain string) (SSODomain, error) {
	if a.ssoDomains == nil {
		return SSODomain{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.Svc.Add(ctx, connectionID, domain)
}

// VerifySSODomain looks up the TXT record and marks the domain verified on an exact value match.
// It returns ErrSSODomainUnproven, ErrSSODomainLookupFailed or ErrSSODomainTaken otherwise. When
// another connection holds the domain, the holder's record is looked up again and a holder that no
// longer publishes it is released.
func (a *TheAuth) VerifySSODomain(ctx context.Context, id ULID) (SSODomain, error) {
	if a.ssoDomains == nil {
		return SSODomain{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.Svc.Verify(ctx, id)
}

// ListSSODomains returns the connection's domains.
func (a *TheAuth) ListSSODomains(ctx context.Context, connectionID ULID) ([]SSODomain, error) {
	if a.ssoDomains == nil {
		return nil, ErrSSODomainsDisabled
	}
	return a.ssoDomains.Svc.List(ctx, connectionID)
}

// RemoveSSODomain deletes a domain claim.
func (a *TheAuth) RemoveSSODomain(ctx context.Context, id ULID) error {
	if a.ssoDomains == nil {
		return ErrSSODomainsDisabled
	}
	return a.ssoDomains.Svc.Remove(ctx, id)
}

// SSOConnectionForEmail is home realm discovery: it returns the SAML connection for the address's
// domain. Only the verified holder routes; unverified claims never do. Subdomains do not match.
func (a *TheAuth) SSOConnectionForEmail(ctx context.Context, email string) (SAMLConnection, bool, error) {
	if a.ssoDomains == nil {
		return SAMLConnection{}, false, ErrSSODomainsDisabled
	}
	// Not normalizeEmail: lowercasing first would fold some non ASCII letters into another domain.
	return a.ssoDomains.Svc.ConnectionForEmail(ctx, email)
}

// RecheckSSODomains looks up the verified domains due under RecheckInterval. A domain whose record is
// definitely missing or wrong GraceFailures checks in a row loses verification; failed lookups do not
// count. Call it on a schedule.
func (a *TheAuth) RecheckSSODomains(ctx context.Context) (SSORecheckResult, error) {
	if a.ssoDomains == nil {
		return SSORecheckResult{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.Svc.Recheck(ctx)
}

// mountSSODiscovery mounts the public home realm discovery route under PathPrefix.
func (a *TheAuth) mountSSODiscovery(r chi.Router) { a.ssoDomains.MountDiscovery(r) }

// mountAdminSSODomains wires the domain routes under the org-scoped admin tree.
func (a *TheAuth) mountAdminSSODomains(r chi.Router) { a.ssoDomains.MountAdmin(r) }
