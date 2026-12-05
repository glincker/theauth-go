package theauth

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/session"
	"github.com/go-chi/chi/v5"
)

// DataExportConfig turns on user data export: ExportUserData and GET {PathPrefix}/me/export. Nil
// (the default) mounts no route and changes nothing. See docs/data-export.md.
type DataExportConfig struct {
	// RecentAuth is the maximum age of the session's authentication for the route (default 10
	// minutes).
	RecentAuth time.Duration
	// AuditLimit caps the audit events of one export, last recorded kept (default 500).
	AuditLimit int
	// RateLimitPerUser is how many exports one user may download per hour (default 3).
	RateLimitPerUser int
	// Extra adds application data under the "extra" section. An error fails the export. What it
	// returns is sent to the user as is, so leave out secrets and other users' data.
	Extra func(ctx context.Context, userID ULID) (map[string]any, error)
	// Sections limits the export to the named sections (DataExportSection constants). Empty means all.
	Sections []string
}

// DataExportVersion is the value of UserDataExport.Version. It changes when a section changes
// incompatibly.
const DataExportVersion = 1

// Names of the sections of a data export.
const (
	DataExportSectionProfile            = "profile"
	DataExportSectionIdentities         = "identities"
	DataExportSectionSessions           = "sessions"
	DataExportSectionRememberedDevices  = "rememberedDevices"
	DataExportSectionPasskeys           = "passkeys"
	DataExportSectionTOTP               = "totp"
	DataExportSectionTrustedDevices     = "trustedDevices"
	DataExportSectionAPIKeys            = "apiKeys"
	DataExportSectionOrganizations      = "organizations"
	DataExportSectionRoles              = "roles"
	DataExportSectionConnectedApps      = "connectedApps"
	DataExportSectionKnownDevices       = "knownDevices"
	DataExportSectionSigninReports      = "signinReports"
	DataExportSectionPendingEmailChange = "pendingEmailChange"
	DataExportSectionAgents             = "agents"
	DataExportSectionDelegations        = "delegations"
	DataExportSectionAuditLogs          = "auditLogs"
	DataExportSectionExtra              = "extra"
)

// UserDataExport is the data of one user that the export covers, without secrets, hashes or key
// material. It is not every record: SCIM group membership, audit events naming the user only as the
// accountability subject, account state and more are left out (docs/data-export.md, Not included).
type UserDataExport struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generatedAt"`
	// Sections is keyed by the DataExportSection constants. A value is the section's type (see
	// docs/data-export.md) or DataExportUnavailable. Sections of features that are off are absent.
	Sections map[string]any `json:"sections"`
}

// AuditDataExported is the audit action of a successful export.
const AuditDataExported = "user.data_exported"

// ErrDataExportDisabled is returned by ExportUserData when Config.DataExport is nil.
var ErrDataExportDisabled = errors.New("theauth: data export is not enabled")

const (
	defaultDataExportRecentAuth = 10 * time.Minute
	defaultDataExportAuditLimit = 500
	defaultDataExportRateLimit  = 3
	dataExportRateWindow        = time.Hour
	dataExportRateKey           = "data_export:"
)

type dataExportExt struct {
	cfg     DataExportConfig
	limiter *ratelimit.WindowLimiter
	// agents is true when the agent and delegation APIs are configured.
	agents bool
}

// setupDataExport validates Config.DataExport.
func (a *TheAuth) setupDataExport(cfg *Config) error {
	if cfg.DataExport == nil {
		return nil
	}
	c := *cfg.DataExport
	if c.RecentAuth < 0 || c.AuditLimit < 0 || c.RateLimitPerUser < 0 {
		return errors.New("theauth: Config.DataExport durations and limits must not be negative")
	}
	if c.RecentAuth == 0 {
		c.RecentAuth = defaultDataExportRecentAuth
	}
	if c.AuditLimit == 0 {
		c.AuditLimit = defaultDataExportAuditLimit
	}
	if c.RateLimitPerUser == 0 {
		c.RateLimitPerUser = defaultDataExportRateLimit
	}
	c.Sections = slices.Clone(c.Sections)
	for _, name := range c.Sections {
		if name != DataExportSectionProfile && name != DataExportSectionExtra &&
			!slices.ContainsFunc(dataExportSections, func(s dataExportSection) bool { return s.name == name }) {
			return fmt.Errorf("theauth: Config.DataExport.Sections: unknown section %q", name)
		}
	}
	a.dataExport = &dataExportExt{
		cfg:     c,
		limiter: ratelimit.NewWindowLimiter(ratelimit.Window{Requests: c.RateLimitPerUser, Per: dataExportRateWindow}, 0, nil),
		agents:  cfg.AuthorizationServer != nil && cfg.AgentIdentity != nil,
	}
	return nil
}

// ExportUserData builds a UserDataExport and audits AuditDataExported when it succeeds. It does no authorization and no rate
// limiting: callers must make sure the result only reaches that user or someone entitled to it.
// A section whose storage capability is missing is DataExportUnavailable; any storage or Extra
// error fails the whole export. An unknown user is ErrStorageNotFound.
func (a *TheAuth) ExportUserData(ctx context.Context, userID ULID) (UserDataExport, error) {
	out, err := a.collectUserData(ctx, userID)
	if err != nil {
		return UserDataExport{}, err
	}
	a.auditDataExport(ctx, userID, out)
	return out, nil
}

func (a *TheAuth) auditDataExport(ctx context.Context, userID ULID, out UserDataExport) {
	a.EmitAudit(ctx, AuditDataExported, TargetRef{Type: "user", ID: userID.String()}, map[string]any{"sections": len(out.Sections)})
}

// collectUserData is ExportUserData without the audit event, for a caller that can still fail.
func (a *TheAuth) collectUserData(ctx context.Context, userID ULID) (UserDataExport, error) {
	x := a.dataExport
	if x == nil {
		return UserDataExport{}, ErrDataExportDisabled
	}
	u, err := a.storage.UserByID(ctx, userID)
	if err != nil {
		return UserDataExport{}, fmt.Errorf("theauth: data export: user: %w", err)
	}
	wanted := func(name string) bool { return len(x.cfg.Sections) == 0 || slices.Contains(x.cfg.Sections, name) }
	out := UserDataExport{Version: DataExportVersion, GeneratedAt: a.sessionSvc.Now().UTC(), Sections: map[string]any{}}
	if wanted(DataExportSectionProfile) {
		out.Sections[DataExportSectionProfile] = exportProfile(u)
	}
	for _, s := range dataExportSections {
		if !wanted(s.name) {
			continue
		}
		v, err := s.build(a, ctx, userID)
		if err != nil {
			return UserDataExport{}, fmt.Errorf("theauth: data export: %s: %w", s.name, err)
		}
		if v != nil {
			out.Sections[s.name] = v
		}
	}
	if x.cfg.Extra != nil && wanted(DataExportSectionExtra) {
		extra, err := x.cfg.Extra(ctx, userID)
		if err != nil {
			return UserDataExport{}, fmt.Errorf("theauth: data export: extra: %w", err)
		}
		if extra == nil {
			extra = map[string]any{}
		}
		out.Sections[DataExportSectionExtra] = extra
	}
	return out, nil
}

// allowDataExport spends one unit of the user's budget. A shared limiter failure fails open, like
// the other limits.
func (a *TheAuth) allowDataExport(ctx context.Context, userID ULID) (bool, time.Duration) {
	x := a.dataExport
	key := dataExportRateKey + userID.String()
	if lim := a.stores.RateLimiter; lim != nil {
		d, err := lim.Allow(ctx, key, x.cfg.RateLimitPerUser, dataExportRateWindow)
		if err != nil {
			slog.Warn("theauth: rate limiter backend failed, allowing request", "rule", "data_export", "err", err.Error())
			return true, 0
		}
		return d.Allowed, d.RetryAfter
	}
	return x.limiter.Allow(key)
}

// DataExportUnavailable stands in for a section the storage cannot list.
type DataExportUnavailable struct {
	Unavailable bool `json:"unavailable"`
}

var dataExportUnavailable = DataExportUnavailable{Unavailable: true}

// DataExportProfile is the "profile" section.
type DataExportProfile struct {
	ID              ULID       `json:"id"`
	Email           string     `json:"email"`
	EmailVerifiedAt *time.Time `json:"emailVerifiedAt,omitempty"`
	Name            string     `json:"name"`
	AvatarURL       string     `json:"avatarUrl,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
	// The SCIM directory fields.
	ExternalID  string `json:"externalId,omitempty"`
	GivenName   string `json:"givenName,omitempty"`
	FamilyName  string `json:"familyName,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
}

// DataExportIdentities is the "identities" section. Each field is a []DataExportIdentity or a
// DataExportUnavailable.
type DataExportIdentities struct {
	OAuth any `json:"oauth"`
	SAML  any `json:"saml"`
}

// DataExportIdentity is one linked sign-in identity.
type DataExportIdentity struct {
	// Provider is the OAuth provider name, or "saml".
	Provider     string     `json:"provider"`
	Subject      string     `json:"subject"`
	ConnectionID *ULID      `json:"connectionId,omitempty"`
	LinkedAt     time.Time  `json:"linkedAt"`
	LastLoginAt  *time.Time `json:"lastLoginAt,omitempty"`
}

// DataExportSession is one entry of the "sessions" section.
type DataExportSession struct {
	ID                   ULID       `json:"id"`
	DeviceLabel          string     `json:"deviceLabel"`
	UserAgent            string     `json:"userAgent,omitempty"`
	IPPrefix             string     `json:"ipPrefix,omitempty"`
	AuthLevel            string     `json:"authLevel,omitempty"`
	AuthMethods          []string   `json:"authMethods,omitempty"`
	AuthTime             *time.Time `json:"authTime,omitempty"`
	CreatedAt            time.Time  `json:"createdAt"`
	LastSeenAt           *time.Time `json:"lastSeenAt,omitempty"`
	ExpiresAt            time.Time  `json:"expiresAt"`
	ActiveOrganizationID *ULID      `json:"activeOrganizationId,omitempty"`
}

// DataExportRememberedDevice is one entry of the "rememberedDevices" section.
type DataExportRememberedDevice struct {
	ID          ULID       `json:"id"`
	Label       string     `json:"label,omitempty"`
	DeviceLabel string     `json:"deviceLabel"`
	UserAgent   string     `json:"userAgent,omitempty"`
	IPPrefix    string     `json:"ipPrefix,omitempty"`
	Method      string     `json:"method,omitempty"`
	AuthMethods []string   `json:"authMethods,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastUsedAt  time.Time  `json:"lastUsedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	ForgottenAt *time.Time `json:"forgottenAt,omitempty"`
}

// DataExportPasskey is one entry of the "passkeys" section.
type DataExportPasskey struct {
	// CredentialID is unpadded base64url.
	CredentialID   string     `json:"credentialId"`
	Name           string     `json:"name"`
	AAGUID         string     `json:"aaguid,omitempty"`
	BackupEligible *bool      `json:"backupEligible,omitempty"`
	BackupState    *bool      `json:"backupState,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
}

// DataExportTOTP is the "totp" section.
type DataExportTOTP struct {
	Enabled   bool       `json:"enabled"`
	EnabledAt *time.Time `json:"enabledAt,omitempty"`
}

// DataExportAPIKey is the metadata of one API token, an entry of the "apiKeys" section.
type DataExportAPIKey struct {
	ID         ULID       `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind,omitempty"`
	AgentName  string     `json:"agentName,omitempty"`
	AgentID    *ULID      `json:"agentId,omitempty"`
	Abilities  []string   `json:"abilities"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// DataExportOrganization is one membership, an entry of the "organizations" section.
type DataExportOrganization struct {
	ID   ULID   `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	Role string `json:"role"`
	// Roles are the RBAC roles held in the organization, absent without RBACStorage.
	Roles []string `json:"roles,omitempty"`
}

// DataExportRole is one role held outside any organization, an entry of the "roles" section.
type DataExportRole struct {
	ID   ULID   `json:"id"`
	Name string `json:"name"`
}

// DataExportKnownDevice is one entry of the "knownDevices" section.
type DataExportKnownDevice struct {
	FirstSeenAt time.Time `json:"firstSeenAt"`
	LastSeenAt  time.Time `json:"lastSeenAt"`
}

// DataExportSigninReport is one "this was not me" link, an entry of the "signinReports" section.
type DataExportSigninReport struct {
	ID        ULID       `json:"id"`
	UserAgent string     `json:"userAgent,omitempty"`
	IPPrefix  string     `json:"ipPrefix,omitempty"`
	SigninAt  time.Time  `json:"signinAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
}

// DataExportEmailChange is one entry of the "pendingEmailChange" section.
type DataExportEmailChange struct {
	NewEmail    string    `json:"newEmail"`
	RequestedAt time.Time `json:"requestedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// DataExportAgent is one agent the user owns, an entry of the "agents" section.
type DataExportAgent struct {
	ID             ULID       `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description,omitempty"`
	Status         string     `json:"status"`
	ClientID       string     `json:"clientId"`
	Scope          []string   `json:"scope,omitempty"`
	OrganizationID *ULID      `json:"organizationId,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastActiveAt   *time.Time `json:"lastActiveAt,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
}

// DataExportDelegation is one grant the user issued, an entry of the "delegations" section.
type DataExportDelegation struct {
	ID                 ULID       `json:"id"`
	AgentID            ULID       `json:"agentId"`
	OrganizationID     *ULID      `json:"organizationId,omitempty"`
	Scope              []string   `json:"scope"`
	Resource           string     `json:"resource"`
	MaxDurationSeconds int        `json:"maxDurationSeconds"`
	CreatedAt          time.Time  `json:"createdAt"`
	ExpiresAt          *time.Time `json:"expiresAt,omitempty"`
	RevokedAt          *time.Time `json:"revokedAt,omitempty"`
}

// DataExportAuditLog is the "auditLogs" section.
type DataExportAuditLog struct {
	// Events are those the user performed or that target the user, last recorded first.
	Events []DataExportAuditEvent `json:"events"`
	// Truncated is true when older events were left out by DataExportConfig.AuditLimit.
	Truncated bool `json:"truncated"`
}

// DataExportAuditEvent is one audit event without its metadata.
type DataExportAuditEvent struct {
	ID        ULID      `json:"id"`
	Action    string    `json:"action"`
	Event     string    `json:"event,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	// ActorUserID is the user's id, "other" for anyone else, or empty when none was recorded.
	ActorUserID string `json:"actorUserId,omitempty"`
	TargetType  string `json:"targetType,omitempty"`
	// TargetID is "other" for another user.
	TargetID       string `json:"targetId,omitempty"`
	OrganizationID *ULID  `json:"organizationId,omitempty"`
	// IPPrefix and UserAgent are set only on events the user performed with no other accountability actor.
	IPPrefix  string `json:"ipPrefix,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
}

const dataExportOther = "other"

// dataExportTargets lists the target types whose id is safe to export. Others export the type only:
// new types, ids derived from secrets, and app defined ids that may name other users' objects.
var dataExportTargets = []string{
	"agent", "api_token", "delegation_grant", "device", "device_request", "oauth_account", "oauth_client",
	"role", "session", "session_family", "sso_domain", "tool_approval", "trusted_device",
	"webauthn_credential",
}

// dataExportSection builds one section. A nil value leaves it out (its feature is off).
type dataExportSection struct {
	name  string
	build func(a *TheAuth, ctx context.Context, userID ULID) (any, error)
}

// dataExportSections are the sections read from storage; profile and extra are handled apart.
var dataExportSections = []dataExportSection{
	{DataExportSectionIdentities, (*TheAuth).exportIdentities},
	{DataExportSectionSessions, exportFrom(exportSessions)},
	{DataExportSectionRememberedDevices, exportFrom(exportRememberedDevices)},
	{DataExportSectionPasskeys, exportFrom(exportPasskeys)},
	{DataExportSectionTOTP, exportFrom(exportTOTP)},
	{DataExportSectionTrustedDevices, exportFrom(exportTrustedDevices)},
	{DataExportSectionAPIKeys, exportFrom(exportAPIKeys)},
	{DataExportSectionOrganizations, (*TheAuth).exportOrganizations},
	{DataExportSectionRoles, exportFrom(exportRoles)},
	{DataExportSectionConnectedApps, (*TheAuth).exportConnectedApps},
	{DataExportSectionKnownDevices, exportFrom(exportKnownDevices)},
	{DataExportSectionSigninReports, exportFrom(exportSigninReports)},
	{DataExportSectionPendingEmailChange, (*TheAuth).exportEmailChanges},
	{DataExportSectionAgents, (*TheAuth).exportAgents},
	{DataExportSectionDelegations, (*TheAuth).exportDelegations},
	{DataExportSectionAuditLogs, (*TheAuth).exportAudit},
}

// exportFrom builds a section from the raw storage when it has capability S, else reports it
// unavailable. The raw storage is asserted, since the assembled one carries stubs.
func exportFrom[S any](build func(ctx context.Context, store S, userID ULID) (any, error)) func(*TheAuth, context.Context, ULID) (any, error) {
	return func(a *TheAuth, ctx context.Context, userID ULID) (any, error) {
		store, ok := a.storageRaw.(S)
		if !ok {
			return dataExportUnavailable, nil
		}
		return build(ctx, store, userID)
	}
}

// exportList maps rows to their exported view. The result is never nil, so it encodes as [].
func exportList[R, V any](rows []R, err error, view func(R) V) ([]V, error) {
	if err != nil {
		return nil, err
	}
	out := make([]V, 0, len(rows))
	for _, r := range rows {
		out = append(out, view(r))
	}
	return out, nil
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func exportProfile(u *User) DataExportProfile {
	return DataExportProfile{
		ID: u.ID, Email: u.Email, EmailVerifiedAt: u.EmailVerifiedAt, Name: u.Name, AvatarURL: u.AvatarURL,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, ExternalID: u.ExternalID, GivenName: u.GivenName,
		FamilyName: u.FamilyName, DisplayName: u.DisplayName,
	}
}

func (a *TheAuth) exportIdentities(ctx context.Context, userID ULID) (any, error) {
	out := DataExportIdentities{OAuth: dataExportUnavailable, SAML: dataExportUnavailable}
	if store, ok := a.storageRaw.(OAuthAccountStorage); ok {
		rows, err := store.OAuthAccountsByUserID(ctx, userID)
		list, err := exportList(rows, err, func(o OAuthAccount) DataExportIdentity {
			return DataExportIdentity{Provider: o.Provider, Subject: o.ProviderUserID, LinkedAt: o.CreatedAt}
		})
		if err != nil {
			return nil, err
		}
		out.OAuth = list
	}
	if store, ok := a.storageRaw.(SAMLIdentityListStorage); ok {
		rows, err := store.SAMLIdentitiesByUserID(ctx, userID)
		list, err := exportList(rows, err, func(i SAMLIdentity) DataExportIdentity {
			return DataExportIdentity{Provider: "saml", Subject: i.NameID, ConnectionID: &i.ConnectionID, LinkedAt: i.CreatedAt, LastLoginAt: i.LastLoginAt}
		})
		if err != nil {
			return nil, err
		}
		out.SAML = list
	}
	return out, nil
}

func exportSessions(ctx context.Context, store SessionManagementStorage, userID ULID) (any, error) {
	rows, err := store.ListUserSessions(ctx, userID)
	return exportList(rows, err, func(s Session) DataExportSession {
		return DataExportSession{
			ID: s.ID, DeviceLabel: session.DeviceLabel(s.UserAgent), UserAgent: s.UserAgent, IPPrefix: session.IPPrefix(s.IP),
			AuthLevel: s.AuthLevel, AuthMethods: s.AuthMethods, AuthTime: optionalTime(s.AuthTime), CreatedAt: s.CreatedAt,
			LastSeenAt: optionalTime(s.LastSeenAt), ExpiresAt: s.ExpiresAt, ActiveOrganizationID: s.ActiveOrganizationID,
		}
	})
}

func exportRememberedDevices(ctx context.Context, store PersistentSessionStorage, userID ULID) (any, error) {
	rows, err := store.ListUserSessionFamilies(ctx, userID)
	return exportList(rows, err, func(f SessionFamilyRecord) DataExportRememberedDevice {
		return DataExportRememberedDevice{
			ID: f.ID, Label: f.Label, DeviceLabel: session.DeviceLabel(f.UserAgent), UserAgent: f.UserAgent,
			IPPrefix: session.IPPrefix(f.IP), Method: f.Method, AuthMethods: f.AuthMethods, CreatedAt: f.CreatedAt,
			LastUsedAt: f.LastUsedAt, ExpiresAt: f.ExpiresAt, ForgottenAt: f.ForgottenAt,
		}
	})
}

func exportPasskeys(ctx context.Context, store WebAuthnStorage, userID ULID) (any, error) {
	rows, err := store.WebAuthnCredentialsByUserID(ctx, userID)
	return exportList(rows, err, func(c WebAuthnCredential) DataExportPasskey {
		return DataExportPasskey{
			CredentialID: base64.RawURLEncoding.EncodeToString(c.CredentialID), Name: c.Name, AAGUID: formatAAGUID(c.AAGUID),
			BackupEligible: c.BackupEligible, BackupState: c.BackupState, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt,
		}
	})
}

// formatAAGUID renders the 16 bytes in the usual UUID form.
func formatAAGUID(b []byte) string {
	h := hex.EncodeToString(b)
	if len(b) != 16 {
		return h
	}
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func exportTOTP(ctx context.Context, store TOTPStorage, userID ULID) (any, error) {
	s, err := store.TOTPSecretByUserID(ctx, userID)
	if errors.Is(err, ErrStorageNotFound) {
		return DataExportTOTP{}, nil
	}
	if err != nil {
		return nil, err
	}
	return DataExportTOTP{Enabled: s.ConfirmedAt != nil, EnabledAt: s.ConfirmedAt}, nil
}

func exportTrustedDevices(ctx context.Context, store TrustedDeviceStorage, userID ULID) (any, error) {
	rows, err := store.ListTrustedDevices(ctx, userID)
	return exportList(rows, err, func(d TrustedDevice) TrustedDeviceInfo {
		label := d.Label
		if label == "" {
			label = session.DeviceLabel(d.UserAgent)
		}
		return TrustedDeviceInfo{
			ID: d.ID, DeviceLabel: label, IPPrefix: session.IPPrefix(d.IP),
			CreatedAt: d.CreatedAt, LastUsedAt: d.LastUsedAt, ExpiresAt: d.ExpiresAt,
		}
	})
}

func exportAPIKeys(ctx context.Context, store APITokenStorage, userID ULID) (any, error) {
	rows, err := store.APITokensByOwner(ctx, userID)
	rows = slices.DeleteFunc(rows, func(t APIToken) bool { return t.OwnerKind == OwnerKindServiceAccount })
	return exportList(rows, err, func(t APIToken) DataExportAPIKey {
		return DataExportAPIKey{
			ID: t.ID, Name: t.Name, Kind: t.Kind, AgentName: t.AgentName, AgentID: t.AgentID, Abilities: t.Abilities,
			CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt,
		}
	})
}

func (a *TheAuth) exportOrganizations(ctx context.Context, userID ULID) (any, error) {
	store, ok := a.storageRaw.(OrganizationStorage)
	if !ok {
		return dataExportUnavailable, nil
	}
	rbacStore, hasRBAC := a.storageRaw.(RBACStorage)
	orgs, err := store.OrganizationsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]DataExportOrganization, 0, len(orgs))
	for _, o := range orgs {
		role, err := store.OrganizationMemberRole(ctx, o.ID, userID)
		if err != nil {
			return nil, err
		}
		m := DataExportOrganization{ID: o.ID, Name: o.Name, Slug: o.Slug, Role: role}
		if hasRBAC {
			roles, err := rbacStore.RolesForUser(ctx, userID, &o.ID)
			if m.Roles, err = exportList(roles, err, func(r Role) string { return r.Name }); err != nil {
				return nil, err
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func exportRoles(ctx context.Context, store RBACStorage, userID ULID) (any, error) {
	rows, err := store.RolesForUser(ctx, userID, nil)
	return exportList(rows, err, func(r Role) DataExportRole { return DataExportRole{ID: r.ID, Name: r.Name} })
}

func (a *TheAuth) exportConnectedApps(ctx context.Context, userID ULID) (any, error) {
	if a.connected == nil {
		return nil, nil
	}
	list, err := a.ListConnectedApps(ctx, userID)
	if err != nil {
		return nil, err
	}
	return list, nil
}

func exportKnownDevices(ctx context.Context, store KnownDeviceListStorage, userID ULID) (any, error) {
	rows, err := store.ListKnownDevices(ctx, userID)
	return exportList(rows, err, func(d KnownDeviceRecord) DataExportKnownDevice {
		return DataExportKnownDevice{FirstSeenAt: d.FirstSeenAt, LastSeenAt: d.LastSeenAt}
	})
}

func exportSigninReports(ctx context.Context, store KnownDeviceListStorage, userID ULID) (any, error) {
	rows, err := store.ListSigninReports(ctx, userID)
	return exportList(rows, err, func(r SigninReportRecord) DataExportSigninReport {
		return DataExportSigninReport{ID: r.ID, UserAgent: r.UserAgent, IPPrefix: r.IPPrefix, SigninAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, UsedAt: r.UsedAt}
	})
}

func (a *TheAuth) exportEmailChanges(ctx context.Context, userID ULID) (any, error) {
	store, ok := a.storageRaw.(EmailChangeListStorage)
	if !ok {
		return dataExportUnavailable, nil
	}
	rows, err := store.ListPendingEmailChanges(ctx, userID, a.sessionSvc.Now())
	return exportList(rows, err, func(r EmailChangeRecord) DataExportEmailChange {
		return DataExportEmailChange{NewEmail: r.NewEmail, RequestedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	})
}

func (a *TheAuth) exportAgents(ctx context.Context, userID ULID) (any, error) {
	if !a.dataExport.agents {
		return nil, nil
	}
	rows, err := a.ListAgentsByOwner(ctx, AgentOwner{UserID: &userID})
	return exportList(rows, err, func(g Agent) DataExportAgent {
		return DataExportAgent{
			ID: g.ID, Name: g.Name, Description: g.Description, Status: g.Status, ClientID: g.ClientID, Scope: g.Scope,
			OrganizationID: g.OrganizationID, CreatedAt: g.CreatedAt, LastActiveAt: g.LastActiveAt, ExpiresAt: g.ExpiresAt,
		}
	})
}

func (a *TheAuth) exportDelegations(ctx context.Context, userID ULID) (any, error) {
	if !a.dataExport.agents {
		return nil, nil
	}
	rows, err := a.ListDelegationsForUser(ctx, userID)
	return exportList(rows, err, func(g DelegationGrant) DataExportDelegation {
		return DataExportDelegation{
			ID: g.ID, AgentID: g.AgentID, OrganizationID: g.OrganizationID, Scope: g.Scope, Resource: g.Resource,
			MaxDurationSeconds: g.MaxDurationSeconds, CreatedAt: g.CreatedAt, ExpiresAt: g.ExpiresAt, RevokedAt: g.RevokedAt,
		}
	})
}

// exportAudit merges the events the user performed with those that target the user.
func (a *TheAuth) exportAudit(ctx context.Context, userID ULID) (any, error) {
	if _, ok := a.storageRaw.(AuditStorage); !ok {
		return dataExportUnavailable, nil
	}
	limit := a.dataExport.cfg.AuditLimit
	seen := map[ULID]AuditEvent{}
	for _, q := range []AuditQuery{{ActorUserID: &userID}, {TargetType: "user", TargetID: userID.String()}} {
		// One more than the limit from each side tells whether anything was left out.
		for got := 0; got <= limit; {
			q.Limit = min(200, limit+1-got)
			page, next, err := a.QueryAudit(ctx, q)
			if err != nil {
				return nil, err
			}
			for _, e := range page {
				seen[e.ID] = e
			}
			got += len(page)
			if next == "" || len(page) == 0 {
				break
			}
			q.After = next
		}
	}
	rows := make([]AuditEvent, 0, len(seen))
	for _, e := range seen {
		rows = append(rows, e)
	}
	slices.SortFunc(rows, lastRecordedFirst)
	out := DataExportAuditLog{Truncated: len(rows) > limit}
	out.Events, _ = exportList(rows[:min(limit, len(rows))], nil, func(e AuditEvent) DataExportAuditEvent {
		return exportAuditEvent(e, userID)
	})
	return out, nil
}

// lastRecordedFirst is the order the stores page by, so the cut at the limit drops only rows older
// than every kept one. Rows without a write stamp fall back to CreatedAt.
func lastRecordedFirst(x, y AuditEvent) int {
	c := cmp.Compare(y.RecordedAtUs, x.RecordedAtUs)
	if x.RecordedAtUs == 0 && y.RecordedAtUs == 0 {
		c = y.CreatedAt.Compare(x.CreatedAt)
	}
	return cmp.Or(c, y.ID.Compare(x.ID))
}

// exportAuditEvent drops everything that can describe someone else: metadata is free form, and the
// address and user agent belong to whoever acted.
func exportAuditEvent(e AuditEvent, userID ULID) DataExportAuditEvent {
	self := userID.String()
	v := DataExportAuditEvent{
		ID: e.ID, Action: e.Action, Event: e.Event, CreatedAt: e.CreatedAt, TargetType: e.TargetType,
		OrganizationID: e.OrganizationID,
	}
	if e.ActorUserID != nil {
		v.ActorUserID = dataExportOther
		if *e.ActorUserID == userID {
			v.ActorUserID = self
			// With another accountability actor, the request came from that agent or service.
			if e.ActorID == "" || e.ActorID == self {
				v.IPPrefix, v.UserAgent = session.IPPrefix(e.IP), e.UserAgent
			}
		}
	}
	switch {
	case e.TargetID == "":
	case e.TargetType == "user" && e.TargetID == self:
		v.TargetID = self
	case e.TargetType == "user":
		v.TargetID = dataExportOther
	case slices.Contains(dataExportTargets, e.TargetType):
		v.TargetID = e.TargetID
	}
	return v
}

const dataExportPath = "/me/export"

func (a *TheAuth) mountDataExport(r chi.Router) {
	if a.dataExport == nil {
		return
	}
	r.With(a.sessionCallerOnly, a.RateLimitByIP(a.rateLimitPerIP), a.RequireAuth()).Get(dataExportPath, a.handleDataExport)
}

func (a *TheAuth) handleDataExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	// Ahead of the budget: a navigation from another site must not save the file or spend it.
	if !httpsec.DownloadAllowed(r, a.baseURL, a.trustedOrigins) {
		a.jsonError(w, r, http.StatusForbidden, "csrf_origin_rejected", "request origin is not trusted")
		return
	}
	fail := func(err error) {
		slog.Error("theauth: data export failed", "user_id", sess.UserID.String(), "err", err.Error())
		a.jsonError(w, r, http.StatusInternalServerError, "internal", "internal error")
	}
	if _, err := a.recentSession(r.Context(), *sess, a.dataExport.cfg.RecentAuth); err != nil {
		var te *TheAuthError
		switch {
		case errors.Is(err, ErrSessionExpired):
			a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		case errors.As(err, &te) && te.Code == CodeReauthRequired:
			// Same answer as RequireRecentAuth, so clients handle one shape.
			a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+a.pathPrefix+"/step-up", "")
		default:
			fail(err)
		}
		return
	}
	out, err := a.collectUserData(r.Context(), sess.UserID)
	if err != nil {
		fail(err)
		return
	}
	// Encoded before any header is committed, so a bad Extra value is a clean 500.
	body, err := json.Marshal(out)
	if err != nil {
		fail(err)
		return
	}
	// Spent only for a file that can be sent. RateLimitByIP bounds the work of failed and refused tries.
	if allowed, retry := a.allowDataExport(r.Context(), sess.UserID); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(retry.Seconds())))))
		a.jsonError(w, r, http.StatusTooManyRequests, CodeRateLimited, "too many data exports")
		return
	}
	a.auditDataExport(r.Context(), sess.UserID, out)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="theauth-export-`+sess.UserID.String()+`.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}
