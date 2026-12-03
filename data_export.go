package theauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/glincker/theauth-go/v2/internal/ratelimit"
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
