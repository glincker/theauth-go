// Package dataexport assembles the export of one user's data: which sections run, the audit log
// merge and redaction, the per-user budget and the download route. The sections' value types are
// defined by the root package, which builds them.
package dataexport

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
	"github.com/glincker/theauth-go/v2/internal/session"
	"github.com/glincker/theauth-go/v2/kv"
	"github.com/go-chi/chi/v5"
)

// Version is the value of an export's Version. It changes when a section changes incompatibly.
const Version = 1

// Section names.
const (
	SectionProfile            = "profile"
	SectionIdentities         = "identities"
	SectionSessions           = "sessions"
	SectionRememberedDevices  = "rememberedDevices"
	SectionPasskeys           = "passkeys"
	SectionTOTP               = "totp"
	SectionTrustedDevices     = "trustedDevices"
	SectionAPIKeys            = "apiKeys"
	SectionOrganizations      = "organizations"
	SectionRoles              = "roles"
	SectionConnectedApps      = "connectedApps"
	SectionKnownDevices       = "knownDevices"
	SectionSigninReports      = "signinReports"
	SectionPendingEmailChange = "pendingEmailChange"
	SectionAgents             = "agents"
	SectionDelegations        = "delegations"
	SectionAuditLogs          = "auditLogs"
	SectionExtra              = "extra"
)

// AuditExported is the audit action of a successful export.
const AuditExported = "user.data_exported"

const (
	defaultRecentAuth = 10 * time.Minute
	defaultAuditLimit = 500
	defaultRateLimit  = 3
	rateWindow        = time.Hour
	rateKey           = "data_export:"
	// Path is the download route under PathPrefix.
	Path  = "/me/export"
	other = "other"
)

// Settings is the root DataExportConfig, field for field.
type Settings struct {
	RecentAuth       time.Duration
	AuditLimit       int
	RateLimitPerUser int
	Extra            func(ctx context.Context, userID models.ULID) (map[string]any, error)
	Sections         []string
}

// Section builds one section. A nil value leaves it out (its feature is off).
type Section struct {
	Name  string
	Build func(ctx context.Context, userID models.ULID) (any, error)
}

// Export is the root UserDataExport, field for field and tag for tag.
type Export struct {
	Version     int            `json:"version"`
	GeneratedAt time.Time      `json:"generatedAt"`
	Sections    map[string]any `json:"sections"`
}

// Host is what the feature needs from the root package.
type Host interface {
	audit.Emitter
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	Now() time.Time
	// Profile builds the profile section of u.
	Profile(u *models.User) any
	// SharedLimiter is Config.Stores.RateLimiter, or nil.
	SharedLimiter() kv.RateLimiter
	SessionCallerOnly(next http.Handler) http.Handler
	// IPLimit is the general per-IP budget.
	IPLimit() func(http.Handler) http.Handler
	RequireAuth() func(http.Handler) http.Handler
	SessionFromContext(ctx context.Context) (*models.Session, bool)
	DownloadAllowed(r *http.Request) bool
	RecentSession(ctx context.Context, sess models.Session, maxAge time.Duration) (*models.Session, error)
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
	// RecentAuthRequired writes the RequireRecentAuth answer.
	RecentAuthRequired(w http.ResponseWriter, r *http.Request)
}

// Feature runs data export.
type Feature struct {
	cfg      Settings
	limiter  *ratelimit.WindowLimiter
	host     Host
	sections []Section
}

// New validates s, applies its defaults and keeps the storage sections, run in order.
func New(s Settings, host Host, sections []Section) (*Feature, error) {
	if s.RecentAuth < 0 || s.AuditLimit < 0 || s.RateLimitPerUser < 0 {
		return nil, errors.New("theauth: Config.DataExport durations and limits must not be negative")
	}
	if s.RecentAuth == 0 {
		s.RecentAuth = defaultRecentAuth
	}
	if s.AuditLimit == 0 {
		s.AuditLimit = defaultAuditLimit
	}
	if s.RateLimitPerUser == 0 {
		s.RateLimitPerUser = defaultRateLimit
	}
	s.Sections = slices.Clone(s.Sections)
	for _, name := range s.Sections {
		if name != SectionProfile && name != SectionExtra &&
			!slices.ContainsFunc(sections, func(sec Section) bool { return sec.Name == name }) {
			return nil, fmt.Errorf("theauth: Config.DataExport.Sections: unknown section %q", name)
		}
	}
	return &Feature{
		cfg: s, host: host, sections: sections,
		limiter: ratelimit.NewWindowLimiter(ratelimit.Window{Requests: s.RateLimitPerUser, Per: rateWindow}, 0, nil),
	}, nil
}

// AuditLimit is the configured cap on audit events.
func (f *Feature) AuditLimit() int { return f.cfg.AuditLimit }

// Export builds the export and audits it when it succeeds.
func (f *Feature) Export(ctx context.Context, userID models.ULID) (Export, error) {
	out, err := f.Collect(ctx, userID)
	if err != nil {
		return Export{}, err
	}
	f.audit(ctx, userID, out)
	return out, nil
}

func (f *Feature) audit(ctx context.Context, userID models.ULID, out Export) {
	f.host.EmitAudit(ctx, AuditExported, models.TargetRef{Type: "user", ID: userID.String()}, map[string]any{"sections": len(out.Sections)})
}

// Collect is Export without the audit event, for a caller that can still fail.
func (f *Feature) Collect(ctx context.Context, userID models.ULID) (Export, error) {
	u, err := f.host.UserByID(ctx, userID)
	if err != nil {
		return Export{}, fmt.Errorf("theauth: data export: user: %w", err)
	}
	wanted := func(name string) bool { return len(f.cfg.Sections) == 0 || slices.Contains(f.cfg.Sections, name) }
	out := Export{Version: Version, GeneratedAt: f.host.Now().UTC(), Sections: map[string]any{}}
	if wanted(SectionProfile) {
		out.Sections[SectionProfile] = f.host.Profile(u)
	}
	for _, s := range f.sections {
		if !wanted(s.Name) {
			continue
		}
		v, err := s.Build(ctx, userID)
		if err != nil {
			return Export{}, fmt.Errorf("theauth: data export: %s: %w", s.Name, err)
		}
		if v != nil {
			out.Sections[s.Name] = v
		}
	}
	if f.cfg.Extra != nil && wanted(SectionExtra) {
		extra, err := f.cfg.Extra(ctx, userID)
		if err != nil {
			return Export{}, fmt.Errorf("theauth: data export: extra: %w", err)
		}
		if extra == nil {
			extra = map[string]any{}
		}
		out.Sections[SectionExtra] = extra
	}
	return out, nil
}

// allow spends one unit of the user's budget. A shared limiter failure fails open, like the other
// limits.
func (f *Feature) allow(ctx context.Context, userID models.ULID) (bool, time.Duration) {
	key := rateKey + userID.String()
	if lim := f.host.SharedLimiter(); lim != nil {
		d, err := lim.Allow(ctx, key, f.cfg.RateLimitPerUser, rateWindow)
		if err != nil {
			slog.Warn("theauth: rate limiter backend failed, allowing request", "rule", "data_export", "err", err.Error())
			return true, 0
		}
		return d.Allowed, d.RetryAfter
	}
	return f.limiter.Allow(key)
}

// AuditEvent is the root DataExportAuditEvent, field for field.
type AuditEvent struct {
	ID             models.ULID
	Action         string
	Event          string
	CreatedAt      time.Time
	ActorUserID    string
	TargetType     string
	TargetID       string
	OrganizationID *models.ULID
	IPPrefix       string
	UserAgent      string
}

// exportTargets lists the target types whose id is safe to export. Others export the type only:
// new types, ids derived from secrets, and app defined ids that may name other users' objects.
var exportTargets = []string{
	"agent", "api_token", "delegation_grant", "device", "device_request", "oauth_account", "oauth_client",
	"role", "session", "session_family", "sso_domain", "tool_approval", "trusted_device",
	"webauthn_credential",
}

// AuditEvents merges the events the user performed with those that target the user, last recorded
// first, cut at the limit. truncated reports that older events were left out.
func (f *Feature) AuditEvents(ctx context.Context, userID models.ULID,
	query func(context.Context, models.AuditQuery) ([]models.AuditEvent, string, error)) (events []AuditEvent, truncated bool, err error) {
	limit := f.cfg.AuditLimit
	seen := map[models.ULID]models.AuditEvent{}
	for _, q := range []models.AuditQuery{{ActorUserID: &userID}, {TargetType: "user", TargetID: userID.String()}} {
		// One more than the limit from each side tells whether anything was left out.
		for got := 0; got <= limit; {
			q.Limit = min(200, limit+1-got)
			page, next, err := query(ctx, q)
			if err != nil {
				return nil, false, err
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
	rows := make([]models.AuditEvent, 0, len(seen))
	for _, e := range seen {
		rows = append(rows, e)
	}
	slices.SortFunc(rows, lastRecordedFirst)
	kept := rows[:min(limit, len(rows))]
	events = make([]AuditEvent, 0, len(kept))
	for _, e := range kept {
		events = append(events, redact(e, userID))
	}
	return events, len(rows) > limit, nil
}

// lastRecordedFirst is the order the stores page by, so the cut at the limit drops only rows older
// than every kept one. Rows without a write stamp fall back to CreatedAt.
func lastRecordedFirst(x, y models.AuditEvent) int {
	c := cmp.Compare(y.RecordedAtUs, x.RecordedAtUs)
	if x.RecordedAtUs == 0 && y.RecordedAtUs == 0 {
		c = y.CreatedAt.Compare(x.CreatedAt)
	}
	return cmp.Or(c, y.ID.Compare(x.ID))
}

// redact drops everything that can describe someone else: metadata is free form, and the address
// and user agent belong to whoever acted.
func redact(e models.AuditEvent, userID models.ULID) AuditEvent {
	self := userID.String()
	v := AuditEvent{
		ID: e.ID, Action: e.Action, Event: e.Event, CreatedAt: e.CreatedAt, TargetType: e.TargetType,
		OrganizationID: e.OrganizationID,
	}
	if e.ActorUserID != nil {
		v.ActorUserID = other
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
		v.TargetID = other
	case slices.Contains(exportTargets, e.TargetType):
		v.TargetID = e.TargetID
	}
	return v
}

// Mount wires the download route.
func (f *Feature) Mount(r chi.Router) {
	r.With(f.host.SessionCallerOnly, f.host.IPLimit(), f.host.RequireAuth()).Get(Path, f.handle)
}

func (f *Feature) handle(w http.ResponseWriter, r *http.Request) {
	h := f.host
	w.Header().Set("Cache-Control", "no-store")
	sess, ok := h.SessionFromContext(r.Context())
	if !ok {
		h.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	// Ahead of the budget: a navigation from another site must not save the file or spend it.
	if !h.DownloadAllowed(r) {
		h.WriteError(w, r, http.StatusForbidden, "csrf_origin_rejected", "request origin is not trusted")
		return
	}
	fail := func(err error) {
		slog.Error("theauth: data export failed", "user_id", sess.UserID.String(), "err", err.Error())
		h.WriteError(w, r, http.StatusInternalServerError, "internal", "internal error")
	}
	if _, err := h.RecentSession(r.Context(), *sess, f.cfg.RecentAuth); err != nil {
		var te *models.TheAuthError
		switch {
		case errors.Is(err, models.ErrSessionExpired):
			h.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		case errors.As(err, &te) && te.Code == models.CodeReauthRequired:
			// Same answer as RequireRecentAuth, so clients handle one shape.
			h.RecentAuthRequired(w, r)
		default:
			fail(err)
		}
		return
	}
	out, err := f.Collect(r.Context(), sess.UserID)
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
	// Spent only for a file that can be sent. The IP limit bounds the work of failed and refused tries.
	if allowed, retry := f.allow(r.Context(), sess.UserID); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(retry.Seconds())))))
		h.WriteError(w, r, http.StatusTooManyRequests, models.CodeRateLimited, "too many data exports")
		return
	}
	f.audit(r.Context(), sess.UserID, out)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="theauth-export-`+sess.UserID.String()+`.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}
