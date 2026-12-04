package authzen

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ratelimit"
)

// AuditActionEvaluation is the audit action of every decision made by a mounted
// decision point.
const AuditActionEvaluation = "authzen.evaluation"

// DefaultRateLimitPerIP is the per IP per minute budget of the evaluation
// endpoints when MountConfig.RateLimitPerIP is zero.
const DefaultRateLimitPerIP = 600

// DefaultEntryBudgetPerCaller is the per caller per minute budget of
// evaluation entries when MountConfig.EntryBudgetPerCaller is zero.
const DefaultEntryBudgetPerCaller = 6000

// maxAuditField bounds caller supplied strings stored in an audit event.
const maxAuditField = 256

// Instance is what Mount needs; *theauth.TheAuth implements it.
type Instance interface {
	RateLimitByIP(perMinute int) func(http.Handler) http.Handler
	EmitDecision(ctx context.Context, action string, target theauth.TargetRef, metadata map[string]any) error
	RecordAuthZENMount(rateLimited bool)
}

// Router registers handlers by path; chi.Router and *http.ServeMux implement it.
type Router interface {
	Handle(pattern string, h http.Handler)
}

// MountConfig is Config plus what mounting on an instance adds.
type MountConfig struct {
	Config
	// RateLimitPerIP is the per IP per minute request budget shared by both
	// evaluation endpoints (default DefaultRateLimitPerIP). It counts requests,
	// not batch entries. Negative disables it.
	RateLimitPerIP int
	// EntryBudgetPerCaller is the per minute budget of evaluation entries of one
	// authenticated caller (kind, client id and id; API token callers by kind and owner id), per
	// process (default DefaultEntryBudgetPerCaller).
	// It also bounds the largest batch that can pass. Negative disables it.
	// Doctor reports a mount with both limits off and no Config.RateLimit.
	EntryBudgetPerCaller int
}

// Mount builds a Handler and registers its paths on r. Each decision is audited
// as AuditActionEvaluation before it is released: with Config.Audit.FailClosed
// set, a decision that cannot be queued is not released.
func Mount(r Router, a Instance, cfg MountConfig) (*Handler, error) {
	if r == nil || a == nil {
		return nil, errors.New("authzen: Mount needs a router and an instance")
	}
	inner := cfg.OnDecision
	cfg.OnDecision = func(ctx context.Context, rec DecisionRecord) error {
		if err := audit(ctx, a, rec); err != nil {
			return err
		}
		if inner != nil {
			return inner(ctx, rec)
		}
		return nil
	}
	budget := cfg.EntryBudgetPerCaller
	if budget == 0 {
		budget = DefaultEntryBudgetPerCaller
	}
	rateLimited := budget > 0 || cfg.RateLimit != nil
	if budget > 0 {
		cfg.RateLimit = entryBudget(budget, cfg.RateLimit)
	}
	h, err := New(cfg.Config)
	if err != nil {
		return nil, err
	}
	var evaluate http.Handler = h
	limit := cfg.RateLimitPerIP
	if limit == 0 {
		limit = DefaultRateLimitPerIP
	}
	if limit > 0 {
		limited := a.RateLimitByIP(limit)(h)
		evaluate = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			// A refusal by the limiter never reaches the Handler.
			echoRequestID(w, req)
			limited.ServeHTTP(w, req)
		})
	}
	a.RecordAuthZENMount(limit > 0 || rateLimited)
	if rec, ok := a.(authorizeRecorder); ok && cfg.Authorize == nil {
		rec.RecordAuthZENNoAuthorize()
	}
	r.Handle(h.metadataPath, h)
	r.Handle(h.evaluationPath, evaluate)
	r.Handle(h.evaluationsPath, evaluate)
	return h, nil
}

// authorizeRecorder is the optional Instance method behind the authzen.no_authorize finding.
type authorizeRecorder interface{ RecordAuthZENNoAuthorize() }

// entryBudget charges one unit per entry to the caller, then asks next. The client is part of the
// key because access token callers are named by their user.
func entryBudget(perMinute int, next RateLimitFunc) RateLimitFunc {
	lim := ratelimit.NewWindowLimiter(ratelimit.Window{Requests: perMinute, Per: time.Minute}, 0, nil)
	return func(ctx context.Context, c Caller, entries int) (bool, time.Duration) {
		if ok, retry := lim.AllowN(budgetKey(c), entries); !ok {
			return false, retry
		}
		if next == nil {
			return true, 0
		}
		return next(ctx, c, entries)
	}
}

// audit records who asked what and the answer. Context and properties are left
// out: they are free form and may carry anything.
func audit(ctx context.Context, a Instance, rec DecisionRecord) error {
	req := rec.Request
	resourceID := auditValue(req.Resource.ID)
	md := map[string]any{
		"decision":      rec.Response.Decision,
		"caller_id":     auditValue(rec.Caller.ID),
		"caller_kind":   rec.Caller.Kind,
		"subject_type":  auditValue(req.Subject.Type),
		"subject_id":    auditValue(req.Subject.ID),
		"action":        auditValue(req.Action.Name),
		"resource_type": auditValue(req.Resource.Type),
		"resource_id":   resourceID,
		"error":         rec.Err != nil,
	}
	if rec.Caller.ClientID != "" {
		md["caller_client_id"] = auditValue(rec.Caller.ClientID)
	}
	return a.EmitDecision(ctx, AuditActionEvaluation, theauth.TargetRef{Type: "resource", ID: resourceID}, md)
}

// auditValue hashes anything that looks like an email address and bounds the rest.
func auditValue(s string) string {
	if strings.Contains(s, "@") {
		return theauth.HashEmailForAudit(s)
	}
	if len(s) <= maxAuditField {
		return s
	}
	cut := maxAuditField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// budgetKey names who pays for entries. An API token's ClientID is the token id, which its owner
// can mint at will, so those callers are charged by owner alone.
func budgetKey(c Caller) string {
	client := c.ClientID
	if c.Kind == CallerAPIToken {
		client = ""
	}
	return c.Kind + "\x00" + client + "\x00" + c.ID
}
