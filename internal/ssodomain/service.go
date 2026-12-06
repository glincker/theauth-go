package ssodomain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

// valuePrefix marks the TXT value, so it is recognisable next to other records on the same name.
const valuePrefix = "theauth-domain-verification="

// Errors of the service. The root package re-exports them.
var (
	ErrNotFound     = errors.New("theauth: sso domain not found")
	ErrUnproven     = errors.New("theauth: domain ownership record is missing or does not match")
	ErrLookupFailed = errors.New("theauth: domain ownership lookup failed")
	ErrLimit        = errors.New("theauth: connection holds the maximum number of domains")
)

// Audit actions.
const (
	ActionAdded              = "sso.domain_added"
	ActionVerified           = "sso.domain_verified"
	ActionVerificationFailed = "sso.domain_verification_failed"
	ActionRemoved            = "sso.domain_removed"
	ActionUnverified         = "sso.domain_unverified"
)

// Failure reasons recorded with ActionVerificationFailed.
const (
	reasonNoRecord     = "record_not_found"
	reasonMismatch     = "value_mismatch"
	reasonLookupFailed = "lookup_failed"
	reasonTaken        = "domain_taken"
)

// Resolver looks up TXT records. LookupTXT must honor the context deadline.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// NetResolver is the default Resolver. It queries the name as fully qualified, so a resolver search
// list can never answer for it.
type NetResolver struct{ R *net.Resolver }

// LookupTXT implements Resolver.
func (n NetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r := n.R
	if r == nil {
		r = net.DefaultResolver
	}
	return r.LookupTXT(ctx, name+".")
}

// Store is the persistence this package needs. The root SSODomainStorage documents the contract.
type Store interface {
	CreateSSODomain(ctx context.Context, d models.SSODomain) error
	SSODomainByID(ctx context.Context, id models.ULID) (*models.SSODomain, error)
	SSODomainsByConnection(ctx context.Context, connectionID models.ULID) ([]models.SSODomain, error)
	SSODomainsByName(ctx context.Context, domain string) ([]models.SSODomain, error)
	MarkSSODomainVerified(ctx context.Context, id models.ULID, at time.Time) (models.SSODomain, error)
	SSODomainsDueForRecheck(ctx context.Context, checkedBefore time.Time) ([]models.SSODomain, error)
	ClaimSSODomainRecheck(ctx context.Context, id models.ULID, checkedBefore, at time.Time) (bool, error)
	RecordSSODomainFailure(ctx context.Context, id models.ULID, grace int) (models.SSODomain, bool, error)
	DeleteSSODomain(ctx context.Context, id models.ULID) error
}

// Connections reads SAML connections.
type Connections interface {
	SAMLConnectionByID(ctx context.Context, id models.ULID) (*models.SAMLConnection, error)
}

// Config has every default applied by the caller.
type Config struct {
	TXTPrefix       string
	Resolver        Resolver
	LookupTimeout   time.Duration
	RecheckInterval time.Duration
	GraceFailures   int
	MaxDomains      int
}

// RecheckResult counts one recheck pass.
type RecheckResult struct {
	// Checked is Passed plus Failed plus LookupFailed.
	Checked int
	Passed  int
	Failed  int
	// LookupFailed counts lookups with no usable answer. They never count toward the grace.
	LookupFailed int
	// Unverified counts the failures that used up the grace and removed verification.
	Unverified int
}

// Service runs the domain operations.
type Service struct {
	store Store
	conns Connections
	audit audit.Emitter
	cfg   Config
}

// New constructs a Service.
func New(store Store, conns Connections, em audit.Emitter, cfg Config) *Service {
	return &Service{store: store, conns: conns, audit: em, cfg: cfg}
}

func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) decorate(d models.SSODomain) models.SSODomain {
	d.RecordName = s.cfg.TXTPrefix + "." + d.Domain
	d.RecordValue = valuePrefix + d.Token
	return d
}

// emit records an event under the connection's organization, keeping the request metadata.
func (s *Service) emit(ctx context.Context, action string, d models.SSODomain, extra map[string]any) {
	md, _ := audit.MetadataFromContext(ctx)
	if c, err := s.conns.SAMLConnectionByID(ctx, d.ConnectionID); err == nil {
		org := c.OrganizationID
		md.OrganizationID = &org
	}
	meta := map[string]any{"connection_id": d.ConnectionID.String(), "domain": d.Domain}
	for k, v := range extra {
		meta[k] = v
	}
	s.audit.EmitAudit(audit.WithAuditMetadata(ctx, md), action, models.TargetRef{Type: "sso_domain", ID: d.ID.String()}, meta)
}

func (s *Service) byID(ctx context.Context, id models.ULID) (models.SSODomain, error) {
	d, err := s.store.SSODomainByID(ctx, id)
	if errors.Is(err, models.ErrStorageNotFound) {
		return models.SSODomain{}, ErrNotFound
	}
	if err != nil {
		return models.SSODomain{}, fmt.Errorf("theauth: sso domain: %w", err)
	}
	return *d, nil
}

// Get returns one domain.
func (s *Service) Get(ctx context.Context, id models.ULID) (models.SSODomain, error) {
	d, err := s.byID(ctx, id)
	if err != nil {
		return models.SSODomain{}, err
	}
	return s.decorate(d), nil
}

// Add claims a domain for a connection. Adding it again returns the existing claim and its token.
// A new claim beyond MaxDomains returns ErrLimit.
func (s *Service) Add(ctx context.Context, connectionID models.ULID, domain string) (models.SSODomain, error) {
	name, err := NormalizeDomain(domain)
	if err != nil || len(s.cfg.TXTPrefix)+1+len(name) > maxNameLen {
		return models.SSODomain{}, ErrInvalidDomain
	}
	if _, err := s.conns.SAMLConnectionByID(ctx, connectionID); err != nil {
		return models.SSODomain{}, fmt.Errorf("theauth: sso domain: connection: %w", err)
	}
	have, count, err := s.claimOf(ctx, connectionID, name)
	if err != nil || have != nil {
		return deref(have), err
	}
	if count >= s.cfg.MaxDomains {
		return models.SSODomain{}, ErrLimit
	}
	token, err := crypto.NewToken()
	if err != nil {
		return models.SSODomain{}, fmt.Errorf("theauth: sso domain: token: %w", err)
	}
	d := models.SSODomain{ID: ulid.New(), ConnectionID: connectionID, Domain: name, Token: token, CreatedAt: now()}
	err = s.store.CreateSSODomain(ctx, d)
	if errors.Is(err, models.ErrSSODomainExists) {
		if have, _, lerr := s.claimOf(ctx, connectionID, name); lerr != nil || have != nil {
			return deref(have), lerr
		}
	}
	if err != nil {
		return models.SSODomain{}, fmt.Errorf("theauth: sso domain: add: %w", err)
	}
	if err := s.enforceCap(ctx, d); err != nil {
		return models.SSODomain{}, err
	}
	s.emit(ctx, ActionAdded, d, nil)
	return s.decorate(d), nil
}

// claimOf returns the connection's claim on name, if any, and how many claims it holds.
func (s *Service) claimOf(ctx context.Context, connectionID models.ULID, name string) (*models.SSODomain, int, error) {
	list, err := s.store.SSODomainsByConnection(ctx, connectionID)
	if err != nil {
		return nil, 0, fmt.Errorf("theauth: sso domain: %w", err)
	}
	for _, d := range list {
		if d.Domain == name {
			got := s.decorate(d)
			return &got, len(list), nil
		}
	}
	return nil, len(list), nil
}

func deref(d *models.SSODomain) models.SSODomain {
	if d == nil {
		return models.SSODomain{}
	}
	return *d
}

// enforceCap counts again after the insert and withdraws the new claim when concurrent adds went
// over, so the cap holds without a lock in the store.
func (s *Service) enforceCap(ctx context.Context, d models.SSODomain) error {
	ctx = context.WithoutCancel(ctx)
	_, count, err := s.claimOf(ctx, d.ConnectionID, d.Domain)
	if err == nil && count <= s.cfg.MaxDomains {
		return nil
	}
	if derr := s.store.DeleteSSODomain(ctx, d.ID); derr != nil && !errors.Is(derr, models.ErrStorageNotFound) {
		return fmt.Errorf("theauth: sso domain: add: withdraw: %w", derr)
	}
	if err != nil {
		return err
	}
	return ErrLimit
}

// prove looks the record up and compares values exactly. It returns the failure reason with the error.
func (s *Service) prove(ctx context.Context, d models.SSODomain) (string, error) {
	d = s.decorate(d)
	lctx, cancel := context.WithTimeout(ctx, s.cfg.LookupTimeout)
	defer cancel()
	values, err := s.cfg.Resolver.LookupTXT(lctx, d.RecordName)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return reasonNoRecord, ErrUnproven
		}
		return reasonLookupFailed, errors.Join(ErrLookupFailed, err)
	}
	if !slices.Contains(values, d.RecordValue) {
		return reasonMismatch, ErrUnproven
	}
	return "", nil
}

// Verify proves ownership and marks the domain verified. A failure changes nothing.
func (s *Service) Verify(ctx context.Context, id models.ULID) (models.SSODomain, error) {
	d, err := s.byID(ctx, id)
	if err != nil {
		return models.SSODomain{}, err
	}
	if reason, err := s.prove(ctx, d); err != nil {
		s.emit(ctx, ActionVerificationFailed, d, map[string]any{"reason": reason})
		return models.SSODomain{}, err
	}
	got, err := s.store.MarkSSODomainVerified(ctx, id, now())
	if errors.Is(err, models.ErrSSODomainTaken) {
		released, rerr := s.releaseLapsedHolder(ctx, d)
		if rerr != nil {
			return models.SSODomain{}, fmt.Errorf("theauth: sso domain: verify: %w", rerr)
		}
		if released {
			got, err = s.store.MarkSSODomainVerified(ctx, id, now())
		}
	}
	switch {
	case errors.Is(err, models.ErrSSODomainTaken):
		s.emit(ctx, ActionVerificationFailed, d, map[string]any{"reason": reasonTaken})
		return models.SSODomain{}, models.ErrSSODomainTaken
	case errors.Is(err, models.ErrStorageNotFound):
		return models.SSODomain{}, ErrNotFound
	case err != nil:
		return models.SSODomain{}, fmt.Errorf("theauth: sso domain: verify: %w", err)
	}
	s.emit(ctx, ActionVerified, got, nil)
	return s.decorate(got), nil
}

// releaseLapsedHolder looks the holder's record up again and removes its verification only when DNS
// definitely no longer proves it, so a lapsed owner cannot block the next one forever.
func (s *Service) releaseLapsedHolder(ctx context.Context, claimant models.SSODomain) (bool, error) {
	claims, err := s.store.SSODomainsByName(ctx, claimant.Domain)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(claims, func(d models.SSODomain) bool { return d.VerifiedAt != nil && d.ID != claimant.ID })
	if i < 0 {
		return false, nil
	}
	reason, perr := s.prove(ctx, claims[i])
	if !errors.Is(perr, ErrUnproven) || ctx.Err() != nil {
		return false, nil
	}
	// A grace of one clears the verification with this single failure.
	got, lost, err := s.store.RecordSSODomainFailure(ctx, claims[i].ID, 1)
	if errors.Is(err, models.ErrStorageNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if lost {
		s.emit(ctx, ActionUnverified, got, map[string]any{"reason": reason, "takeover": true})
	}
	return true, nil
}

// List returns the connection's domains, ordered by name.
func (s *Service) List(ctx context.Context, connectionID models.ULID) ([]models.SSODomain, error) {
	list, err := s.store.SSODomainsByConnection(ctx, connectionID)
	if err != nil {
		return nil, fmt.Errorf("theauth: sso domain: list: %w", err)
	}
	out := make([]models.SSODomain, 0, len(list))
	for _, d := range list {
		out = append(out, s.decorate(d))
	}
	return out, nil
}

// Remove deletes a claim, releasing the domain if it was verified.
func (s *Service) Remove(ctx context.Context, id models.ULID) error {
	d, err := s.byID(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteSSODomain(ctx, id); err != nil {
		if errors.Is(err, models.ErrStorageNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("theauth: sso domain: remove: %w", err)
	}
	s.emit(ctx, ActionRemoved, d, nil)
	return nil
}

// ConnectionForEmail picks the connection holding the verified claim on the address's domain.
// Unverified claims never route, since any connection admin can make one.
func (s *Service) ConnectionForEmail(ctx context.Context, email string) (models.SAMLConnection, bool, error) {
	domain, ok := EmailDomain(email)
	if !ok {
		return models.SAMLConnection{}, false, nil
	}
	claims, err := s.store.SSODomainsByName(ctx, domain)
	if err != nil {
		return models.SAMLConnection{}, false, fmt.Errorf("theauth: sso discovery: %w", err)
	}
	for _, d := range claims {
		if d.VerifiedAt == nil {
			continue
		}
		// The holder decides: a holder whose connection is gone routes nowhere.
		c, err := s.conns.SAMLConnectionByID(ctx, d.ConnectionID)
		if errors.Is(err, models.ErrStorageNotFound) {
			break
		}
		if err != nil {
			return models.SAMLConnection{}, false, fmt.Errorf("theauth: sso discovery: %w", err)
		}
		return *c, true, nil
	}
	return models.SAMLConnection{}, false, nil
}

// RequireVerifiedEmail returns ErrSSODomainUnverified unless the connection holds the verified claim
// on the address's domain.
func (s *Service) RequireVerifiedEmail(ctx context.Context, connectionID models.ULID, email string) error {
	domain, ok := EmailDomain(email)
	if !ok {
		return models.ErrSSODomainUnverified
	}
	claims, err := s.store.SSODomainsByName(ctx, domain)
	if err != nil {
		return fmt.Errorf("theauth: sso domain: sign-in check: %w", err)
	}
	for _, d := range claims {
		if d.VerifiedAt != nil && d.ConnectionID == connectionID {
			return nil
		}
	}
	return models.ErrSSODomainUnverified
}

// OrgHoldsEmail reports whether a connection of orgID holds the verified claim on the address's
// domain.
func (s *Service) OrgHoldsEmail(ctx context.Context, orgID models.ULID, email string) (bool, error) {
	domain, ok := EmailDomain(email)
	if !ok {
		return false, nil
	}
	claims, err := s.store.SSODomainsByName(ctx, domain)
	if err != nil {
		return false, fmt.Errorf("theauth: sso domain: ownership check: %w", err)
	}
	for _, d := range claims {
		if d.VerifiedAt == nil {
			continue
		}
		c, err := s.conns.SAMLConnectionByID(ctx, d.ConnectionID)
		if errors.Is(err, models.ErrStorageNotFound) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("theauth: sso domain: ownership check: %w", err)
		}
		if c.OrganizationID == orgID {
			return true, nil
		}
	}
	return false, nil
}

// Recheck looks up every verified domain not checked within RecheckInterval. Each is claimed first,
// so instances sharing a store count one failure per interval.
func (s *Service) Recheck(ctx context.Context) (RecheckResult, error) {
	var res RecheckResult
	if s.cfg.RecheckInterval <= 0 {
		return res, nil
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	before := now().Add(-s.cfg.RecheckInterval)
	due, err := s.store.SSODomainsDueForRecheck(ctx, before)
	if err != nil {
		return res, fmt.Errorf("theauth: sso domain recheck: %w", err)
	}
	var errs []error
	for _, d := range due {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		claimed, err := s.store.ClaimSSODomainRecheck(ctx, d.ID, before, now())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !claimed {
			continue
		}
		reason, perr := s.prove(ctx, d)
		// A caller that gave up says nothing about the domain.
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if perr == nil {
			if _, err := s.store.MarkSSODomainVerified(ctx, d.ID, now()); err != nil {
				errs = appendUnlessRemoved(errs, err)
				continue
			}
			res.Checked, res.Passed = res.Checked+1, res.Passed+1
			continue
		}
		// A resolver outage says nothing about the domain, so only a definite answer uses up grace.
		if errors.Is(perr, ErrLookupFailed) {
			res.Checked, res.LookupFailed = res.Checked+1, res.LookupFailed+1
			s.emit(ctx, ActionVerificationFailed, d, map[string]any{"reason": reason, "recheck": true, "failed_checks": d.FailedChecks})
			continue
		}
		got, lost, err := s.store.RecordSSODomainFailure(ctx, d.ID, s.cfg.GraceFailures)
		if err != nil {
			errs = appendUnlessRemoved(errs, err)
			continue
		}
		res.Checked, res.Failed = res.Checked+1, res.Failed+1
		extra := map[string]any{"reason": reason, "recheck": true, "failed_checks": got.FailedChecks}
		s.emit(ctx, ActionVerificationFailed, got, extra)
		if lost {
			res.Unverified++
			s.emit(ctx, ActionUnverified, got, extra)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return res, fmt.Errorf("theauth: sso domain recheck: %w", err)
	}
	return res, nil
}

// appendUnlessRemoved ignores a claim deleted while it was being checked.
func appendUnlessRemoved(errs []error, err error) []error {
	if errors.Is(err, models.ErrStorageNotFound) {
		return errs
	}
	return append(errs, err)
}
