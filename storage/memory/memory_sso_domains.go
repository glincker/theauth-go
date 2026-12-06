package memory

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.SSODomainStorage = (*Store)(nil)

func cloneSSODomain(d theauth.SSODomain) theauth.SSODomain {
	for _, p := range []**time.Time{&d.VerifiedAt, &d.LastCheckedAt} {
		if *p != nil {
			t := **p
			*p = &t
		}
	}
	return d
}

// dropSSODomains mirrors the cascade of the SQL stores. Callers hold s.mu.
func (s *Store) dropSSODomains(connectionID theauth.ULID) {
	for id, d := range s.ssoDomains {
		if d.ConnectionID == connectionID {
			delete(s.ssoDomains, id)
		}
	}
}

// CreateSSODomain implements theauth.SSODomainStorage.
func (s *Store) CreateSSODomain(_ context.Context, d theauth.SSODomain) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.ensureV07().samlConnections[d.ConnectionID]; !ok {
		return storage.ErrNotFound
	}
	for _, have := range s.ssoDomains {
		if have.ConnectionID == d.ConnectionID && have.Domain == d.Domain {
			return theauth.ErrSSODomainExists
		}
		// The SQL stores reject this with their unique index on verified domains.
		if d.VerifiedAt != nil && have.VerifiedAt != nil && have.Domain == d.Domain {
			return theauth.ErrSSODomainTaken
		}
	}
	if s.ssoDomains == nil {
		s.ssoDomains = map[theauth.ULID]theauth.SSODomain{}
	}
	d.RecordName, d.RecordValue = "", ""
	s.ssoDomains[d.ID] = cloneSSODomain(d)
	return nil
}

// SSODomainByID implements theauth.SSODomainStorage.
func (s *Store) SSODomainByID(_ context.Context, id theauth.ULID) (*theauth.SSODomain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.ssoDomains[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	d = cloneSSODomain(d)
	return &d, nil
}

func (s *Store) ssoDomainsWhere(keep func(theauth.SSODomain) bool, order func(a, b theauth.SSODomain) int) []theauth.SSODomain {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []theauth.SSODomain
	for _, d := range s.ssoDomains {
		if keep(d) {
			out = append(out, cloneSSODomain(d))
		}
	}
	slices.SortFunc(out, order)
	return out
}

// SSODomainsByConnection implements theauth.SSODomainStorage.
func (s *Store) SSODomainsByConnection(_ context.Context, connectionID theauth.ULID) ([]theauth.SSODomain, error) {
	return s.ssoDomainsWhere(
		func(d theauth.SSODomain) bool { return d.ConnectionID == connectionID },
		func(a, b theauth.SSODomain) int { return cmp.Compare(a.Domain, b.Domain) },
	), nil
}

// SSODomainsByName implements theauth.SSODomainStorage.
func (s *Store) SSODomainsByName(_ context.Context, domain string) ([]theauth.SSODomain, error) {
	unverified := func(d theauth.SSODomain) int {
		if d.VerifiedAt == nil {
			return 1
		}
		return 0
	}
	return s.ssoDomainsWhere(
		func(d theauth.SSODomain) bool { return d.Domain == domain },
		func(a, b theauth.SSODomain) int {
			return cmp.Or(cmp.Compare(unverified(a), unverified(b)), a.CreatedAt.Compare(b.CreatedAt), a.ID.Compare(b.ID))
		},
	), nil
}

// MarkSSODomainVerified implements theauth.SSODomainStorage.
func (s *Store) MarkSSODomainVerified(_ context.Context, id theauth.ULID, at time.Time) (theauth.SSODomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.ssoDomains[id]
	if !ok {
		return theauth.SSODomain{}, storage.ErrNotFound
	}
	for _, other := range s.ssoDomains {
		if other.ID != id && other.Domain == d.Domain && other.VerifiedAt != nil {
			return theauth.SSODomain{}, theauth.ErrSSODomainTaken
		}
	}
	if d.VerifiedAt == nil {
		d.VerifiedAt = &at
	}
	d.LastCheckedAt, d.FailedChecks = &at, 0
	s.ssoDomains[id] = cloneSSODomain(d)
	return cloneSSODomain(d), nil
}

func ssoDomainDue(d theauth.SSODomain, checkedBefore time.Time) bool {
	return d.VerifiedAt != nil && (d.LastCheckedAt == nil || !d.LastCheckedAt.After(checkedBefore))
}

// SSODomainsDueForRecheck implements theauth.SSODomainStorage.
func (s *Store) SSODomainsDueForRecheck(_ context.Context, checkedBefore time.Time) ([]theauth.SSODomain, error) {
	return s.ssoDomainsWhere(
		func(d theauth.SSODomain) bool { return ssoDomainDue(d, checkedBefore) },
		func(a, b theauth.SSODomain) int { return a.ID.Compare(b.ID) },
	), nil
}

// ClaimSSODomainRecheck implements theauth.SSODomainStorage.
func (s *Store) ClaimSSODomainRecheck(_ context.Context, id theauth.ULID, checkedBefore, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.ssoDomains[id]
	if !ok || !ssoDomainDue(d, checkedBefore) {
		return false, nil
	}
	d.LastCheckedAt = &at
	s.ssoDomains[id] = d
	return true, nil
}

// RecordSSODomainFailure implements theauth.SSODomainStorage.
func (s *Store) RecordSSODomainFailure(_ context.Context, id theauth.ULID, grace int) (theauth.SSODomain, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.ssoDomains[id]
	if !ok {
		return theauth.SSODomain{}, false, storage.ErrNotFound
	}
	if d.VerifiedAt == nil {
		return cloneSSODomain(d), false, nil
	}
	d.FailedChecks++
	lost := d.FailedChecks >= grace
	if lost {
		d.VerifiedAt = nil
	}
	s.ssoDomains[id] = d
	return cloneSSODomain(d), lost, nil
}

// DeleteSSODomain implements theauth.SSODomainStorage.
func (s *Store) DeleteSSODomain(_ context.Context, id theauth.ULID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.ssoDomains[id]; !ok {
		return storage.ErrNotFound
	}
	delete(s.ssoDomains, id)
	return nil
}
