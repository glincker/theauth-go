package theauth

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// SSODomain is one email domain claimed by a SAML connection, with the TXT record that proves it.
type SSODomain = models.SSODomain

// ErrSSODomainExists is returned by SSODomainStorage when the connection already lists the domain.
var ErrSSODomainExists = models.ErrSSODomainExists

// SSODomainStorage is the optional capability behind Config.SSODomains. It is detected by type
// assertion and is not part of Storage. Rows go away with their connection. At most one row per
// domain may be verified, enforced by the database; storagetest.RunSSODomains checks the contract.
type SSODomainStorage interface {
	// CreateSSODomain stores a claim, or returns ErrSSODomainExists for the same connection and domain.
	CreateSSODomain(ctx context.Context, d SSODomain) error
	SSODomainByID(ctx context.Context, id ULID) (*SSODomain, error)
	// SSODomainsByConnection returns the connection's claims ordered by domain.
	SSODomainsByConnection(ctx context.Context, connectionID ULID) ([]SSODomain, error)
	// SSODomainsByName returns every claim on a domain, the verified one first, then oldest first.
	SSODomainsByName(ctx context.Context, domain string) ([]SSODomain, error)
	// MarkSSODomainVerified sets VerifiedAt (keeping an earlier value) and LastCheckedAt and clears
	// FailedChecks. It returns ErrSSODomainTaken when another row holds the verified claim.
	MarkSSODomainVerified(ctx context.Context, id ULID, at time.Time) (SSODomain, error)
	// SSODomainsDueForRecheck returns the verified rows last checked at or before checkedBefore.
	SSODomainsDueForRecheck(ctx context.Context, checkedBefore time.Time) ([]SSODomain, error)
	// ClaimSSODomainRecheck sets LastCheckedAt to at in one conditional write if the row is still due,
	// and reports whether it did.
	ClaimSSODomainRecheck(ctx context.Context, id ULID, checkedBefore, at time.Time) (bool, error)
	// RecordSSODomainFailure atomically adds one failed check to a verified row and clears VerifiedAt
	// when the count reaches grace; the bool reports that this call cleared it. An unverified row is
	// returned unchanged.
	RecordSSODomainFailure(ctx context.Context, id ULID, grace int) (SSODomain, bool, error)
	DeleteSSODomain(ctx context.Context, id ULID) error
}
