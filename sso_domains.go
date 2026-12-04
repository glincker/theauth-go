package theauth

import (
	"context"
	"errors"
	"time"

	"github.com/glincker/theauth-go/v2/internal/doctor"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ssodomain"
)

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
const CodeSSOConnectionNotFound = "sso_connection_not_found"

// DoctorSSODomainsUnverifiedRouting is the SSO domains doctor finding ID.
const DoctorSSODomainsUnverifiedRouting = doctor.DoctorSSODomainsUnverifiedRouting

const (
	defaultSSOLookupTimeout  = 5 * time.Second
	defaultSSOGraceFailures  = 3
	defaultSSODiscoveryLimit = 10
	defaultSSOMaxDomains     = 50
)

type ssoDomainsExt struct {
	cfg SSODomainsConfig
	svc *ssodomain.Service
}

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
	if c.LookupTimeout < 0 || c.RecheckInterval < 0 || c.GraceFailures < 0 || c.DiscoveryRateLimitPerIP < 0 ||
		c.MaxDomainsPerConnection < 0 {
		return errors.New("theauth: Config.SSODomains durations and limits must not be negative")
	}
	prefix, err := ssodomain.NormalizePrefix(c.TXTPrefix)
	if err != nil {
		return err
	}
	c.TXTPrefix = prefix
	if c.Resolver == nil {
		c.Resolver = ssodomain.NetResolver{}
	}
	if c.LookupTimeout == 0 {
		c.LookupTimeout = defaultSSOLookupTimeout
	}
	if c.GraceFailures == 0 {
		c.GraceFailures = defaultSSOGraceFailures
	}
	if c.MaxDomainsPerConnection == 0 {
		c.MaxDomainsPerConnection = defaultSSOMaxDomains
	}
	if c.DiscoveryRateLimitPerIP == 0 {
		c.DiscoveryRateLimitPerIP = defaultSSODiscoveryLimit
	}
	a.ssoDomains = &ssoDomainsExt{cfg: c, svc: ssodomain.New(store, cfg.Storage, a, ssodomain.Config{
		TXTPrefix: c.TXTPrefix, Resolver: c.Resolver, LookupTimeout: c.LookupTimeout,
		RecheckInterval: c.RecheckInterval, GraceFailures: c.GraceFailures, MaxDomains: c.MaxDomainsPerConnection,
	})}
	return nil
}

// AddSSODomain claims an email domain for a SAML connection and returns the TXT record to publish
// (RecordName and RecordValue). Adding it again returns the same token. A new claim beyond
// MaxDomainsPerConnection returns ErrSSODomainLimit. The caller authorizes.
func (a *TheAuth) AddSSODomain(ctx context.Context, connectionID ULID, domain string) (SSODomain, error) {
	if a.ssoDomains == nil {
		return SSODomain{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Add(ctx, connectionID, domain)
}

// VerifySSODomain looks up the TXT record and marks the domain verified on an exact value match.
// It returns ErrSSODomainUnproven, ErrSSODomainLookupFailed or ErrSSODomainTaken otherwise. When
// another connection holds the domain, the holder's record is looked up again and a holder that no
// longer publishes it is released.
func (a *TheAuth) VerifySSODomain(ctx context.Context, id ULID) (SSODomain, error) {
	if a.ssoDomains == nil {
		return SSODomain{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Verify(ctx, id)
}

// ListSSODomains returns the connection's domains.
func (a *TheAuth) ListSSODomains(ctx context.Context, connectionID ULID) ([]SSODomain, error) {
	if a.ssoDomains == nil {
		return nil, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.List(ctx, connectionID)
}

// RemoveSSODomain deletes a domain claim.
func (a *TheAuth) RemoveSSODomain(ctx context.Context, id ULID) error {
	if a.ssoDomains == nil {
		return ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Remove(ctx, id)
}

// SSOConnectionForEmail is home realm discovery: it returns the SAML connection for the address's
// domain. Only the verified holder routes; unverified claims never do. Subdomains do not match.
func (a *TheAuth) SSOConnectionForEmail(ctx context.Context, email string) (SAMLConnection, bool, error) {
	if a.ssoDomains == nil {
		return SAMLConnection{}, false, ErrSSODomainsDisabled
	}
	// Not normalizeEmail: lowercasing first would fold some non ASCII letters into another domain.
	return a.ssoDomains.svc.ConnectionForEmail(ctx, email)
}

// RecheckSSODomains looks up the verified domains due under RecheckInterval. A domain whose record is
// definitely missing or wrong GraceFailures checks in a row loses verification; failed lookups do not
// count. Call it on a schedule.
func (a *TheAuth) RecheckSSODomains(ctx context.Context) (SSORecheckResult, error) {
	if a.ssoDomains == nil {
		return SSORecheckResult{}, ErrSSODomainsDisabled
	}
	return a.ssoDomains.svc.Recheck(ctx)
}
