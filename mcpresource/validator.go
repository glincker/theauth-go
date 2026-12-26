package mcpresource

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Validator is the request-time gatekeeper for an MCP resource server. Build
// it once with New and reuse it for every request; the underlying JWKS and
// introspection caches are concurrency safe.
type Validator struct {
	resourceURI string

	// issuer is checked only when issuerSet, so an empty configured value fails closed.
	issuer    string
	issuerSet bool

	jwksURI string

	introspectURI    string
	introspectClient string
	introspectSecret string

	cacheTTL time.Duration

	httpClient *http.Client

	clockSkew time.Duration

	// allowMissingTyp tolerates access tokens whose JOSE header has no typ.
	allowMissingTyp bool
	// jwksMaxStale bounds how long cached keys may be served after refresh
	// failures.
	jwksMaxStale time.Duration

	jwks       *jwksCache
	introspect *introspectCache

	// dpop, when non-nil, enables RFC 9449 sender-constrained access
	// token validation. A token carrying cnf.jkt requires an inbound
	// DPoP header matching the claim; absence of cnf.jkt falls back to
	// Bearer-token semantics.
	dpop          *dpopVerifier
	dpopEnabled   bool
	dpopAllowAlgs []string
	dpopMaxAge    time.Duration
	dpopJTIWindow int
	// dpopNonce, when set, makes the verifier require a server nonce.
	dpopNonce       bool
	dpopNonceSecret []byte
	dpopNonceTTL    time.Duration
	dpopReplay      DPoPReplayCache

	// clientCertThumbprint overrides reading r.TLS for RFC 8705 binding.
	clientCertThumbprint func(*http.Request) string

	// revocation, when set, is consulted after offline validation.
	revocation         RevocationChecker
	revocationFailOpen bool

	// opaque, when set, sends tokens that are not JWT shaped to the
	// introspection endpoint instead of rejecting them.
	opaque bool

	startOnce sync.Once
}

// Option configures a Validator built via New.
type Option func(*Validator)

// WithJWKS sets the URL the validator fetches signing keys from. The cache
// refreshes on first request, again on a kid miss, and again at most once per
// WithCacheTTL window thereafter.
func WithJWKS(jwksURI string) Option {
	return func(v *Validator) { v.jwksURI = jwksURI }
}

// WithIssuer requires every access token to name issuer as its iss claim,
// compared exactly (RFC 9068 section 4). Use the issuer identifier from the
// authorization server metadata. A JWT with a missing or different iss is
// refused. An introspected opaque token is refused when the response carries
// a different iss; a response without one is accepted, since RFC 7662 makes
// it optional. An empty issuer is a configuration error and every request is
// refused.
//
// Without this option iss is not checked, which keeps the earlier v2
// behavior. Set it whenever the signing keys may also sign for another issuer.
//
// Experimental: may change in a minor release.
func WithIssuer(issuer string) Option {
	return func(v *Validator) {
		v.issuer = issuer
		v.issuerSet = true
	}
}

// WithIntrospection wires the AS introspection endpoint and the client
// credentials the validator uses to call it. The validator authenticates with
// HTTP Basic per RFC 7662 section 2.1.
func WithIntrospection(introspectURI, clientID, clientSecret string) Option {
	return func(v *Validator) {
		v.introspectURI = introspectURI
		v.introspectClient = clientID
		v.introspectSecret = clientSecret
	}
}

// WithCacheTTL overrides the default 60-second JWKS + introspection cache
// window. Lower values trade extra AS round trips for faster revocation
// propagation; higher values do the opposite. The MCP authorization spec
// caps practical TTLs at a few minutes.
func WithCacheTTL(d time.Duration) Option {
	return func(v *Validator) {
		if d > 0 {
			v.cacheTTL = d
		}
	}
}

// WithHTTPClient injects an http.Client used for JWKS and introspection
// fetches. The default uses http.DefaultClient with a 10 second timeout
// override; pass a configured client when the resource server runs behind a
// proxy or needs custom transport hooks.
func WithHTTPClient(c *http.Client) Option {
	return func(v *Validator) {
		if c != nil {
			v.httpClient = c
		}
	}
}

// WithAllowMissingTyp accepts access tokens whose header omits typ. By
// default the validator requires typ "at+jwt" (RFC 9068). Enable this only
// for an authorization server that cannot set it; a wrong typ is rejected
// either way.
func WithAllowMissingTyp() Option {
	return func(v *Validator) { v.allowMissingTyp = true }
}

// WithJWKSMaxStale bounds how long previously fetched signing keys keep
// being served when the JWKS endpoint is unreachable. Past the bound,
// validation fails closed instead of trusting keys the AS may have
// rotated out. Default 1 hour.
func WithJWKSMaxStale(d time.Duration) Option {
	return func(v *Validator) {
		if d > 0 {
			v.jwksMaxStale = d
		}
	}
}

// WithClockSkew overrides the default 60 second skew tolerance applied to
// exp, nbf, and iat checks.
func WithClockSkew(d time.Duration) Option {
	return func(v *Validator) {
		if d > 0 {
			v.clockSkew = d
		}
	}
}

// WithDPoPVerification enables RFC 9449 sender-constrained access token
// validation. When set, the middleware extracts the inbound DPoP header
// and, for every access token carrying an RFC 7800 cnf.jkt claim,
// REQUIRES the proof key thumbprint to equal cnf.jkt. Tokens without
// cnf.jkt continue to be accepted as plain Bearer tokens; the AS
// chooses per-token whether to constrain.
//
// allowedSignAlgs defaults to ES256, ES384, RS256, PS256, EdDSA. Set
// proofMaxAge to bound clock skew on the proof iat claim (default 60s).
// jtiReplayWindow caps the in-memory replay LRU (default 4096).
func WithDPoPVerification(allowedSignAlgs []string, proofMaxAge time.Duration, jtiReplayWindow int) Option {
	return func(v *Validator) {
		v.dpopEnabled = true
		v.dpopAllowAlgs = append([]string(nil), allowedSignAlgs...)
		v.dpopMaxAge = proofMaxAge
		v.dpopJTIWindow = jtiReplayWindow
	}
}

// WithDPoPNonce makes the resource server require a server issued nonce in
// every DPoP proof (RFC 9449 section 9). A proof without a current nonce is
// answered 401 with error="use_dpop_nonce" and a DPoP-Nonce header, and
// successful responses carry the current nonce so clients can rotate. It has
// no effect unless WithDPoPVerification is also set.
//
// Nonces are stateless (HMAC over a time window), so instances that share
// secret accept each other's nonces. An empty secret generates a random one
// per Validator, which is fine for a single instance. ttl is the window
// length (default 5 minutes); a nonce lives between one and two windows.
func WithDPoPNonce(secret []byte, ttl time.Duration) Option {
	return func(v *Validator) {
		v.dpopNonce = true
		v.dpopNonceSecret = append([]byte(nil), secret...)
		v.dpopNonceTTL = ttl
	}
}

// WithDPoPReplayCache replaces the in-memory proof jti cache, so several
// instances can share one replay window. See DPoPReplayCache.
func WithDPoPReplayCache(c DPoPReplayCache) Option {
	return func(v *Validator) { v.dpopReplay = c }
}

// New constructs a Validator. The resourceURI MUST match the aud claim of
// every accepted token; it is also the URL the AS advertises in its
// /.well-known/oauth-protected-resource document. The configuration is
// validated lazily: a missing JWKS URL surfaces only on the first request.
func New(resourceURI string, opts ...Option) *Validator {
	v := &Validator{
		resourceURI:  resourceURI,
		cacheTTL:     60 * time.Second,
		clockSkew:    60 * time.Second,
		jwksMaxStale: time.Hour,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(v)
	}
	v.jwks = newJWKSCache(v.jwksURI, v.httpClient, v.cacheTTL)
	v.jwks.maxStale = v.jwksMaxStale
	v.introspect = newIntrospectCache(v.introspectURI, v.introspectClient, v.introspectSecret, v.httpClient, v.cacheTTL)
	if v.dpopEnabled {
		v.dpop = newDPoPVerifier(v.dpopAllowAlgs, v.dpopMaxAge, v.clockSkew, v.dpopJTIWindow)
		v.dpop.replay = v.dpopReplay
		if v.dpopNonce {
			v.dpop.nonces = newDPoPNonces(v.dpopNonceSecret, v.dpopNonceTTL)
		}
	}
	return v
}

// ResourceURI returns the resource identifier this validator enforces. Used by
// the protected-resource discovery handler and test fixtures.
func (v *Validator) ResourceURI() string { return v.resourceURI }

// CacheTTL reports the configured cache window for tests and operators.
func (v *Validator) CacheTTL() time.Duration { return v.cacheTTL }

// Principal returns the principal attached to ctx by the middleware. The bool
// is false when no token has been validated on the request path that produced
// ctx (for example when Principal is called from a handler that bypassed the
// middleware).
func (v *Validator) Principal(ctx context.Context) (*Principal, bool) {
	return PrincipalFromContext(ctx)
}

// errInvalidConfig is returned by validate() when the validator is missing
// the JWKS URL or other required wiring.
var errInvalidConfig = errors.New("mcpresource: validator missing JWKS URL")

// validateConfig surfaces wiring errors before the first request lands.
func (v *Validator) validateConfig() error {
	if v.resourceURI == "" {
		return errors.New("mcpresource: resourceURI required")
	}
	if v.issuerSet && v.issuer == "" {
		return errors.New("mcpresource: WithIssuer needs a non-empty issuer")
	}
	// An opaque-only deployment has no JWKS; it needs introspection instead.
	if v.jwksURI == "" && !(v.opaque && v.introspectURI != "") {
		return errInvalidConfig
	}
	return nil
}

// Diagnostic describes a potential misconfiguration or notable condition
// detected in the Validator at startup. It is informational only; the
// Validator does not change runtime behavior based on diagnostics.
type Diagnostic struct {
	// Severity is either "warn" or "info".
	Severity string
	// Code is a short machine-readable identifier for the condition.
	Code string
	// Message is a human-readable description of the condition.
	Message string
}

// Diagnostics returns a slice of Diagnostic values describing potential
// misconfigurations in the Validator. Callers should log these at startup so
// operators can spot configuration issues before tokens start being rejected.
//
// Current rules:
//   - "warn" / "no-verification-source": neither JWKS URI nor introspection
//     URI is configured. Every request is answered 401 invalid_token, which
//     looks identical to a bad-token bug and is almost certainly a
//     misconfiguration.
//   - "warn" / "no-issuer": WithIssuer is not set, so the token iss claim is
//     not checked.
//   - "warn" / "revocation-no-introspection": WithDeviceRevocationIntrospection
//     is set without an introspection URI, so device tokens are refused.
//   - "warn" / "opaque-no-introspection": WithOpaqueTokens is set without an
//     introspection URI, so every opaque token is refused.
//   - "info" / "dual-verification": both JWKS URI and introspection URI are
//     set. JWTs are verified against the JWKS. Introspection is used only
//     for tokens that carry act or delegation_grant_id, for device
//     revocation (WithDeviceRevocationIntrospection) and, with
//     WithOpaqueTokens, for tokens that are not JWT shaped.
func (v *Validator) Diagnostics() []Diagnostic {
	var out []Diagnostic
	hasJWKS := v.jwksURI != ""
	hasIntrospect := v.introspectURI != ""
	if !hasJWKS && !hasIntrospect {
		out = append(out, Diagnostic{
			Severity: "warn",
			Code:     "no-verification-source",
			Message:  "mcpresource: neither JWKS URI nor introspection URI is configured; every request will be answered 401 invalid_token",
		})
	}
	if !v.issuerSet {
		out = append(out, Diagnostic{
			Severity: "warn",
			Code:     "no-issuer",
			Message:  "mcpresource: WithIssuer is not set, so the token iss claim is not checked",
		})
	}
	if _, ok := v.revocation.(deviceIntrospectionChecker); ok && !hasIntrospect {
		out = append(out, Diagnostic{
			Severity: "warn",
			Code:     "revocation-no-introspection",
			Message:  "mcpresource: WithDeviceRevocationIntrospection needs WithIntrospection; device tokens will be refused",
		})
	}
	if hasJWKS && hasIntrospect {
		out = append(out, Diagnostic{
			Severity: "info",
			Code:     "dual-verification",
			Message:  "mcpresource: both JWKS URI and introspection URI are configured; JWTs use JWKS, introspection covers act/delegation_grant_id tokens, device revocation and (with WithOpaqueTokens) opaque tokens",
		})
	}
	if v.opaque && !hasIntrospect {
		out = append(out, Diagnostic{
			Severity: "warn",
			Code:     "opaque-no-introspection",
			Message:  "mcpresource: WithOpaqueTokens needs WithIntrospection; every opaque token will be refused",
		})
	}
	return out
}
