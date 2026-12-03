package models

import (
	"encoding/json"
	"time"
)

// v2.0 (phase 1 + 2) model additions: OAuth 2.1 Authorization Server primitives.
// Agents, agent credentials, and delegation grants are deferred to phase 3 + 4
// and intentionally absent from this file. The owner_agent_id column on
// oauth_clients exists in migration 0011 to keep the table forward compatible,
// but is not populated by any v2.0 code path until phase 3 lands.

// ClientOwner identifies who owns an OAuth client registration. Exactly one
// pointer field is non-nil. AgentID is reserved for phase 3; phase 1 + 2
// clients are always owned by a user, an organization, or are anonymous DCR
// registrations (Owner is the zero value and AnonymousRegistered is true on
// the OAuthClient row).
type ClientOwner struct {
	UserID         *ULID
	OrganizationID *ULID
	AgentID        *ULID
}

// OAuthClient is one registration row backing the OAuth 2.1 authorization
// server. Persisted by RFC 7591 dynamic client registration (POST /oauth/register)
// and by future admin/account flows. Fields mirror RFC 7591 client metadata.
type OAuthClient struct {
	ID                      ULID     `json:"-"`
	ClientID                string   `json:"client_id"`
	ClientSecretHash        []byte   `json:"-"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ApplicationType         string   `json:"application_type"`
	Contacts                []string `json:"contacts,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	TosURI                  string   `json:"tos_uri,omitempty"`
	JwksURI                 string   `json:"jwks_uri,omitempty"`
	Jwks                    []byte   `json:"jwks,omitempty"`
	SoftwareID              string   `json:"software_id,omitempty"`
	SoftwareVersion         string   `json:"software_version,omitempty"`
	// AccessTokenFormat selects how access tokens issued to this client are
	// encoded: AccessTokenFormatJWT (RFC 9068, default) or
	// AccessTokenFormatOpaque (random reference token, introspection only).
	// Empty inherits the server default.
	AccessTokenFormat string `json:"access_token_format,omitempty"`
	// AccessTokenSignedResponseAlg is the JWS alg used to sign this client's
	// JWT access tokens (EdDSA, ES256 or RS256). Empty inherits the server
	// default. Ignored for opaque tokens.
	AccessTokenSignedResponseAlg string `json:"access_token_signed_response_alg,omitempty"`
	// AuthorizationDetailsTypes lists the RFC 9396 authorization_details
	// types the client may request. Empty allows every type the server
	// supports.
	AuthorizationDetailsTypes []string `json:"authorization_details_types,omitempty"`

	// OIDC client metadata. All four are stored together in one JSON column.
	// SubjectType is SubjectTypePublic or SubjectTypePairwise; empty inherits
	// the server default.
	SubjectType string `json:"subject_type,omitempty"`
	// PostLogoutRedirectURIs lists where RP-initiated logout may send the
	// user agent afterwards (exact match).
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	// BackchannelLogoutURI receives logout tokens (OpenID Connect
	// Back-Channel Logout 1.0). Empty opts the client out.
	BackchannelLogoutURI string `json:"backchannel_logout_uri,omitempty"`
	// BackchannelLogoutSessionRequired asks for the sid claim in logout tokens.
	BackchannelLogoutSessionRequired bool `json:"backchannel_logout_session_required,omitempty"`

	// RequirePushedAuthorizationRequests makes PAR the only way this client may start an
	// authorization (RFC 9126 section 6).
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`

	Owner                  ClientOwner `json:"-"`
	AnonymousRegistered    bool        `json:"-"`
	RegistrationAccessHash []byte      `json:"-"`
	CreatedAt              time.Time   `json:"client_id_issued_at,omitempty"`
	UpdatedAt              time.Time   `json:"-"`
}

// AuthorizationCode is a single-use 60-second TTL record bound to a client,
// user, redirect URI, scope, resource (RFC 8707), and PKCE challenge.
type AuthorizationCode struct {
	Code                string
	ClientID            string
	UserID              ULID
	OrganizationID      *ULID
	RedirectURI         string
	Scope               []string
	Resource            string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	// AuthorizationDetails is the RFC 9396 authorization_details array the
	// user approved, as JSON. Nil when the request carried none.
	AuthorizationDetails []byte
	// AuthTime, ACR and AMR describe how and when the user authenticated
	// for this grant (OIDC Core auth_time, acr, amr). AuthTime is the zero
	// time and ACR and AMR are empty when the session carried no such data.
	AuthTime  time.Time
	ACR       string
	AMR       []string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// RefreshToken is the opaque, hashed, rotated-on-use refresh artefact backing
// the refresh_token grant. FamilyID links rotated tokens; presenting an old
// token after rotation revokes the family per RFC 9700 section 4.14.
type RefreshToken struct {
	ID             ULID
	Hash           []byte
	FamilyID       ULID
	ClientID       string
	UserID         *ULID
	AgentID        *ULID
	Scope          []string
	Resource       string
	ParentJTI      string
	IssuedAt       time.Time
	ExpiresAt      time.Time
	RevokedAt      *time.Time
	RevocationNote string

	// DPoPJKT is the RFC 7638 thumbprint of the DPoP key the grant was
	// bound to at issuance. When non-empty, every refresh must present a
	// DPoP proof signed by the same key (RFC 9449 section 8).
	DPoPJKT string
	// AuthCodeHash is the storage key (hex SHA-256) of the authorization
	// code this token family was first issued from. Empty for grants not
	// minted from a code. Used to revoke the family when the code is
	// replayed (RFC 6749 section 4.1.2).
	AuthCodeHash string
	// AuthorizationDetails is the RFC 9396 authorization_details array
	// granted to this family, as JSON. Nil when none were granted.
	AuthorizationDetails []byte
	// AuthTime, ACR and AMR carry the authentication context of the grant
	// the family was first issued from. They are copied verbatim on every
	// rotation: a refresh never advances AuthTime.
	AuthTime time.Time
	ACR      string
	AMR      []string
}

// JWKSKey is one signing key in the AS's JWKS state machine. State transitions:
// next -> current -> previous -> retired. The private key bytes are AES-GCM
// encrypted at rest using Config.EncryptionKey.
type JWKSKey struct {
	KID        string
	Alg        string // "EdDSA"
	Use        string // "sig"
	PublicJWK  []byte
	PrivateEnc []byte
	State      string // "next" | "current" | "previous" | "retired"
	CreatedAt  time.Time
	PromotedAt *time.Time
	RetiredAt  *time.Time
}

// JWKS key state constants.
const (
	JWKSStateNext     = "next"
	JWKSStateCurrent  = "current"
	JWKSStatePrevious = "previous"
	JWKSStateRetired  = "retired"
)

// Client owner kind constants persisted in oauth_clients.owner_kind.
const (
	ClientOwnerKindUser         = "user"
	ClientOwnerKindOrganization = "organization"
	ClientOwnerKindAgent        = "agent"
	ClientOwnerKindAnonymous    = "anonymous"
)

// Client authentication method constants advertised in AS metadata and used on
// /oauth/token client authentication.
const (
	ClientAuthSecretBasic = "client_secret_basic"
	ClientAuthSecretPost  = "client_secret_post"
	ClientAuthNone        = "none"
	// ClientAuthPrivateKeyJWT is the RFC 7523 section 2.2 method where the
	// client authenticates by presenting a signed JWT (client_assertion)
	// rather than a shared secret. The signing key is registered via
	// jwks_uri or inline jwks on the OAuthClient row.
	ClientAuthPrivateKeyJWT = "private_key_jwt"
	// ClientAuthClientSecretJWT is the legacy HMAC variant where the
	// client_secret is used as the signing key (HS256). Weaker than
	// private_key_jwt; kept for backward compatibility with RFC 7523
	// compliant stacks that do not have asymmetric keys available.
	ClientAuthClientSecretJWT = "client_secret_jwt"
)

// Grant type constants. Phase 1 + 2 ships authorization_code and
// refresh_token; phase 3 adds client_credentials, phase 4 adds the
// RFC 8693 token-exchange grant URN, and RFC 7523 adds the jwt-bearer grant.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	// GrantTypeJWTBearer is the RFC 7523 section 2.1 grant type: an
	// externally-issued JWT is presented directly in exchange for an AS-
	// issued access token. Used for workload identity flows (GCP SA tokens,
	// k8s ServiceAccount tokens, AWS IAM Roles Anywhere).
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

// ClientAssertionTypeJWTBearer is the client_assertion_type value for RFC
// 7523 section 2.2 client authentication via signed JWT.
const ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Token type URNs used by the RFC 8693 token-exchange grant.
const (
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// TokenTypeIDJAG identifies an Identity Assertion JWT Authorization
	// Grant (draft-ietf-oauth-identity-assertion-authz-grant).
	TokenTypeIDJAG = "urn:ietf:params:oauth:token-type:id-jag"
)

// Access token formats selectable per client.
const (
	AccessTokenFormatJWT    = "jwt"
	AccessTokenFormatOpaque = "opaque"
)

// Subject identifier types (OIDC Core section 8).
const (
	SubjectTypePublic   = "public"
	SubjectTypePairwise = "pairwise"
)

// oidcClientMetadata is the JSON stored in the single oidc_metadata column.
type oidcClientMetadata struct {
	SubjectType                      string   `json:"subject_type,omitempty"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required,omitempty"`
	RequirePushedRequests            bool     `json:"require_pushed_authorization_requests,omitempty"`
}

// OIDCMetadataJSON encodes the OIDC client metadata for storage. It never
// returns nil, so NOT NULL columns accept the result.
func (c OAuthClient) OIDCMetadataJSON() []byte {
	b, err := json.Marshal(oidcClientMetadata{
		SubjectType:                      c.SubjectType,
		PostLogoutRedirectURIs:           c.PostLogoutRedirectURIs,
		BackchannelLogoutURI:             c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
		RequirePushedRequests:            c.RequirePushedAuthorizationRequests,
	})
	if err != nil {
		return []byte("{}")
	}
	return b
}

// SetOIDCMetadataJSON decodes the stored OIDC client metadata. Empty or
// malformed input leaves the fields at their zero values.
func (c *OAuthClient) SetOIDCMetadataJSON(raw []byte) {
	var m oidcClientMetadata
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return
	}
	c.SubjectType = m.SubjectType
	c.PostLogoutRedirectURIs = m.PostLogoutRedirectURIs
	c.BackchannelLogoutURI = m.BackchannelLogoutURI
	c.BackchannelLogoutSessionRequired = m.BackchannelLogoutSessionRequired
	c.RequirePushedAuthorizationRequests = m.RequirePushedRequests
}

// OpaqueAccessToken is the server-side record behind a reference (opaque)
// access token. Only the SHA-256 hash of the token is stored. Claims holds the
// JSON of the claim set a JWT would have carried, so introspection answers
// identically for both formats.
type OpaqueAccessToken struct {
	Hash      []byte
	JTI       string
	ClientID  string
	Claims    []byte
	IssuedAt  time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// Response type constants. OAuth 2.1 supports only "code".
const (
	ResponseTypeCode = "code"
)

// Agent identity (v2.0 phase 3). An agent is a long-lived, owner-bound
// identity with its own client credentials, separate audit identity, and
// lifecycle. Every agent has a backing OAuthClient row whose owner_kind is
// "agent"; client authentication paths converge on a single table.

// AgentOwner identifies who owns an agent. Exactly one of the pointer fields
// MUST be non-nil. A UserID-owned agent is a personal agent; an
// OrganizationID-owned agent is a service account.
type AgentOwner struct {
	UserID         *ULID
	OrganizationID *ULID
}

// CreateAgentInput is the input bundle for CreateAgent.
type CreateAgentInput struct {
	Owner       AgentOwner
	Name        string
	Description string
	// Scope is the set of scopes the agent may request via client credentials
	// or token exchange. Must be a subset of the resource's supported scopes
	// at mint time; the AS enforces this at every grant.
	Scope []string
	// ExpiresAt optionally bounds the agent's lifetime. It must be in the future and no more than
	// MaxAgentLifetime ahead. Nil means the agent does not expire.
	ExpiresAt *time.Time
}

// MaxAgentLifetime is the farthest an agent expiry may be set from now.
const MaxAgentLifetime = 10 * 365 * 24 * time.Hour

// Agent lifecycle status values persisted in agents.status.
const (
	AgentStatusActive    = "active"
	AgentStatusSuspended = "suspended"
	AgentStatusRevoked   = "revoked"
)

// Agent credential kind constants persisted in agent_credentials.kind.
const (
	AgentCredentialKindSecret = "secret"
	AgentCredentialKindX509   = "x509"
	AgentCredentialKindJWK    = "jwk"
)

// AgentSubjectPrefix is prepended to an agent ID inside JWT sub and act.sub
// claims so resource servers can distinguish a user subject from an agent
// subject without consulting storage.
const AgentSubjectPrefix = "agent:"

// Agent is the persistent record for an agent identity.
type Agent struct {
	ID             ULID       `json:"id"`
	OwnerUserID    *ULID      `json:"ownerUserId,omitempty"`
	OrganizationID *ULID      `json:"organizationId,omitempty"`
	Name           string     `json:"name"`
	Description    string     `json:"description,omitempty"`
	Status         string     `json:"status"`
	ClientID       string     `json:"clientId"`
	Scope          []string   `json:"scope,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastActiveAt   *time.Time `json:"lastActiveAt,omitempty"`
	// ExpiresAt is the optional moment after which the agent is treated as inactive. Nil means the
	// agent never expires. An expired agent cannot authenticate, mint tokens, lend permissions in a
	// delegation chain, or introspect as active.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// AgentExpired reports whether the agent has an expiry that is at or before now.
func (a Agent) AgentExpired(now time.Time) bool {
	return a.ExpiresAt != nil && !now.Before(*a.ExpiresAt)
}

// AgentCredential is one stored secret material row for an agent. For kind
// = "secret" the ValueEnc field carries the Argon2id PHC hash of the shared
// secret (cast to bytes); kinds "x509" and "jwk" are reserved for future
// phases.
type AgentCredential struct {
	ID         ULID       `json:"id"`
	AgentID    ULID       `json:"agentId"`
	Kind       string     `json:"kind"`
	ValueEnc   []byte     `json:"-"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// AgentSecret is the one-time return value from CreateAgent or
// RotateAgentSecret. The plaintext Secret is shown to the caller exactly
// once; only the Argon2id hash is persisted.
type AgentSecret struct {
	AgentID      ULID       `json:"agentId"`
	CredentialID ULID       `json:"credentialId"`
	ClientID     string     `json:"clientId"`
	Secret       string     `json:"secret"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
}

// DelegationGrant records "user U delegates scope S on resource R to agent A
// for at most max_duration_seconds, optionally bounded by expires_at". Token
// exchange consults this row at every mint; revocation flips RevokedAt and
// introspection on every resource request makes the change visible inside
// IntrospectionCacheTTL.
type DelegationGrant struct {
	ID                 ULID       `json:"id"`
	UserID             ULID       `json:"userId"`
	AgentID            ULID       `json:"agentId"`
	OrganizationID     *ULID      `json:"organizationId,omitempty"`
	Scope              []string   `json:"scope"`
	Resource           string     `json:"resource"`
	MaxDurationSeconds int        `json:"maxDurationSeconds"`
	CreatedAt          time.Time  `json:"createdAt"`
	ExpiresAt          *time.Time `json:"expiresAt,omitempty"`
	RevokedAt          *time.Time `json:"revokedAt,omitempty"`
	RevocationNote     string     `json:"revocationNote,omitempty"`
}

// GrantDelegationInput is the input bundle for GrantDelegation. UserID and
// AgentID are mandatory; Scope and Resource are mandatory and validated
// against the AS's configured ProtectedResources.
type GrantDelegationInput struct {
	UserID             ULID
	AgentID            ULID
	OrganizationID     *ULID
	Scope              []string
	Resource           string
	MaxDurationSeconds int
	ExpiresAt          *time.Time
}

// ActorClaim mirrors the RFC 8693 section 4.1 actor structure. The sub field
// names the immediate actor; act recurses outward through the chain so the
// outermost subject (the user who originally granted authority) is implicit
// in the surrounding JWT's sub.
type ActorClaim struct {
	Sub string      `json:"sub"`
	Act *ActorClaim `json:"act,omitempty"`
}

// ProtectedResource describes one resource server protected by this AS. The
// Identifier appears in the aud claim of issued tokens; it MUST be the URL the
// resource server advertises in its own /.well-known/oauth-protected-resource
// document.
type ProtectedResource struct {
	Identifier  string
	DisplayName string
	Scopes      []string
}

// RegisteredClient is the JSON body returned on a successful registration
// (RFC 7591 section 3.2.1). The client_secret is returned in plaintext
// exactly once; the AS stores only the Argon2id hash.
type RegisteredClient struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ApplicationType         string   `json:"application_type"`
	ClientName              string   `json:"client_name,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	TosURI                  string   `json:"tos_uri,omitempty"`
	JwksURI                 string   `json:"jwks_uri,omitempty"`
	SoftwareID              string   `json:"software_id,omitempty"`
	SoftwareVersion         string   `json:"software_version,omitempty"`

	AccessTokenFormat            string   `json:"access_token_format,omitempty"`
	AccessTokenSignedResponseAlg string   `json:"access_token_signed_response_alg,omitempty"`
	AuthorizationDetailsTypes    []string `json:"authorization_details_types,omitempty"`

	SubjectType                      string   `json:"subject_type,omitempty"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required,omitempty"`

	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`
}
