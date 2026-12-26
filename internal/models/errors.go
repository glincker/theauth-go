package models

import (
	"errors"
	"fmt"
	"time"
)

// Sentinel errors shared by the storage layer and services. The root re-exports them through var
// aliases for v0.1 callers that errors.Is-check them. Only model-layer sentinels live here;
// wire-protocol and service-flow sentinels stay in root.
var (
	// ErrInvalidToken is returned by any service that fails to authenticate
	// or validate a presented opaque token.
	ErrInvalidToken = errors.New("theauth: invalid token")

	// ErrSessionExpired is returned by session lookups whose row exists but
	// is past its ExpiresAt or has a non-nil RevokedAt.
	ErrSessionExpired = errors.New("theauth: session expired")

	// ErrMagicLinkExpired is returned by magic link consumption when the
	// row is past ExpiresAt or already used.
	ErrMagicLinkExpired = errors.New("theauth: magic link expired")

	// ErrStorageNotFound is the canonical row-missing sentinel. Storage adapters return it on lookup
	// misses, and services can check it without importing storage.
	ErrStorageNotFound = errors.New("theauth: storage row not found")

	// ErrBadCursor is returned by storage adapters when a keyset pagination cursor fails to decode.
	// Handlers match it with errors.Is.
	ErrBadCursor = errors.New("theauth: invalid pagination cursor")

	// ErrBadAuditOrder is returned when AuditQuery.Order is neither "", "asc" nor "desc".
	ErrBadAuditOrder = errors.New("theauth: invalid audit order")

	// ErrAuditOrderUnsupported is returned when an audit query asks for ascending order, an event
	// filter or a write-order cursor and the storage backend does not declare write order support
	// (AuditOrderSupported() bool). The query is refused instead of silently ignoring the filter.
	ErrAuditOrderUnsupported = errors.New("theauth: audit storage backend does not support write order, event filters or c1 cursors")

	// ErrAuditProvenanceUnsupported is returned when an audit query has a Provenance filter and the
	// storage backend does not declare AuditProvenanceSupported() true. The query is refused
	// instead of silently ignoring the filter.
	ErrAuditProvenanceUnsupported = errors.New("theauth: audit storage backend does not support the provenance filter")

	// ErrBadProvenanceFilter is returned for a provenance filter with an unknown kind or a hash that
	// is not 64 lowercase hex characters.
	ErrBadProvenanceFilter = errors.New("theauth: invalid audit provenance filter")

	// ErrLastOwner is returned when an org member removal would leave the
	// organization with zero owners.
	ErrLastOwner = errors.New("theauth: cannot remove the last owner")

	// ErrSlugTaken is returned when the supplied organization slug already
	// exists. It lives in internal/models so internal packages can match it.
	ErrSlugTaken = errors.New("theauth: organization slug already taken")

	// ErrForbidden indicates the caller lacks a required permission for
	// the requested operation. Handlers map this to 403 with code
	// "rbac.forbidden" in the RFC 7807 problem body.
	ErrForbidden = errors.New("theauth: forbidden")

	// ErrUnknownPermission indicates a permission name not present in the
	// seeded or extended catalog. Mapped to 400 "rbac.unknown_permission".
	ErrUnknownPermission = errors.New("theauth: unknown permission")

	// ErrRoleInUse indicates a DELETE role would leave the organization
	// without any user holding the "users:admin" permission. Mapped to
	// 409 "rbac.role_in_use".
	ErrRoleInUse = errors.New("theauth: role in use")

	// ErrRBACDisabled is returned by RBAC service methods invoked when
	// Config.RBAC is nil. The RequirePermission middleware short-circuits
	// to 500 rather than returning this error directly.
	ErrRBACDisabled = errors.New("theauth: RBAC disabled (Config.RBAC is nil)")

	// OAuth 2.1 authorization server sentinels, kept in the models package so the internal/as package
	// can reference them without an import cycle. root package. Re-exported from root errors_v20.go as
	// var aliases for backward compatibility with v2.0 callers that errors.Is-check them.

	// ErrASRequiresEncryptionKey is returned by New when
	// Config.AuthorizationServer is non-nil but Config.EncryptionKey is not a
	// 32-byte AES-256 key.
	ErrASRequiresEncryptionKey = errors.New("theauth: AuthorizationServer requires Config.EncryptionKey (32 bytes)")

	// ErrASIssuerRequired is returned by New when Config.AuthorizationServer
	// is non-nil but Issuer is empty.
	ErrASIssuerRequired = errors.New("theauth: AuthorizationServer.Issuer is required")

	// ErrASUnsupportedAlg is returned by New for any signing algorithm other
	// than EdDSA, ES256 and RS256.
	ErrASUnsupportedAlg = errors.New("theauth: AuthorizationServer.SigningAlg must be EdDSA, ES256 or RS256")

	// ErrOAuthInvalidRequest maps to the OAuth 2.1 "invalid_request" error.
	ErrOAuthInvalidRequest = errors.New("theauth: invalid_request")

	// ErrOAuthInvalidClient maps to the OAuth 2.1 "invalid_client" error.
	ErrOAuthInvalidClient = errors.New("theauth: invalid_client")

	// ErrOAuthInvalidGrant maps to the OAuth 2.1 "invalid_grant" error.
	ErrOAuthInvalidGrant = errors.New("theauth: invalid_grant")

	// ErrOAuthInvalidScope maps to the OAuth 2.1 "invalid_scope" error.
	ErrOAuthInvalidScope = errors.New("theauth: invalid_scope")

	// ErrOAuthUnsupportedGrantType maps to "unsupported_grant_type".
	ErrOAuthUnsupportedGrantType = errors.New("theauth: unsupported_grant_type")
	// ErrDeviceClientRefused is a self-registered client asking for the device grant.
	ErrDeviceClientRefused = errors.New("theauth: unauthorized_client")

	// ErrOAuthUnsupportedResponseType maps to "unsupported_response_type".
	ErrOAuthUnsupportedResponseType = errors.New("theauth: unsupported_response_type")

	// ErrOAuthInvalidAuthorizationDetails maps to the RFC 9396 section 5 error
	// "invalid_authorization_details".
	ErrOAuthInvalidAuthorizationDetails = errors.New("theauth: invalid_authorization_details")

	// ErrOAuthInvalidResource maps to RFC 8707 "invalid_target".
	ErrOAuthInvalidResource = errors.New("theauth: invalid_target")

	// ErrOAuthRegistrationDenied is returned when DCR is attempted without a
	// valid initial access token and AllowAnonymousRegistration is false.
	ErrOAuthRegistrationDenied = errors.New("theauth: registration not permitted")

	// ErrOAuthRedirectURIMismatch is returned when the token request's
	// redirect_uri does not equal the value bound to the authorization code.
	ErrOAuthRedirectURIMismatch = errors.New("theauth: redirect_uri mismatch")

	// ErrOAuthPKCEMismatch is returned when the supplied code_verifier does
	// not match the stored code_challenge under S256.
	ErrOAuthPKCEMismatch = errors.New("theauth: pkce verification failed")

	// ErrOAuthAudienceMismatch is returned at introspection when a token's
	// aud claim does not match the caller's expected resource identifier.
	ErrOAuthAudienceMismatch = errors.New("theauth: token audience mismatch")

	// ErrNotImplemented is returned by service paths that exist for forward
	// compatibility but whose body lands in a later phase.
	ErrNotImplemented = errors.New("theauth: not implemented")

	// ErrAgentNotFound is returned by lookups whose target agent is absent.
	ErrAgentNotFound = errors.New("theauth: agent not found")

	// ErrAgentInactive is returned when an operation depends on an agent
	// whose status is suspended or revoked.
	ErrAgentInactive = errors.New("theauth: agent inactive")

	// ErrAgentExpired is returned when an operation depends on an agent whose ExpiresAt has passed.
	// It wraps ErrAgentInactive so existing inactive checks keep matching; the code is agent_expired.
	ErrAgentExpired = fmt.Errorf("%w: agent_expired", ErrAgentInactive)

	// ErrAgentExpiryInvalid is returned when a requested agent expiry is in the past or too far ahead.
	ErrAgentExpiryInvalid = errors.New("theauth: agent expiry must be in the future and within the maximum agent lifetime")

	// ErrDelegationNotFound is returned when no delegation_grants row
	// matches the (user, agent, resource) tuple.
	ErrDelegationNotFound = errors.New("theauth: delegation grant not found")

	// ErrDelegationRevoked is returned when a delegation grant exists but
	// its revoked_at is set.
	ErrDelegationRevoked = errors.New("theauth: delegation grant revoked")

	// ErrChainDepthExceeded is returned by the token exchange path when
	// adding the requesting agent to the actor chain would exceed the
	// AgentConfig.MaxChainDepth (default 3).
	ErrChainDepthExceeded = errors.New("theauth: actor chain depth exceeded")

	// ErrSubjectTokenInvalid is returned when the supplied subject_token
	// fails signature, issuer, expiry, or audience checks.
	ErrSubjectTokenInvalid = errors.New("theauth: subject_token invalid")

	// ErrActorTokenInvalid is returned when the supplied actor_token fails
	// signature, issuer, expiry, or audience checks, or when it does not
	// resolve to the authenticated agent client.
	ErrActorTokenInvalid = errors.New("theauth: actor_token invalid")

	// ErrAgentRequiresAS is returned by New when Config.AgentIdentity is
	// non-nil but Config.AuthorizationServer is nil.
	ErrAgentRequiresAS = errors.New("theauth: AgentIdentity requires AuthorizationServer to be configured")

	// ErrAgentChainDepthTooHigh is returned by New when
	// AgentConfig.MaxChainDepth exceeds the v2.0 hard ceiling of 3.
	ErrAgentChainDepthTooHigh = errors.New("theauth: AgentConfig.MaxChainDepth must not exceed 3 in v2.0")

	// ErrAccountUXRequiresAgents is returned by New when Config.AccountUX is
	// true but Config.AgentIdentity is nil.
	ErrAccountUXRequiresAgents = errors.New("theauth: AccountUX requires AgentIdentity to be configured")

	// ErrStorageMissingOAuthMethods is returned by New when
	// Config.AuthorizationServer is non-nil but the supplied Storage does
	// not satisfy the OAuthServerStorage extension. Catches in-memory
	// adapters that pre-date the v2.0 storage surface.
	ErrStorageMissingOAuthMethods = errors.New("theauth: Storage does not implement OAuthServerStorage")

	// v2.3 identity-linking sentinels.

	// ErrIdentityConflict is returned by LinkOAuthToCurrentUser when the
	// OAuth account being linked is already bound to a different user. The
	// conflicting user ID is surfaced via ConflictingUserID on the wrapped
	// IdentityConflictError so consumer UIs can present a merge confirmation.
	ErrIdentityConflict = errors.New("theauth: oauth account already linked to another user")

	// ErrPasswordAlreadySet is linking a password to an account that has one.
	ErrPasswordAlreadySet = errors.New("theauth: the account already has a password")
	// ErrStepUpRequired is returned when a link or merge operation is
	// called with a session that is not fully authenticated (AuthLevel is
	// pending_2fa or the session is otherwise incomplete). Consumer
	// middleware should map this to the pending_2fa response shape.
	ErrStepUpRequired = errors.New("theauth: step-up authentication required")

	// ErrLastAuthMethod is returned when an unlink or DELETE would remove
	// the only remaining authentication method from the account, which
	// would lock the user out permanently.
	ErrLastAuthMethod = errors.New("theauth: cannot remove the last authentication method")
)

// IdentityConflictError is returned (wrapped in ErrIdentityConflict) by
// LinkOAuthToCurrentUser when the OAuth account is already owned by a
// different user. ConflictingUserID carries that user's ID so consumer UIs
// can present a merge-confirmation flow.
type IdentityConflictError struct {
	ConflictingUserID ULID
}

// Error implements the error interface.
func (e *IdentityConflictError) Error() string {
	return "theauth: oauth account already linked to user " + e.ConflictingUserID.String()
}

// Unwrap lets errors.Is(err, ErrIdentityConflict) traverse through.
func (e *IdentityConflictError) Unwrap() error {
	return ErrIdentityConflict
}

// OAuthConflictRedirectError is returned (not wrapped) by oauth.Service.Callback
// when a sign-in email matches an existing user who registered via a different
// provider AND an OnOAuthConflict lifecycle hook is configured. The HTTP layer
// detects it and issues a 302 to URL instead of a generic 400.
type OAuthConflictRedirectError struct {
	URL string
}

func (e *OAuthConflictRedirectError) Error() string {
	return "theauth: oauth conflict redirect to " + e.URL
}

// Stable error codes that callers can switch on. New endpoints return TheAuthError; old endpoints
// keep returning the sentinels above. They live in internal/models so internal packages can build
// TheAuthError without an import cycle. Re-exported from root errors.go as untyped string
// constants.
const (
	CodeWeakPassword         = "weak_password"
	CodeEmailTaken           = "email_taken"
	CodeInvalidCredentials   = "invalid_credentials"
	CodeRateLimited          = "rate_limited"
	CodePasswordResetExpired = "password_reset_expired"
	CodePasswordResetInvalid = "password_reset_invalid"

	// v0.5 codes.
	CodeTOTPRequired    = "totp_required"
	CodeInvalidTOTP     = "invalid_totp"
	CodeAlreadyEnrolled = "already_enrolled"
	CodeWebAuthn        = "webauthn_error"

	// v2.3 identity-linking codes.
	CodeIdentityConflict = "identity.conflict"
	CodeStepUpRequired   = "identity.step_up_required"
	CodeLastAuthMethod   = "identity.last_auth_method"
	CodeIdentityLinked   = "identity.linked"
	CodeIdentityUnlinked = "identity.unlinked"
	CodeAccountMerged    = "account.merged"
)

// TheAuthError is the structured error type returned by v0.2+ service
// methods. Callers can errors.As-extract it and switch on Code for stable
// handling, or errors.Is-check against a value of the same Code for shorter
// paths.
// on the root package. Re-exported from root errors.go as a type alias.
type TheAuthError struct {
	Code    string
	Message string
	Inner   error
	// RetryAfter, when positive, tells HTTP handlers how long the caller
	// should wait before retrying (sent as a Retry-After header).
	RetryAfter time.Duration
}

// NewError constructs a TheAuthError with the supplied code, message, and
// optional wrapped cause.
func NewError(code, message string, inner error) *TheAuthError {
	return &TheAuthError{Code: code, Message: message, Inner: inner}
}

// Error returns the canonical string form for log output.
func (e *TheAuthError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message == "" {
		return "theauth: " + e.Code
	}
	return "theauth: " + e.Code + ": " + e.Message
}

// Unwrap exposes the inner error for errors.Is/errors.As traversal.
func (e *TheAuthError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Inner
}

// Is reports whether target is a *TheAuthError with the same Code, OR is
// the Inner cause. Lets callers do errors.Is(err, &TheAuthError{Code: ...})
// for code-only comparisons without caring about the message or inner cause.
func (e *TheAuthError) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	t, ok := target.(*TheAuthError)
	if !ok {
		return false
	}
	return e.Code == t.Code
}

// Sentinels shared by the import helpers and the capability checks.
var (
	// ErrStorageMissingCapability is returned by New when an enabled feature needs a capability the
	// storage lacks.
	ErrStorageMissingCapability = errors.New("theauth: storage does not implement a required capability")
	// ErrImportDuplicate is returned by the import helpers when the record already exists.
	ErrImportDuplicate = errors.New("theauth: import: record already exists")
)
