package models

import (
	"errors"
	"time"
)

// OAuthGrantRow is one live rotation family of a user's refresh tokens, the unit
// ConnectedAppStorage lists. It never carries token hashes or access token ids.
type OAuthGrantRow struct {
	ClientID string
	FamilyID ULID
	Scope    []string
	Resource string
	// FirstIssuedAt is the oldest row of the family; IssuedAt and ExpiresAt belong to the live token.
	FirstIssuedAt time.Time
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

// OAuthGrantRevocation is the watermark of one (user, client): evidence issued at or before
// RevokedAt (plus the configured skew) is refused. An empty ClientID covers every client of the
// user. ExpiresAt is when the row may be swept.
type OAuthGrantRevocation struct {
	UserID    ULID
	ClientID  string
	RevokedAt time.Time
	// CompletedAt is the RevokedAt of the last revocation whose sweep finished; zero if none did.
	CompletedAt time.Time
	ExpiresAt   time.Time
}

// OAuthGrantEvidence is one stored trace of a user's grant to a client.
type OAuthGrantEvidence struct {
	ClientID string
	// Pending marks a code or refresh token that can still be used and that revoking removes.
	Pending bool
	// IssuedAt dates other evidence: a spent or revoked refresh token whose access token may live,
	// or a device or CIBA request. Zero when Pending.
	IssuedAt time.Time
}

// OAuthTokenRef names the access token minted beside one refresh token row.
type OAuthTokenRef struct {
	JTI      string
	IssuedAt time.Time
}

// Values of ConnectedApp.Source.
const (
	ConnectedAppSourceRegistered = "registered"
	ConnectedAppSourceDCR        = "dcr"
	ConnectedAppSourceCIMD       = "cimd"
	// ConnectedAppSourceUnknown marks a client that no longer resolves.
	ConnectedAppSourceUnknown = "unknown"
)

// ConnectedApp is one OAuth client holding a live refresh token for a user.
type ConnectedApp struct {
	ClientID   string `json:"clientId"`
	ClientName string `json:"clientName"`
	// ClientURI and LogoURI are client supplied. Only http and https values are passed through.
	ClientURI string `json:"clientUri,omitempty"`
	LogoURI   string `json:"logoUri,omitempty"`
	Source    string `json:"source"`
	// Verified is true for a CIMD client whose metadata document was resolved.
	Verified          bool      `json:"verified"`
	Scopes            []string  `json:"scopes"`
	Resources         []string  `json:"resources"`
	FirstAuthorizedAt time.Time `json:"firstAuthorizedAt"`
	LastIssuedAt      time.Time `json:"lastIssuedAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
}

// ConnectedAppList is a user's connected apps, most recently used first.
type ConnectedAppList struct {
	Apps []ConnectedApp `json:"apps"`
	// Truncated is true when the user has more apps than the configured cap.
	Truncated bool `json:"truncated"`
}

// Values of ConnectedAppRevokeResult.AccessTokens.
const (
	// ConnectedAppAccessRevoked means issued access tokens were put on the denylist.
	ConnectedAppAccessRevoked = "revoked"
	// ConnectedAppAccessExpireNaturally means offline verifiers accept issued JWTs until exp.
	ConnectedAppAccessExpireNaturally = "expire_naturally"
)

// ConnectedAppRevokeResult reports what revoking a connected app removed.
type ConnectedAppRevokeResult struct {
	ClientID             string    `json:"clientId"`
	RevokedAt            time.Time `json:"revokedAt"`
	AccessTokens         string    `json:"accessTokens"`
	RefreshTokensRevoked int       `json:"refreshTokensRevoked"`
	CodesDeleted         int       `json:"codesDeleted"`
}

// ErrConnectedAppNotFound is returned when the user has no grant for the client.
var ErrConnectedAppNotFound = errors.New("theauth: connected app not found")
