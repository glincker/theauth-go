package as

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// ConnectedAppStorage is the optional persistence behind connected apps. Client ids match byte
// for byte, and every method is scoped to the given user or client.
type ConnectedAppStorage interface {
	// ListUserOAuthGrants returns one row per rotation family of the user that still has an
	// unrevoked refresh token expiring after now.
	ListUserOAuthGrants(ctx context.Context, userID models.ULID, now time.Time) ([]models.OAuthGrantRow, error)
	// UserOAuthGrantEvidence returns, per stored row of the user: Pending entries for authorization
	// codes expiring after now and unrevoked refresh tokens expiring after now; dated entries for
	// other refresh rows issued after issuedAfter (by issue time), unexpired device authorizations
	// that are not denied (by decision time) and unexpired CIBA requests that are not denied (by
	// creation time).
	UserOAuthGrantEvidence(ctx context.Context, userID models.ULID, now, issuedAfter time.Time) ([]models.OAuthGrantEvidence, error)
	// PutOAuthGrantRevocation upserts the (user, client) watermark; the empty client id is the user
	// wide one. RevokedAt, CompletedAt and ExpiresAt never move back. Rows past their ExpiresAt may
	// be removed.
	PutOAuthGrantRevocation(ctx context.Context, r models.OAuthGrantRevocation) error
	// OAuthGrantRevocationByUserClient returns ErrStorageNotFound when there is no watermark.
	OAuthGrantRevocationByUserClient(ctx context.Context, userID models.ULID, clientID string) (*models.OAuthGrantRevocation, error)
	// DeleteUserClientAuthorizationCodes removes the pending codes of the user and client.
	DeleteUserClientAuthorizationCodes(ctx context.Context, userID models.ULID, clientID string) (int, error)
	// RevokeUserClientRefreshTokens revokes every unrevoked refresh token of the user and client and
	// returns how many it revoked.
	RevokeUserClientRefreshTokens(ctx context.Context, userID models.ULID, clientID, reason string, at time.Time) (int, error)
	// UserClientTokenRefs returns the access token ids of the user's refresh rows for the client,
	// revoked and rotated ones included, that expire after now or were issued after issuedAfter.
	UserClientTokenRefs(ctx context.Context, userID models.ULID, clientID string, now, issuedAfter time.Time) ([]models.OAuthTokenRef, error)
	// RevokeOpaqueAccessTokensByJTI revokes the client's unrevoked opaque access tokens with these jtis.
	RevokeOpaqueAccessTokensByJTI(ctx context.Context, clientID string, jtis []string, at time.Time) (int, error)
}
