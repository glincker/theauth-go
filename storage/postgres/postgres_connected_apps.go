package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// postgres_connected_apps.go: connected apps over migration 0041.

var _ theauth.ConnectedAppStorage = (*Store)(nil)

func (s *Store) ListUserOAuthGrants(ctx context.Context, userID theauth.ULID, now time.Time) ([]theauth.OAuthGrantRow, error) {
	rows, err := s.pool.Query(ctx, `
SELECT t.client_id, t.family_id, t.scope, t.resource,
       (SELECT MIN(f.issued_at) FROM oauth_refresh_tokens f WHERE f.family_id = t.family_id),
       t.issued_at, t.expires_at
FROM oauth_refresh_tokens t
WHERE t.user_id = $1 AND t.revoked_at IS NULL AND t.expires_at > $2`, ulidToPgUUID(userID), timeToTs(now))
	if err != nil {
		return nil, fmt.Errorf("postgres: list user oauth grants: %w", err)
	}
	defer rows.Close()
	var out []theauth.OAuthGrantRow
	for rows.Next() {
		var (
			g                      theauth.OAuthGrantRow
			family                 pgtype.UUID
			first, issued, expires pgtype.Timestamptz
		)
		if err := rows.Scan(&g.ClientID, &family, &g.Scope, &g.Resource, &first, &issued, &expires); err != nil {
			return nil, fmt.Errorf("postgres: list user oauth grants: %w", err)
		}
		g.FamilyID = pgUUIDToULID(family)
		g.FirstIssuedAt, g.IssuedAt, g.ExpiresAt = tsToTime(first), tsToTime(issued), tsToTime(expires)
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: list user oauth grants: %w", err)
	}
	return out, nil
}

func (s *Store) PutOAuthGrantRevocation(ctx context.Context, r theauth.OAuthGrantRevocation) error {
	// Opportunistic purge keeps the table bounded by live watermarks.
	if _, err := s.pool.Exec(ctx, `DELETE FROM oauth_grant_revocations WHERE expires_at <= now()`); err != nil {
		return fmt.Errorf("postgres: put oauth grant revocation: %w", err)
	}
	_, err := s.pool.Exec(ctx, `
INSERT INTO oauth_grant_revocations AS g (user_id, client_id, revoked_at, completed_at, expires_at) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id, client_id) DO UPDATE SET
    revoked_at = GREATEST(g.revoked_at, EXCLUDED.revoked_at), completed_at = GREATEST(g.completed_at, EXCLUDED.completed_at),
    expires_at = GREATEST(g.expires_at, EXCLUDED.expires_at)`,
		ulidToPgUUID(r.UserID), r.ClientID, timeToTs(r.RevokedAt),
		pgtype.Timestamptz{Time: r.CompletedAt, Valid: !r.CompletedAt.IsZero()}, timeToTs(r.ExpiresAt))
	if err != nil {
		return fmt.Errorf("postgres: put oauth grant revocation: %w", err)
	}
	return nil
}

func (s *Store) OAuthGrantRevocationByUserClient(ctx context.Context, userID theauth.ULID, clientID string) (*theauth.OAuthGrantRevocation, error) {
	var revoked, completed, expires pgtype.Timestamptz
	err := s.pool.QueryRow(ctx,
		`SELECT revoked_at, completed_at, expires_at FROM oauth_grant_revocations WHERE user_id = $1 AND client_id = $2`,
		ulidToPgUUID(userID), clientID).Scan(&revoked, &completed, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("postgres: oauth grant revocation: %w", storage.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: oauth grant revocation: %w", err)
	}
	mark := &theauth.OAuthGrantRevocation{UserID: userID, ClientID: clientID, RevokedAt: tsToTime(revoked), ExpiresAt: tsToTime(expires)}
	if completed.Valid {
		mark.CompletedAt = tsToTime(completed)
	}
	return mark, nil
}

func (s *Store) DeleteUserClientAuthorizationCodes(ctx context.Context, userID theauth.ULID, clientID string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM oauth_authorization_codes WHERE user_id = $1 AND client_id = $2`,
		ulidToPgUUID(userID), clientID)
	if err != nil {
		return 0, fmt.Errorf("postgres: delete user client authorization codes: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) RevokeUserClientRefreshTokens(ctx context.Context, userID theauth.ULID, clientID, reason string, at time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE oauth_refresh_tokens SET revoked_at = $3, revocation_note = $4
WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`, ulidToPgUUID(userID), clientID, timeToTs(at), reason)
	if err != nil {
		return 0, fmt.Errorf("postgres: revoke user client refresh tokens: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) UserClientTokenRefs(ctx context.Context, userID theauth.ULID, clientID string, now, issuedAfter time.Time) ([]theauth.OAuthTokenRef, error) {
	rows, err := s.pool.Query(ctx, `
SELECT parent_jti, issued_at FROM oauth_refresh_tokens
WHERE user_id = $1 AND client_id = $2 AND (expires_at > $3 OR issued_at > $4)`,
		ulidToPgUUID(userID), clientID, timeToTs(now), timeToTs(issuedAfter))
	if err != nil {
		return nil, fmt.Errorf("postgres: user client token refs: %w", err)
	}
	defer rows.Close()
	var out []theauth.OAuthTokenRef
	for rows.Next() {
		var (
			ref    theauth.OAuthTokenRef
			issued pgtype.Timestamptz
		)
		if err := rows.Scan(&ref.JTI, &issued); err != nil {
			return nil, fmt.Errorf("postgres: user client token refs: %w", err)
		}
		ref.IssuedAt = tsToTime(issued)
		out = append(out, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: user client token refs: %w", err)
	}
	return out, nil
}

func (s *Store) RevokeOpaqueAccessTokensByJTI(ctx context.Context, clientID string, jtis []string, at time.Time) (int, error) {
	if len(jtis) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE oauth_opaque_access_tokens SET revoked_at = $3
WHERE client_id = $1 AND jti = ANY($2) AND revoked_at IS NULL`, clientID, jtis, timeToTs(at))
	if err != nil {
		return 0, fmt.Errorf("postgres: revoke opaque access tokens by jti: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) UserOAuthGrantEvidence(ctx context.Context, userID theauth.ULID, now, issuedAfter time.Time) ([]theauth.OAuthGrantEvidence, error) {
	rows, err := s.pool.Query(ctx, `
SELECT client_id, true, NULL::timestamptz FROM oauth_authorization_codes WHERE user_id = $1 AND expires_at > $2
UNION ALL
SELECT client_id, revoked_at IS NULL AND expires_at > $2, issued_at FROM oauth_refresh_tokens
WHERE user_id = $1 AND ((revoked_at IS NULL AND expires_at > $2) OR issued_at > $3)
UNION ALL
SELECT client_id, false, COALESCE(decided_at, created_at) FROM device_authorizations
WHERE user_id = $1 AND status <> 'denied' AND expires_at > $2
UNION ALL
SELECT client_id, false, created_at FROM backchannel_requests
WHERE user_id = $1 AND status <> 'denied' AND expires_at > $2`,
		ulidToPgUUID(userID), timeToTs(now), timeToTs(issuedAfter))
	if err != nil {
		return nil, fmt.Errorf("postgres: user oauth grant evidence: %w", err)
	}
	defer rows.Close()
	var out []theauth.OAuthGrantEvidence
	for rows.Next() {
		var (
			e      theauth.OAuthGrantEvidence
			issued pgtype.Timestamptz
		)
		if err := rows.Scan(&e.ClientID, &e.Pending, &issued); err != nil {
			return nil, fmt.Errorf("postgres: user oauth grant evidence: %w", err)
		}
		if !e.Pending {
			e.IssuedAt = tsToTime(issued)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: user oauth grant evidence: %w", err)
	}
	return out, nil
}
