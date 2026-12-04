package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

// connected_apps.go: connected apps over migration 0042.

var _ theauth.ConnectedAppStorage = (*Store)(nil)

// exactClient matches client_id byte for byte: the column collation ignores case and trailing
// spaces. The first comparison keeps the index usable.
const exactClient = `client_id = ? AND CAST(client_id AS BINARY) = CAST(? AS BINARY)`

// jtiBatch bounds one IN list.
const jtiBatch = 500

func (s *Store) ListUserOAuthGrants(ctx context.Context, userID theauth.ULID, now time.Time) ([]theauth.OAuthGrantRow, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT t.client_id, t.family_id, t.scope, t.resource,
       (SELECT MIN(f.issued_at) FROM oauth_refresh_tokens f WHERE f.family_id = t.family_id),
       t.issued_at, t.expires_at
FROM oauth_refresh_tokens t
WHERE t.user_id = ? AND t.revoked_at IS NULL AND t.expires_at > ?`, ulidToBytes(userID), timeUTC(now))
	if err != nil {
		return nil, fmt.Errorf("mysql: list user oauth grants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.OAuthGrantRow
	for rows.Next() {
		var (
			g                      theauth.OAuthGrantRow
			family, scope          []byte
			first, issued, expires time.Time
		)
		if err := rows.Scan(&g.ClientID, &family, &scope, &g.Resource, &first, &issued, &expires); err != nil {
			return nil, fmt.Errorf("mysql: list user oauth grants: %w", err)
		}
		if err := json.Unmarshal(scope, &g.Scope); err != nil {
			return nil, fmt.Errorf("mysql: list user oauth grants: decode scope: %w", err)
		}
		g.FamilyID = bytesToULID(family)
		g.FirstIssuedAt, g.IssuedAt, g.ExpiresAt = first.UTC(), issued.UTC(), expires.UTC()
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: list user oauth grants: %w", err)
	}
	return out, nil
}

func (s *Store) PutOAuthGrantRevocation(ctx context.Context, r theauth.OAuthGrantRevocation) error {
	// Opportunistic purge keeps the table bounded by live watermarks.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM oauth_grant_revocations WHERE expires_at <= ?`, timeUTC(time.Now())); err != nil {
		return fmt.Errorf("mysql: put oauth grant revocation: %w", err)
	}
	completed := sql.NullTime{Time: timeUTC(r.CompletedAt), Valid: !r.CompletedAt.IsZero()}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO oauth_grant_revocations (user_id, client_id, revoked_at, completed_at, expires_at) VALUES (?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
    revoked_at = GREATEST(revoked_at, VALUES(revoked_at)),
    completed_at = COALESCE(GREATEST(completed_at, VALUES(completed_at)), VALUES(completed_at), completed_at),
    expires_at = GREATEST(expires_at, VALUES(expires_at))`,
		ulidToBytes(r.UserID), []byte(r.ClientID), timeUTC(r.RevokedAt), completed, timeUTC(r.ExpiresAt))
	if err != nil {
		return fmt.Errorf("mysql: put oauth grant revocation: %w", err)
	}
	return nil
}

func (s *Store) OAuthGrantRevocationByUserClient(ctx context.Context, userID theauth.ULID, clientID string) (*theauth.OAuthGrantRevocation, error) {
	var (
		revoked, expires time.Time
		completed        sql.NullTime
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT revoked_at, completed_at, expires_at FROM oauth_grant_revocations WHERE user_id = ? AND client_id = ?`,
		ulidToBytes(userID), []byte(clientID)).Scan(&revoked, &completed, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("mysql: oauth grant revocation: %w", storage.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("mysql: oauth grant revocation: %w", err)
	}
	mark := &theauth.OAuthGrantRevocation{UserID: userID, ClientID: clientID, RevokedAt: revoked.UTC(), ExpiresAt: expires.UTC()}
	if completed.Valid {
		mark.CompletedAt = completed.Time.UTC()
	}
	return mark, nil
}

func (s *Store) DeleteUserClientAuthorizationCodes(ctx context.Context, userID theauth.ULID, clientID string) (int, error) {
	return s.affected(ctx, "delete user client authorization codes",
		`DELETE FROM oauth_authorization_codes WHERE user_id = ? AND `+exactClient, ulidToBytes(userID), clientID, clientID)
}

func (s *Store) RevokeUserClientRefreshTokens(ctx context.Context, userID theauth.ULID, clientID, reason string, at time.Time) (int, error) {
	return s.affected(ctx, "revoke user client refresh tokens", `
UPDATE oauth_refresh_tokens SET revoked_at = ?, revocation_note = ?
WHERE user_id = ? AND revoked_at IS NULL AND `+exactClient, timeUTC(at), reason, ulidToBytes(userID), clientID, clientID)
}

func (s *Store) affected(ctx context.Context, op, query string, args ...any) (int, error) {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("mysql: %s: %w", op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("mysql: %s: %w", op, err)
	}
	return int(n), nil
}

func (s *Store) UserClientTokenRefs(ctx context.Context, userID theauth.ULID, clientID string, now, issuedAfter time.Time) ([]theauth.OAuthTokenRef, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT parent_jti, issued_at FROM oauth_refresh_tokens
WHERE user_id = ? AND `+exactClient+` AND (expires_at > ? OR issued_at > ?)`,
		ulidToBytes(userID), clientID, clientID, timeUTC(now), timeUTC(issuedAfter))
	if err != nil {
		return nil, fmt.Errorf("mysql: user client token refs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.OAuthTokenRef
	for rows.Next() {
		var ref theauth.OAuthTokenRef
		if err := rows.Scan(&ref.JTI, &ref.IssuedAt); err != nil {
			return nil, fmt.Errorf("mysql: user client token refs: %w", err)
		}
		ref.IssuedAt = ref.IssuedAt.UTC()
		out = append(out, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: user client token refs: %w", err)
	}
	return out, nil
}

func (s *Store) RevokeOpaqueAccessTokensByJTI(ctx context.Context, clientID string, jtis []string, at time.Time) (int, error) {
	total := 0
	for len(jtis) > 0 {
		batch := jtis[:min(len(jtis), jtiBatch)]
		jtis = jtis[len(batch):]
		args := []any{timeUTC(at), clientID, clientID}
		for _, j := range batch {
			args = append(args, j)
		}
		n, err := s.affected(ctx, "revoke opaque access tokens by jti", `
UPDATE oauth_opaque_access_tokens SET revoked_at = ?
WHERE revoked_at IS NULL AND `+exactClient+` AND jti IN (?`+strings.Repeat(", ?", len(batch)-1)+`)`, args...)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// UserOAuthGrantEvidence reads codes, refresh tokens and device approvals. MySQL has no CIBA storage.
func (s *Store) UserOAuthGrantEvidence(ctx context.Context, userID theauth.ULID, now, issuedAfter time.Time) ([]theauth.OAuthGrantEvidence, error) {
	uid, at := ulidToBytes(userID), timeUTC(now)
	rows, err := s.db.QueryContext(ctx, `
SELECT client_id, TRUE, NULL FROM oauth_authorization_codes WHERE user_id = ? AND expires_at > ?
UNION ALL
SELECT client_id, revoked_at IS NULL AND expires_at > ?, issued_at FROM oauth_refresh_tokens
WHERE user_id = ? AND ((revoked_at IS NULL AND expires_at > ?) OR issued_at > ?)
UNION ALL
SELECT client_id, FALSE, COALESCE(decided_at, created_at) FROM device_authorizations
WHERE user_id = ? AND status <> 'denied' AND expires_at > ?`,
		uid, at, at, uid, at, timeUTC(issuedAfter), uid, at)
	if err != nil {
		return nil, fmt.Errorf("mysql: user oauth grant evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.OAuthGrantEvidence
	for rows.Next() {
		var (
			e      theauth.OAuthGrantEvidence
			issued sql.NullTime
		)
		if err := rows.Scan(&e.ClientID, &e.Pending, &issued); err != nil {
			return nil, fmt.Errorf("mysql: user oauth grant evidence: %w", err)
		}
		if !e.Pending && issued.Valid {
			e.IssuedAt = issued.Time.UTC()
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: user oauth grant evidence: %w", err)
	}
	return out, nil
}
