package sqlite

import (
	"context"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// connected_apps.go: connected apps over migration 0044.

var _ theauth.ConnectedAppStorage = (*Store)(nil)

// jtiBatch keeps an IN list well under the engine's bound parameter limit.
const jtiBatch = 500

func (s *Store) ListUserOAuthGrants(ctx context.Context, userID theauth.ULID, now time.Time) ([]theauth.OAuthGrantRow, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`
SELECT t.client_id, t.family_id, t.scope, t.resource,
	(SELECT MIN(f.issued_at) FROM theauth_oauth_refresh_tokens f WHERE f.family_id = t.family_id),
	t.issued_at, t.expires_at
FROM theauth_oauth_refresh_tokens t
WHERE t.user_id = ? AND t.revoked_at IS NULL AND t.expires_at > ?`), idStr(userID), toMicro(now))
	if err != nil {
		return nil, wrap("list user oauth grants", err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.OAuthGrantRow
	for rows.Next() {
		var (
			g                      theauth.OAuthGrantRow
			family, scope          string
			first, issued, expires int64
		)
		if err := rows.Scan(&g.ClientID, &family, &scope, &g.Resource, &first, &issued, &expires); err != nil {
			return nil, wrap("list user oauth grants", err)
		}
		if g.FamilyID, err = parseID(family); err != nil {
			return nil, wrap("list user oauth grants", err)
		}
		if g.Scope, err = asDecodeList(scope); err != nil {
			return nil, wrap("list user oauth grants", err)
		}
		g.FirstIssuedAt, g.IssuedAt, g.ExpiresAt = fromMicro(first), fromMicro(issued), fromMicro(expires)
		out = append(out, g)
	}
	return out, wrap("list user oauth grants", rows.Err())
}

func (s *Store) PutOAuthGrantRevocation(ctx context.Context, r theauth.OAuthGrantRevocation) error {
	// Opportunistic purge keeps the table bounded by live watermarks.
	if _, err := s.db.ExecContext(ctx, s.q(
		`DELETE FROM theauth_oauth_grant_revocations WHERE expires_at <= ?`), toMicro(time.Now())); err != nil {
		return wrap("put oauth grant revocation", err)
	}
	_, err := s.db.ExecContext(ctx, s.q(`
INSERT INTO theauth_oauth_grant_revocations (user_id, client_id, revoked_at, completed_at, expires_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (user_id, client_id) DO UPDATE SET
	revoked_at = MAX(revoked_at, excluded.revoked_at), completed_at = MAX(completed_at, excluded.completed_at),
	expires_at = MAX(expires_at, excluded.expires_at)`),
		idStr(r.UserID), r.ClientID, toMicro(r.RevokedAt), completedMicro(r.CompletedAt), toMicro(r.ExpiresAt))
	return wrap("put oauth grant revocation", err)
}

func (s *Store) OAuthGrantRevocationByUserClient(ctx context.Context, userID theauth.ULID, clientID string) (*theauth.OAuthGrantRevocation, error) {
	var revoked, completed, expires int64
	err := s.db.QueryRowContext(ctx, s.q(`
SELECT revoked_at, completed_at, expires_at FROM theauth_oauth_grant_revocations WHERE user_id = ? AND client_id = ?`),
		idStr(userID), clientID).Scan(&revoked, &completed, &expires)
	if err != nil {
		return nil, notFoundOr("oauth grant revocation", err)
	}
	mark := &theauth.OAuthGrantRevocation{UserID: userID, ClientID: clientID, RevokedAt: fromMicro(revoked), ExpiresAt: fromMicro(expires)}
	if completed != 0 {
		mark.CompletedAt = fromMicro(completed)
	}
	return mark, nil
}

func (s *Store) DeleteUserClientAuthorizationCodes(ctx context.Context, userID theauth.ULID, clientID string) (int, error) {
	res, err := s.db.ExecContext(ctx, s.q(
		`DELETE FROM theauth_oauth_authorization_codes WHERE user_id = ? AND client_id = ?`), idStr(userID), clientID)
	if err != nil {
		return 0, wrap("delete user client authorization codes", err)
	}
	n, err := res.RowsAffected()
	return int(n), wrap("delete user client authorization codes", err)
}

func (s *Store) RevokeUserClientRefreshTokens(ctx context.Context, userID theauth.ULID, clientID, reason string, at time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, s.q(`
UPDATE theauth_oauth_refresh_tokens SET revoked_at = ?, revocation_note = ?
WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL`), toMicro(at), reason, idStr(userID), clientID)
	if err != nil {
		return 0, wrap("revoke user client refresh tokens", err)
	}
	n, err := res.RowsAffected()
	return int(n), wrap("revoke user client refresh tokens", err)
}

func (s *Store) UserClientTokenRefs(ctx context.Context, userID theauth.ULID, clientID string, now, issuedAfter time.Time) ([]theauth.OAuthTokenRef, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`
SELECT parent_jti, issued_at FROM theauth_oauth_refresh_tokens
WHERE user_id = ? AND client_id = ? AND (expires_at > ? OR issued_at > ?)`),
		idStr(userID), clientID, toMicro(now), toMicro(issuedAfter))
	if err != nil {
		return nil, wrap("user client token refs", err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.OAuthTokenRef
	for rows.Next() {
		var (
			ref    theauth.OAuthTokenRef
			issued int64
		)
		if err := rows.Scan(&ref.JTI, &issued); err != nil {
			return nil, wrap("user client token refs", err)
		}
		ref.IssuedAt = fromMicro(issued)
		out = append(out, ref)
	}
	return out, wrap("user client token refs", rows.Err())
}

func (s *Store) RevokeOpaqueAccessTokensByJTI(ctx context.Context, clientID string, jtis []string, at time.Time) (int, error) {
	total := 0
	for len(jtis) > 0 {
		batch := jtis[:min(len(jtis), jtiBatch)]
		jtis = jtis[len(batch):]
		args := []any{toMicro(at), clientID}
		for _, j := range batch {
			args = append(args, j)
		}
		res, err := s.db.ExecContext(ctx, s.q(`
UPDATE theauth_oauth_opaque_access_tokens SET revoked_at = ?
WHERE client_id = ? AND revoked_at IS NULL AND jti IN (?`+strings.Repeat(", ?", len(batch)-1)+`)`), args...)
		if err != nil {
			return total, wrap("revoke opaque access tokens by jti", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, wrap("revoke opaque access tokens by jti", err)
		}
		total += int(n)
	}
	return total, nil
}

// completedMicro stores a revocation that has not finished as 0.
func completedMicro(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return toMicro(t)
}

func (s *Store) UserOAuthGrantEvidence(ctx context.Context, userID theauth.ULID, now, issuedAfter time.Time) ([]theauth.OAuthGrantEvidence, error) {
	uid, at := idStr(userID), toMicro(now)
	rows, err := s.db.QueryContext(ctx, s.q(`
SELECT client_id, 1, 0 FROM theauth_oauth_authorization_codes WHERE user_id = ? AND expires_at > ?
UNION ALL
SELECT client_id, CASE WHEN revoked_at IS NULL AND expires_at > ? THEN 1 ELSE 0 END, issued_at
FROM theauth_oauth_refresh_tokens WHERE user_id = ? AND ((revoked_at IS NULL AND expires_at > ?) OR issued_at > ?)
UNION ALL
SELECT client_id, 0, COALESCE(decided_at, created_at) FROM theauth_device_authorizations
WHERE user_id = ? AND status <> 'denied' AND expires_at > ?
UNION ALL
SELECT client_id, 0, created_at FROM theauth_backchannel_requests
WHERE user_id = ? AND status <> 'denied' AND expires_at > ?`),
		uid, at, at, uid, at, toMicro(issuedAfter), uid, at, uid, at)
	if err != nil {
		return nil, wrap("user oauth grant evidence", err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.OAuthGrantEvidence
	for rows.Next() {
		var (
			e       theauth.OAuthGrantEvidence
			pending bool
			issued  int64
		)
		if err := rows.Scan(&e.ClientID, &pending, &issued); err != nil {
			return nil, wrap("user oauth grant evidence", err)
		}
		if e.Pending = pending; !pending {
			e.IssuedAt = fromMicro(issued)
		}
		out = append(out, e)
	}
	return out, wrap("user oauth grant evidence", rows.Err())
}
