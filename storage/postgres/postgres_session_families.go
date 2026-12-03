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

var _ theauth.PersistentSessionStorage = (*Store)(nil)

const familyCols = `id, user_id, session_id, generation, parent_generation, rerotated_from, verifier_hash, method,
auth_methods, auth_time, user_agent, ip, label, created_at, rotated_at, last_used_at, used_at, idle_timeout_seconds,
expires_at, forgotten_at, revoked_at, revoke_reason`

func scanFamily(r pgx.Row) (theauth.SessionFamilyRecord, error) {
	var (
		f                          theauth.SessionFamilyRecord
		id, userID, sessionID      pgtype.UUID
		authTime, created, rotated pgtype.Timestamptz
		lastUsed, used, expires    pgtype.Timestamptz
		forgotten, revoked         pgtype.Timestamptz
		idle                       int64
	)
	err := r.Scan(&id, &userID, &sessionID, &f.Generation, &f.ParentGeneration, &f.RerotatedFrom, &f.VerifierHash, &f.Method,
		&f.AuthMethods, &authTime, &f.UserAgent, &f.IP, &f.Label, &created, &rotated, &lastUsed, &used, &idle,
		&expires, &forgotten, &revoked, &f.RevokeReason)
	if err != nil {
		return f, err
	}
	f.ID, f.UserID, f.SessionID = pgUUIDToULID(id), pgUUIDToULID(userID), pgUUIDToULID(sessionID)
	f.AuthTime, f.CreatedAt = tsToTime(authTime), tsToTime(created)
	f.RotatedAt, f.LastUsedAt, f.ExpiresAt = tsToTime(rotated), tsToTime(lastUsed), tsToTime(expires)
	f.UsedAt, f.ForgottenAt, f.RevokedAt = tsToTimePtr(used), tsToTimePtr(forgotten), tsToTimePtr(revoked)
	f.IdleTimeout = time.Duration(idle) * time.Second
	return f, nil
}

func (s *Store) queryFamilies(ctx context.Context, op, query string, args ...any) ([]theauth.SessionFamilyRecord, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	defer rows.Close()
	var out []theauth.SessionFamilyRecord
	for rows.Next() {
		f, err := scanFamily(rows)
		if err != nil {
			return nil, fmt.Errorf("postgres: %s: %w", op, err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	return out, nil
}

func (s *Store) familyRow(ctx context.Context, op, query string, args ...any) (*theauth.SessionFamilyRecord, error) {
	f, err := scanFamily(s.pool.QueryRow(ctx, query, args...))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("postgres: %s: %w", op, storage.ErrNotFound)
		}
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	return &f, nil
}

// CreateSessionFamily stores a family and its first token history row in one transaction.
func (s *Store) CreateSessionFamily(ctx context.Context, f theauth.SessionFamilyRecord) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO session_families (`+familyCols+`)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)`,
			ulidToPgUUID(f.ID), ulidToPgUUID(f.UserID), ulidToPgUUID(f.SessionID), f.Generation, f.ParentGeneration, f.RerotatedFrom,
			f.VerifierHash, f.Method, methodsOrNil(f.AuthMethods), timeToTs(f.AuthTime), f.UserAgent, f.IP, f.Label,
			timeToTs(f.CreatedAt), timeToTs(f.RotatedAt), timeToTs(f.LastUsedAt), timePtrToTs(f.UsedAt),
			int64(f.IdleTimeout/time.Second), timeToTs(f.ExpiresAt), timePtrToTs(f.ForgottenAt), timePtrToTs(f.RevokedAt), f.RevokeReason); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO session_family_tokens (family_id, verifier_hash, generation, created_at) VALUES ($1, $2, $3, $4)`,
			ulidToPgUUID(f.ID), f.VerifierHash, f.Generation, timeToTs(f.CreatedAt))
		return err
	})
	if err != nil {
		return fmt.Errorf("postgres: create session family: %w", err)
	}
	return nil
}

// SessionFamilyByID returns the family with the given ID.
func (s *Store) SessionFamilyByID(ctx context.Context, id theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	return s.familyRow(ctx, "session family by id", `SELECT `+familyCols+` FROM session_families WHERE id = $1`, ulidToPgUUID(id))
}

// SessionFamilyBySessionID returns the family whose current session is sessionID.
func (s *Store) SessionFamilyBySessionID(ctx context.Context, sessionID theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	return s.familyRow(ctx, "session family by session id",
		// The previous session matches too, so revoking a session that was just rotated away still ends its device.
		`SELECT `+familyCols+` FROM session_families WHERE session_id = $1 OR previous_session_id = $1
ORDER BY (session_id = $1) DESC LIMIT 1`, ulidToPgUUID(sessionID))
}

// SessionFamilyTokenGeneration returns the generation of a hash in the family's history.
func (s *Store) SessionFamilyTokenGeneration(ctx context.Context, familyID theauth.ULID, verifierHash []byte) (int64, error) {
	var g int64
	err := s.pool.QueryRow(ctx, `SELECT generation FROM session_family_tokens WHERE family_id = $1 AND verifier_hash = $2`,
		ulidToPgUUID(familyID), verifierHash).Scan(&g)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, fmt.Errorf("postgres: session family token generation: %w", storage.ErrNotFound)
		}
		return 0, fmt.Errorf("postgres: session family token generation: %w", err)
	}
	return g, nil
}

// AddSessionFamilyToken inserts a history row unless it already exists.
func (s *Store) AddSessionFamilyToken(ctx context.Context, t theauth.SessionFamilyToken) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO session_family_tokens (family_id, verifier_hash, generation, created_at)
VALUES ($1, $2, $3, $4) ON CONFLICT (family_id, verifier_hash) DO NOTHING`,
		ulidToPgUUID(t.FamilyID), t.VerifierHash, t.Generation, timeToTs(t.CreatedAt))
	if err != nil {
		return fmt.Errorf("postgres: add session family token: %w", err)
	}
	return nil
}

// AdvanceSessionFamily rotates the family in one conditional UPDATE and reports whether it applied.
func (s *Store) AdvanceSessionFamily(ctx context.Context, in theauth.SessionFamilyAdvance) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE session_families SET previous_session_id = session_id, generation = $2::bigint + 1, parent_generation = $3::bigint, verifier_hash = $4, session_id = $5,
user_agent = $6, ip = $7, rotated_at = $8, last_used_at = $8, used_at = NULL, idle_timeout_seconds = $9, expires_at = $10,
rerotated_from = CASE WHEN $11::boolean THEN $3::bigint ELSE rerotated_from END
WHERE id = $1 AND generation = $2::bigint AND revoked_at IS NULL AND forgotten_at IS NULL
AND (NOT $11::boolean OR rerotated_from <> $3::bigint)`,
		ulidToPgUUID(in.FamilyID), in.FromGeneration, in.ParentGeneration, in.VerifierHash, ulidToPgUUID(in.SessionID),
		in.UserAgent, in.IP, timeToTs(in.At), int64(in.IdleTimeout/time.Second), timeToTs(in.ExpiresAt), in.Rerotate)
	if err != nil {
		return false, fmt.Errorf("postgres: advance session family: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// MarkSessionFamilyUsed records the first use of the current generation.
func (s *Store) MarkSessionFamilyUsed(ctx context.Context, sessionID theauth.ULID, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE session_families SET used_at = $2, last_used_at = $2
WHERE session_id = $1 AND revoked_at IS NULL AND used_at IS NULL`, ulidToPgUUID(sessionID), timeToTs(at))
	if err != nil {
		return fmt.Errorf("postgres: mark session family used: %w", err)
	}
	return nil
}

// RebindSessionFamily moves an unrevoked family from session from to session to.
func (s *Store) RebindSessionFamily(ctx context.Context, familyID, from, to theauth.ULID) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE session_families SET previous_session_id = session_id, session_id = $3 WHERE id = $1 AND session_id = $2 AND revoked_at IS NULL`,
		ulidToPgUUID(familyID), ulidToPgUUID(from), ulidToPgUUID(to))
	if err != nil {
		return false, fmt.Errorf("postgres: rebind session family: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RevokeSessionFamily revokes the family, keeping any earlier revocation, and returns the row.
func (s *Store) RevokeSessionFamily(ctx context.Context, id theauth.ULID, reason string, at time.Time) (*theauth.SessionFamilyRecord, error) {
	return s.familyRow(ctx, "revoke session family", `UPDATE session_families SET
revoke_reason = CASE WHEN revoked_at IS NULL THEN $2 ELSE revoke_reason END, revoked_at = COALESCE(revoked_at, $3)
WHERE id = $1 RETURNING `+familyCols, ulidToPgUUID(id), reason, timeToTs(at))
}

// RevokeUserSessionFamilies revokes the user's families except keepSession's and returns those rows.
func (s *Store) RevokeUserSessionFamilies(ctx context.Context, userID, keepSession theauth.ULID, reason string, at time.Time) ([]theauth.SessionFamilyRecord, error) {
	query := `UPDATE session_families SET revoked_at = $2, revoke_reason = $3 WHERE user_id = $1 AND revoked_at IS NULL`
	args := []any{ulidToPgUUID(userID), timeToTs(at), reason}
	if keepSession != (theauth.ULID{}) {
		query += ` AND session_id <> $4`
		args = append(args, ulidToPgUUID(keepSession))
	}
	return s.queryFamilies(ctx, "revoke user session families", query+` RETURNING `+familyCols, args...)
}

// ForgetSessionFamily sets ForgottenAt on an unrevoked family.
func (s *Store) ForgetSessionFamily(ctx context.Context, id theauth.ULID, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE session_families SET forgotten_at = COALESCE(forgotten_at, $2) WHERE id = $1 AND revoked_at IS NULL`,
		ulidToPgUUID(id), timeToTs(at))
	if err != nil {
		return false, fmt.Errorf("postgres: forget session family: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RenameSessionFamily sets the family's label.
func (s *Store) RenameSessionFamily(ctx context.Context, id theauth.ULID, label string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE session_families SET label = $2 WHERE id = $1`, ulidToPgUUID(id), label)
	if err != nil {
		return fmt.Errorf("postgres: rename session family: %w", err)
	}
	return requireOne("rename session family", tag.RowsAffected())
}

// ListUserSessionFamilies returns the user's unrevoked families, newest first.
func (s *Store) ListUserSessionFamilies(ctx context.Context, userID theauth.ULID) ([]theauth.SessionFamilyRecord, error) {
	return s.queryFamilies(ctx, "list user session families", `SELECT `+familyCols+
		` FROM session_families WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC`, ulidToPgUUID(userID))
}
