package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.PersistentSessionStorage = (*Store)(nil)

const familyCols = `id, user_id, session_id, generation, parent_generation, rerotated_from, verifier_hash, method,
auth_methods, auth_time, user_agent, ip, label, created_at, rotated_at, last_used_at, used_at, idle_timeout_seconds,
expires_at, forgotten_at, revoked_at, revoke_reason`

func scanFamily(row interface {
	Scan(dest ...interface{}) error
}) (theauth.SessionFamilyRecord, error) {
	var (
		f                          theauth.SessionFamilyRecord
		idB, userB, sessionB       []byte
		methodsJSON                []byte
		authTime, created, rotated time.Time
		lastUsed, expires          time.Time
		used, forgotten, revoked   sql.NullTime
		idle                       int64
	)
	err := row.Scan(&idB, &userB, &sessionB, &f.Generation, &f.ParentGeneration, &f.RerotatedFrom, &f.VerifierHash, &f.Method,
		&methodsJSON, &authTime, &f.UserAgent, &f.IP, &f.Label, &created, &rotated, &lastUsed, &used, &idle,
		&expires, &forgotten, &revoked, &f.RevokeReason)
	if err != nil {
		return f, err
	}
	f.ID, f.UserID, f.SessionID = bytesToULID(idB), bytesToULID(userB), bytesToULID(sessionB)
	if len(methodsJSON) > 0 {
		if err := json.Unmarshal(methodsJSON, &f.AuthMethods); err != nil {
			return f, fmt.Errorf("decode family auth methods: %w", err)
		}
	}
	f.AuthTime, f.CreatedAt = authTime.UTC(), created.UTC()
	f.RotatedAt, f.LastUsedAt, f.ExpiresAt = rotated.UTC(), lastUsed.UTC(), expires.UTC()
	f.UsedAt, f.ForgottenAt, f.RevokedAt = nullTimeToPtr(used), nullTimeToPtr(forgotten), nullTimeToPtr(revoked)
	f.IdleTimeout = time.Duration(idle) * time.Second
	return f, nil
}

type familyQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryFamilies(ctx context.Context, q familyQuerier, query string, args ...any) ([]theauth.SessionFamilyRecord, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.SessionFamilyRecord
	for rows.Next() {
		f, err := scanFamily(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) familyWhere(ctx context.Context, op, where string, args ...any) (*theauth.SessionFamilyRecord, error) {
	f, err := scanFamily(s.db.QueryRowContext(ctx, `SELECT `+familyCols+` FROM session_families WHERE `+where, args...))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("mysql: %s: %w", op, storage.ErrNotFound)
		}
		return nil, fmt.Errorf("mysql: %s: %w", op, err)
	}
	return &f, nil
}

func familyTimeVal(t *time.Time) any {
	if t == nil {
		return nil
	}
	return timeUTC(*t)
}

// CreateSessionFamily stores a family and its first token history row in one transaction.
func (s *Store) CreateSessionFamily(ctx context.Context, f theauth.SessionFamilyRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("mysql: create session family: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, `INSERT INTO session_families (`+familyCols+`)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ulidToBytes(f.ID), ulidToBytes(f.UserID), ulidToBytes(f.SessionID), f.Generation, f.ParentGeneration, f.RerotatedFrom,
		f.VerifierHash, f.Method, methodsJSONVal(f.AuthMethods), timeUTC(f.AuthTime), f.UserAgent, f.IP, f.Label,
		timeUTC(f.CreatedAt), timeUTC(f.RotatedAt), timeUTC(f.LastUsedAt), familyTimeVal(f.UsedAt),
		int64(f.IdleTimeout/time.Second), timeUTC(f.ExpiresAt), familyTimeVal(f.ForgottenAt), familyTimeVal(f.RevokedAt), f.RevokeReason)
	if err != nil {
		return fmt.Errorf("mysql: create session family: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO session_family_tokens (family_id, verifier_hash, generation, created_at) VALUES (?, ?, ?, ?)`,
		ulidToBytes(f.ID), f.VerifierHash, f.Generation, timeUTC(f.CreatedAt)); err != nil {
		return fmt.Errorf("mysql: create session family token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("mysql: create session family: %w", err)
	}
	return nil
}

// SessionFamilyByID returns the family with the given ID.
func (s *Store) SessionFamilyByID(ctx context.Context, id theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	return s.familyWhere(ctx, "session family by id", `id = ?`, ulidToBytes(id))
}

// SessionFamilyBySessionID returns the family whose current session is sessionID.
func (s *Store) SessionFamilyBySessionID(ctx context.Context, sessionID theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	// The previous session matches too, so revoking a session that was just rotated away still ends its device.
	return s.familyWhere(ctx, "session family by session id",
		`session_id = ? OR previous_session_id = ? ORDER BY CASE WHEN session_id = ? THEN 0 ELSE 1 END LIMIT 1`,
		ulidToBytes(sessionID), ulidToBytes(sessionID), ulidToBytes(sessionID))
}

// SessionFamilyTokenGeneration returns the generation of a hash in the family's history.
func (s *Store) SessionFamilyTokenGeneration(ctx context.Context, familyID theauth.ULID, verifierHash []byte) (int64, error) {
	var g int64
	err := s.db.QueryRowContext(ctx, `SELECT generation FROM session_family_tokens WHERE family_id = ? AND verifier_hash = ?`,
		ulidToBytes(familyID), verifierHash).Scan(&g)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("mysql: session family token generation: %w", storage.ErrNotFound)
		}
		return 0, fmt.Errorf("mysql: session family token generation: %w", err)
	}
	return g, nil
}

// AddSessionFamilyToken inserts a history row unless it already exists. A no-op duplicate
// update is used because INSERT IGNORE would also swallow foreign key failures.
func (s *Store) AddSessionFamilyToken(ctx context.Context, t theauth.SessionFamilyToken) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO session_family_tokens (family_id, verifier_hash, generation, created_at)
VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE generation = generation`,
		ulidToBytes(t.FamilyID), t.VerifierHash, t.Generation, timeUTC(t.CreatedAt))
	if err != nil {
		return fmt.Errorf("mysql: add session family token: %w", err)
	}
	return nil
}

// AdvanceSessionFamily rotates the family in one conditional UPDATE and reports whether it applied.
func (s *Store) AdvanceSessionFamily(ctx context.Context, in theauth.SessionFamilyAdvance) (bool, error) {
	at := timeUTC(in.At)
	set := `previous_session_id = session_id, generation = ?, parent_generation = ?, verifier_hash = ?, session_id = ?, user_agent = ?, ip = ?,
rotated_at = ?, last_used_at = ?, used_at = NULL, idle_timeout_seconds = ?, expires_at = ?`
	args := []any{
		in.FromGeneration + 1, in.ParentGeneration, in.VerifierHash, ulidToBytes(in.SessionID), in.UserAgent, in.IP,
		at, at, int64(in.IdleTimeout / time.Second), timeUTC(in.ExpiresAt),
	}
	where := `id = ? AND generation = ? AND revoked_at IS NULL AND forgotten_at IS NULL`
	if in.Rerotate {
		set += `, rerotated_from = ?`
		args = append(args, in.ParentGeneration)
	}
	args = append(args, ulidToBytes(in.FamilyID), in.FromGeneration)
	if in.Rerotate {
		where += ` AND rerotated_from <> ?`
		args = append(args, in.ParentGeneration)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE session_families SET `+set+` WHERE `+where, args...)
	n, err := rowsCount("advance session family", res, err)
	return n == 1, err
}

// MarkSessionFamilyUsed records the first use of the current generation.
func (s *Store) MarkSessionFamilyUsed(ctx context.Context, sessionID theauth.ULID, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE session_families SET used_at = ?, last_used_at = ?
WHERE session_id = ? AND revoked_at IS NULL AND used_at IS NULL`, timeUTC(at), timeUTC(at), ulidToBytes(sessionID))
	if err != nil {
		return fmt.Errorf("mysql: mark session family used: %w", err)
	}
	return nil
}

// familyMatches tells a no-op update from an unmatched one, since MySQL reports changed rows.
func (s *Store) familyMatches(ctx context.Context, op, where string, args ...any) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM session_families WHERE `+where, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("mysql: %s: %w", op, err)
	}
	return true, nil
}

// RebindSessionFamily moves an unrevoked family from session from to session to.
func (s *Store) RebindSessionFamily(ctx context.Context, familyID, from, to theauth.ULID) (bool, error) {
	const where = `id = ? AND session_id = ? AND revoked_at IS NULL`
	res, err := s.db.ExecContext(ctx, `UPDATE session_families SET previous_session_id = session_id, session_id = ? WHERE `+where,
		ulidToBytes(to), ulidToBytes(familyID), ulidToBytes(from))
	n, err := rowsCount("rebind session family", res, err)
	if err != nil || n == 1 || from != to {
		return n == 1, err
	}
	return s.familyMatches(ctx, "rebind session family", where, ulidToBytes(familyID), ulidToBytes(from))
}

// RevokeSessionFamily revokes the family, keeping any earlier revocation, and returns the row.
func (s *Store) RevokeSessionFamily(ctx context.Context, id theauth.ULID, reason string, at time.Time) (*theauth.SessionFamilyRecord, error) {
	if _, err := s.db.ExecContext(ctx, `UPDATE session_families SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`,
		timeUTC(at), reason, ulidToBytes(id)); err != nil {
		return nil, fmt.Errorf("mysql: revoke session family: %w", err)
	}
	return s.familyWhere(ctx, "revoke session family", `id = ?`, ulidToBytes(id))
}

// RevokeUserSessionFamilies revokes the user's families except keepSession's and returns those
// rows. They are locked first so the returned set is exactly what this call revoked.
func (s *Store) RevokeUserSessionFamilies(ctx context.Context, userID, keepSession theauth.ULID, reason string, at time.Time) ([]theauth.SessionFamilyRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("mysql: revoke user session families: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := `SELECT ` + familyCols + ` FROM session_families WHERE user_id = ? AND revoked_at IS NULL`
	args := []any{ulidToBytes(userID)}
	if keepSession != (theauth.ULID{}) {
		query += ` AND session_id <> ?`
		args = append(args, ulidToBytes(keepSession))
	}
	out, err := queryFamilies(ctx, tx, query+` FOR UPDATE`, args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: revoke user session families: %w", err)
	}
	for i := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE session_families SET revoked_at = ?, revoke_reason = ? WHERE id = ?`,
			timeUTC(at), reason, ulidToBytes(out[i].ID)); err != nil {
			return nil, fmt.Errorf("mysql: revoke user session families: %w", err)
		}
		revokedAt := timeUTC(at)
		out[i].RevokedAt, out[i].RevokeReason = &revokedAt, reason
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("mysql: revoke user session families: %w", err)
	}
	return out, nil
}

// ForgetSessionFamily sets ForgottenAt on an unrevoked family.
func (s *Store) ForgetSessionFamily(ctx context.Context, id theauth.ULID, at time.Time) (bool, error) {
	const where = `id = ? AND revoked_at IS NULL`
	res, err := s.db.ExecContext(ctx, `UPDATE session_families SET forgotten_at = COALESCE(forgotten_at, ?) WHERE `+where,
		timeUTC(at), ulidToBytes(id))
	n, err := rowsCount("forget session family", res, err)
	if err != nil || n == 1 {
		return n == 1, err
	}
	return s.familyMatches(ctx, "forget session family", where, ulidToBytes(id))
}

// RenameSessionFamily sets the family's label.
func (s *Store) RenameSessionFamily(ctx context.Context, id theauth.ULID, label string) error {
	return s.execOnRow(ctx, "rename session family", "session_families", id,
		`UPDATE session_families SET label = ? WHERE id = ?`, label, ulidToBytes(id))
}

// ListUserSessionFamilies returns the user's unrevoked families, newest first.
func (s *Store) ListUserSessionFamilies(ctx context.Context, userID theauth.ULID) ([]theauth.SessionFamilyRecord, error) {
	out, err := queryFamilies(ctx, s.db, `SELECT `+familyCols+
		` FROM session_families WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC, id DESC`, ulidToBytes(userID))
	if err != nil {
		return nil, fmt.Errorf("mysql: list user session families: %w", err)
	}
	return out, nil
}
