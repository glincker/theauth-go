package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var _ theauth.PersistentSessionStorage = (*Store)(nil)

const familyCols = `id, user_id, session_id, generation, parent_generation, rerotated_from, verifier_hash, method,
auth_methods, auth_time, user_agent, ip, label, created_at, rotated_at, last_used_at, used_at, idle_timeout_seconds,
expires_at, forgotten_at, revoked_at, revoke_reason`

func scanFamily(r scanner) (theauth.SessionFamilyRecord, error) {
	var (
		f                                  theauth.SessionFamilyRecord
		id, userID, sessionID              string
		methodsJSON                        sql.NullString
		authTime, created, rotated, usedLa int64
		idle, expires                      int64
		used, forgotten, revoked           sql.NullInt64
	)
	err := r.Scan(&id, &userID, &sessionID, &f.Generation, &f.ParentGeneration, &f.RerotatedFrom, &f.VerifierHash, &f.Method,
		&methodsJSON, &authTime, &f.UserAgent, &f.IP, &f.Label, &created, &rotated, &usedLa, &used, &idle,
		&expires, &forgotten, &revoked, &f.RevokeReason)
	if err != nil {
		return f, err
	}
	if f.ID, err = parseID(id); err != nil {
		return f, err
	}
	if f.UserID, err = parseID(userID); err != nil {
		return f, err
	}
	if f.SessionID, err = parseID(sessionID); err != nil {
		return f, err
	}
	if methodsJSON.Valid && methodsJSON.String != "" {
		if err := json.Unmarshal([]byte(methodsJSON.String), &f.AuthMethods); err != nil {
			return f, fmt.Errorf("decode family auth methods: %w", err)
		}
	}
	f.AuthTime, f.CreatedAt = fromMicro(authTime), fromMicro(created)
	f.RotatedAt, f.LastUsedAt, f.ExpiresAt = fromMicro(rotated), fromMicro(usedLa), fromMicro(expires)
	f.UsedAt, f.ForgottenAt, f.RevokedAt = fromNullMicro(used), fromNullMicro(forgotten), fromNullMicro(revoked)
	f.IdleTimeout = time.Duration(idle) * time.Second
	return f, nil
}

func (s *Store) queryFamilies(ctx context.Context, op, query string, args ...any) ([]theauth.SessionFamilyRecord, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, wrap(op, err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.SessionFamilyRecord
	for rows.Next() {
		f, err := scanFamily(rows)
		if err != nil {
			return nil, wrap(op, err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap(op, err)
	}
	return out, nil
}

// CreateSessionFamily stores a family and its first token history row in one transaction.
func (s *Store) CreateSessionFamily(ctx context.Context, f theauth.SessionFamilyRecord) error {
	return s.inTx(ctx, "create session family", func(tx DBTX) error {
		_, err := tx.ExecContext(ctx, s.q(`INSERT INTO theauth_session_families (`+familyCols+`)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			idStr(f.ID), idStr(f.UserID), idStr(f.SessionID), f.Generation, f.ParentGeneration, f.RerotatedFrom,
			nonNilBytes(f.VerifierHash), f.Method, methodsJSONVal(f.AuthMethods), toMicro(f.AuthTime), f.UserAgent, f.IP, f.Label,
			toMicro(f.CreatedAt), toMicro(f.RotatedAt), toMicro(f.LastUsedAt), toNullMicro(f.UsedAt),
			int64(f.IdleTimeout/time.Second), toMicro(f.ExpiresAt), toNullMicro(f.ForgottenAt), toNullMicro(f.RevokedAt), f.RevokeReason)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO theauth_session_family_tokens (family_id, verifier_hash, generation, created_at)
VALUES (?, ?, ?, ?)`), idStr(f.ID), nonNilBytes(f.VerifierHash), f.Generation, toMicro(f.CreatedAt))
		return err
	})
}

func (s *Store) familyWhere(ctx context.Context, op, where string, args ...any) (*theauth.SessionFamilyRecord, error) {
	f, err := scanFamily(s.db.QueryRowContext(ctx, s.q(`SELECT `+familyCols+` FROM theauth_session_families WHERE `+where), args...))
	if err != nil {
		return nil, notFoundOr(op, err)
	}
	return &f, nil
}

// SessionFamilyByID returns the family with the given ID.
func (s *Store) SessionFamilyByID(ctx context.Context, id theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	return s.familyWhere(ctx, "session family by id", `id = ?`, idStr(id))
}

// SessionFamilyBySessionID returns the family whose current session is sessionID.
func (s *Store) SessionFamilyBySessionID(ctx context.Context, sessionID theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	// The previous session matches too, so revoking a session that was just rotated away still ends its device.
	return s.familyWhere(ctx, "session family by session id",
		`session_id = ? OR previous_session_id = ? ORDER BY CASE WHEN session_id = ? THEN 0 ELSE 1 END LIMIT 1`,
		idStr(sessionID), idStr(sessionID), idStr(sessionID))
}

// SessionFamilyTokenGeneration returns the generation of a hash in the family's history.
func (s *Store) SessionFamilyTokenGeneration(ctx context.Context, familyID theauth.ULID, verifierHash []byte) (int64, error) {
	var g int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT generation FROM theauth_session_family_tokens WHERE family_id = ? AND verifier_hash = ?`),
		idStr(familyID), nonNilBytes(verifierHash)).Scan(&g)
	if err != nil {
		return 0, notFoundOr("session family token generation", err)
	}
	return g, nil
}

// AddSessionFamilyToken inserts a history row unless it already exists.
func (s *Store) AddSessionFamilyToken(ctx context.Context, t theauth.SessionFamilyToken) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO theauth_session_family_tokens (family_id, verifier_hash, generation, created_at)
VALUES (?, ?, ?, ?) ON CONFLICT (family_id, verifier_hash) DO NOTHING`),
		idStr(t.FamilyID), nonNilBytes(t.VerifierHash), t.Generation, toMicro(t.CreatedAt))
	return wrap("add session family token", err)
}

// AdvanceSessionFamily rotates the family in one conditional UPDATE and reports whether it applied.
func (s *Store) AdvanceSessionFamily(ctx context.Context, in theauth.SessionFamilyAdvance) (bool, error) {
	at := toMicro(in.At)
	set := `previous_session_id = session_id, generation = ?, parent_generation = ?, verifier_hash = ?, session_id = ?, user_agent = ?, ip = ?,
rotated_at = ?, last_used_at = ?, used_at = NULL, idle_timeout_seconds = ?, expires_at = ?`
	args := []any{
		in.FromGeneration + 1, in.ParentGeneration, nonNilBytes(in.VerifierHash), idStr(in.SessionID), in.UserAgent, in.IP,
		at, at, int64(in.IdleTimeout / time.Second), toMicro(in.ExpiresAt),
	}
	where := `id = ? AND generation = ? AND revoked_at IS NULL AND forgotten_at IS NULL`
	if in.Rerotate {
		set += `, rerotated_from = ?`
		args = append(args, in.ParentGeneration)
	}
	args = append(args, idStr(in.FamilyID), in.FromGeneration)
	if in.Rerotate {
		where += ` AND rerotated_from <> ?`
		args = append(args, in.ParentGeneration)
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_session_families SET `+set+` WHERE `+where), args...)
	n, err := rowsOrErr("advance session family", res, err)
	return n == 1, err
}

// MarkSessionFamilyUsed records the first use of the current generation.
func (s *Store) MarkSessionFamilyUsed(ctx context.Context, sessionID theauth.ULID, at time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_session_families SET used_at = ?, last_used_at = ?
WHERE session_id = ? AND revoked_at IS NULL AND used_at IS NULL`), toMicro(at), toMicro(at), idStr(sessionID))
	return wrap("mark session family used", err)
}

// RebindSessionFamily moves an unrevoked family from session from to session to.
func (s *Store) RebindSessionFamily(ctx context.Context, familyID, from, to theauth.ULID) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_session_families SET previous_session_id = session_id, session_id = ?
WHERE id = ? AND session_id = ? AND revoked_at IS NULL`), idStr(to), idStr(familyID), idStr(from))
	n, err := rowsOrErr("rebind session family", res, err)
	return n == 1, err
}

// RevokeSessionFamily revokes the family, keeping any earlier revocation, and returns the row.
func (s *Store) RevokeSessionFamily(ctx context.Context, id theauth.ULID, reason string, at time.Time) (*theauth.SessionFamilyRecord, error) {
	f, err := scanFamily(s.db.QueryRowContext(ctx, s.q(`UPDATE theauth_session_families SET
revoke_reason = CASE WHEN revoked_at IS NULL THEN ? ELSE revoke_reason END, revoked_at = COALESCE(revoked_at, ?)
WHERE id = ? RETURNING `+familyCols), reason, toMicro(at), idStr(id)))
	if err != nil {
		return nil, notFoundOr("revoke session family", err)
	}
	return &f, nil
}

// RevokeUserSessionFamilies revokes the user's families except keepSession's and returns those rows.
// A single UPDATE RETURNING avoids a read-then-write lock upgrade that can fail on SQLite.
func (s *Store) RevokeUserSessionFamilies(ctx context.Context, userID, keepSession theauth.ULID, reason string, at time.Time) ([]theauth.SessionFamilyRecord, error) {
	query := `UPDATE theauth_session_families SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND revoked_at IS NULL`
	args := []any{toMicro(at), reason, idStr(userID)}
	if keepSession != (theauth.ULID{}) {
		query += ` AND session_id <> ?`
		args = append(args, idStr(keepSession))
	}
	return s.queryFamilies(ctx, "revoke user session families", query+` RETURNING `+familyCols, args...)
}

// ForgetSessionFamily sets ForgottenAt on an unrevoked family.
func (s *Store) ForgetSessionFamily(ctx context.Context, id theauth.ULID, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_session_families SET forgotten_at = COALESCE(forgotten_at, ?)
WHERE id = ? AND revoked_at IS NULL`), toMicro(at), idStr(id))
	n, err := rowsOrErr("forget session family", res, err)
	return n == 1, err
}

// RenameSessionFamily sets the family's label.
func (s *Store) RenameSessionFamily(ctx context.Context, id theauth.ULID, label string) error {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_session_families SET label = ? WHERE id = ?`), label, idStr(id))
	if err != nil {
		return wrap("rename session family", err)
	}
	return requireRows("rename session family", res)
}

// ListUserSessionFamilies returns the user's unrevoked families, newest first.
func (s *Store) ListUserSessionFamilies(ctx context.Context, userID theauth.ULID) ([]theauth.SessionFamilyRecord, error) {
	return s.queryFamilies(ctx, "list user session families", `SELECT `+familyCols+
		` FROM theauth_session_families WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC, id DESC`, idStr(userID))
}
