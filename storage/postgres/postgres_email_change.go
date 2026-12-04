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

var _ theauth.EmailChangeStorage = (*Store)(nil)

const emailChangeCols = `token_hash, id, user_id, kind, old_email, new_email, created_at, expires_at, used_at, old_email_verified_at, session_id, requested_at`

func scanEmailChange(row pgx.Row) (*theauth.EmailChangeRecord, error) {
	var (
		r                      theauth.EmailChangeRecord
		id, userID             pgtype.UUID
		created, expires, used pgtype.Timestamptz
		verified               pgtype.Timestamptz
		session                pgtype.UUID
		requested              pgtype.Timestamptz
	)
	err := row.Scan(&r.TokenHash, &id, &userID, &r.Kind, &r.OldEmail, &r.NewEmail, &created, &expires, &used, &verified, &session, &requested)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.ID, r.UserID, r.SessionID = pgUUIDToULID(id), pgUUIDToULID(userID), pgUUIDToULID(session)
	r.CreatedAt, r.ExpiresAt, r.UsedAt = tsToTime(created), tsToTime(expires), tsToTimePtr(used)
	r.OldEmailVerifiedAt, r.RequestedAt = tsToTimePtr(verified), tsToTimePtr(requested)
	return &r, nil
}

func insertEmailChange(ctx context.Context, tx pgx.Tx, r theauth.EmailChangeRecord) error {
	_, err := tx.Exec(ctx, `INSERT INTO email_changes (`+emailChangeCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		r.TokenHash, ulidToPgUUID(r.ID), ulidToPgUUID(r.UserID), r.Kind, r.OldEmail, r.NewEmail,
		timeToTs(r.CreatedAt), timeToTs(r.ExpiresAt), timePtrToTs(r.UsedAt), timePtrToTs(r.OldEmailVerifiedAt), ulidToPgUUID(r.SessionID), timePtrToTs(r.RequestedAt))
	return err
}

// lockUser serialises email changes of one user and returns the stored address.
func lockUser(ctx context.Context, tx pgx.Tx, userID theauth.ULID) (string, error) {
	var addr string
	err := tx.QueryRow(ctx, `SELECT email::text FROM users WHERE id = $1 FOR NO KEY UPDATE`, ulidToPgUUID(userID)).Scan(&addr)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", storage.ErrNotFound
	}
	return addr, err
}

func (s *Store) emailTx(ctx context.Context, op string, fn func(tx pgx.Tx) error) error {
	if err := pgx.BeginFunc(ctx, s.pool, fn); err != nil {
		return fmt.Errorf("postgres: %s: %w", op, err)
	}
	return nil
}

// CreateEmailChange replaces the user's pending change.
func (s *Store) CreateEmailChange(ctx context.Context, r theauth.EmailChangeRecord) error {
	return s.emailTx(ctx, "create email change", func(tx pgx.Tx) error {
		if _, err := lockUser(ctx, tx, r.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM email_changes WHERE user_id = $1 AND kind = $2`,
			ulidToPgUUID(r.UserID), theauth.EmailChangeKindConfirm); err != nil {
			return err
		}
		return insertEmailChange(ctx, tx, r)
	})
}

// DeletePendingEmailChanges removes the user's confirm records.
func (s *Store) DeletePendingEmailChanges(ctx context.Context, userID theauth.ULID) (int64, error) {
	return s.noticeExec(ctx, "delete pending email changes",
		`DELETE FROM email_changes WHERE user_id = $1 AND kind = $2`, ulidToPgUUID(userID), theauth.EmailChangeKindConfirm)
}

// CancelEmailChangeUndos removes the user's live undo records leading to newEmail and returns them.
func (s *Store) CancelEmailChangeUndos(ctx context.Context, userID theauth.ULID, newEmail string, at time.Time) ([]theauth.EmailChangeRecord, error) {
	rows, err := s.pool.Query(ctx,
		`DELETE FROM email_changes WHERE user_id = $1 AND kind = $2 AND new_email = $3::citext AND used_at IS NULL AND expires_at > $4 RETURNING `+emailChangeCols,
		ulidToPgUUID(userID), theauth.EmailChangeKindUndo, newEmail, timeToTs(at))
	if err != nil {
		return nil, fmt.Errorf("postgres: cancel email change undos: %w", err)
	}
	defer rows.Close()
	var removed []theauth.EmailChangeRecord
	for rows.Next() {
		r, err := scanEmailChange(rows)
		if err != nil {
			return nil, fmt.Errorf("postgres: cancel email change undos: %w", err)
		}
		removed = append(removed, *r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: cancel email change undos: %w", err)
	}
	return removed, nil
}

// EmailChangeByTokenHash returns the record in any state.
func (s *Store) EmailChangeByTokenHash(ctx context.Context, tokenHash []byte) (*theauth.EmailChangeRecord, error) {
	r, err := scanEmailChange(s.pool.QueryRow(ctx, `SELECT `+emailChangeCols+` FROM email_changes WHERE token_hash = $1`, tokenHash))
	if err != nil {
		return nil, fmt.Errorf("postgres: email change by token hash: %w", err)
	}
	return r, nil
}

// spendEmailChange locks the owning user, then marks an unused, unexpired record of a kind used. It
// returns the record and the user's current address.
func spendEmailChange(ctx context.Context, tx pgx.Tx, tokenHash []byte, kind string, at time.Time) (*theauth.EmailChangeRecord, string, error) {
	var owner pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT user_id FROM email_changes WHERE token_hash = $1`, tokenHash).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", storage.ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	current, err := lockUser(ctx, tx, pgUUIDToULID(owner))
	if err != nil {
		return nil, "", err
	}
	r, err := scanEmailChange(tx.QueryRow(ctx, `UPDATE email_changes SET used_at = $1
WHERE token_hash = $2 AND kind = $3 AND used_at IS NULL AND expires_at > $1 RETURNING `+emailChangeCols, timeToTs(at), tokenHash, kind))
	return r, current, err
}

// moveEmail rewrites the address and its verified state and drops the reset tokens and magic links.
func moveEmail(ctx context.Context, tx pgx.Tx, userID theauth.ULID, addr string, verified *time.Time, at time.Time, linked ...string) error {
	uid := ulidToPgUUID(userID)
	if _, err := tx.Exec(ctx, `UPDATE users SET email = $1, email_verified_at = $2, updated_at = $3 WHERE id = $4`,
		addr, timePtrToTs(verified), timeToTs(at), uid); err != nil {
		if isUniqueViolation(err, "") {
			return theauth.ErrEmailChangeAddressTaken
		}
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM password_reset_tokens WHERE user_id = $1`, uid); err != nil {
		return err
	}
	for _, a := range linked {
		if _, err := tx.Exec(ctx, `DELETE FROM magic_links WHERE email = $1::citext`, a); err != nil {
			return err
		}
	}
	return nil
}

// ApplyEmailChange spends a confirm record and moves the user to the new address in one transaction.
func (s *Store) ApplyEmailChange(ctx context.Context, tokenHash []byte, at time.Time, undo *theauth.EmailChangeRecord) (*theauth.EmailChangeRecord, error) {
	var out *theauth.EmailChangeRecord
	err := s.emailTx(ctx, "apply email change", func(tx pgx.Tx) error {
		r, _, err := spendEmailChange(ctx, tx, tokenHash, theauth.EmailChangeKindConfirm, at)
		if err != nil {
			return err
		}
		var same bool
		if err := tx.QueryRow(ctx, `SELECT email = $1::citext FROM users WHERE id = $2`, r.OldEmail, ulidToPgUUID(r.UserID)).Scan(&same); err != nil {
			return err
		}
		if !same {
			return storage.ErrNotFound
		}
		if err := moveEmail(ctx, tx, r.UserID, r.NewEmail, &at, at, r.OldEmail, r.NewEmail); err != nil {
			return err
		}
		if undo != nil {
			if err := insertEmailChange(ctx, tx, *undo); err != nil {
				return err
			}
		}
		out = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RevertEmailChange spends an undo record and restores the old address in one transaction.
func (s *Store) RevertEmailChange(ctx context.Context, tokenHash []byte, at time.Time) (*theauth.EmailChangeRecord, string, error) {
	var out *theauth.EmailChangeRecord
	var previous string
	err := s.emailTx(ctx, "revert email change", func(tx pgx.Tx) error {
		r, current, err := spendEmailChange(ctx, tx, tokenHash, theauth.EmailChangeKindUndo, at)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM email_changes WHERE user_id = $1 AND token_hash <> $2 AND (kind = $3 OR created_at >= $4)`,
			ulidToPgUUID(r.UserID), tokenHash, theauth.EmailChangeKindConfirm, timeToTs(r.CreatedAt)); err != nil {
			return err
		}
		if err := moveEmail(ctx, tx, r.UserID, r.OldEmail, r.OldEmailVerifiedAt, at, r.OldEmail, r.NewEmail, current); err != nil {
			return err
		}
		out, previous = r, current
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return out, previous, nil
}

// EmailReservedForUndo reports whether a live undo record of another user holds the address.
func (s *Store) EmailReservedForUndo(ctx context.Context, email string, except theauth.ULID, at time.Time) (bool, error) {
	var held bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM email_changes
WHERE old_email = $1::citext AND kind = $2 AND used_at IS NULL AND expires_at > $3 AND user_id <> $4)`,
		email, theauth.EmailChangeKindUndo, timeToTs(at), ulidToPgUUID(except)).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("postgres: email reserved for undo: %w", err)
	}
	return held, nil
}

// EmailChangeIdentityManaged reports whether SAML or SCIM owns the user's address.
func (s *Store) EmailChangeIdentityManaged(ctx context.Context, userID theauth.ULID) (bool, error) {
	var managed bool
	err := s.pool.QueryRow(ctx, `SELECT u.external_id <> ''
OR EXISTS (SELECT 1 FROM saml_identities i WHERE i.user_id = u.id)
OR EXISTS (SELECT 1 FROM organization_members m JOIN scim_tokens t ON t.organization_id = m.organization_id
           WHERE m.user_id = u.id AND t.revoked_at IS NULL)
FROM users u WHERE u.id = $1`, ulidToPgUUID(userID)).Scan(&managed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, storage.ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("postgres: email change identity managed: %w", err)
	}
	return managed, nil
}

// DeleteExpiredEmailChanges removes records expired at or before the given time.
func (s *Store) DeleteExpiredEmailChanges(ctx context.Context, before time.Time) (int64, error) {
	return s.noticeExec(ctx, "delete expired email changes",
		`DELETE FROM email_changes WHERE expires_at <= $1`, timeToTs(before))
}
