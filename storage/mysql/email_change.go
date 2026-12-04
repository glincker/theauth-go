package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.EmailChangeStorage = (*Store)(nil)

const emailChangeCols = `token_hash, id, user_id, kind, old_email, new_email, created_at, expires_at, used_at, old_email_verified_at, session_id, requested_at`

func scanEmailChange(row rowScanner) (*theauth.EmailChangeRecord, error) {
	var (
		r                theauth.EmailChangeRecord
		id, userID       []byte
		session          []byte
		created, expires time.Time
		used, verified   sql.NullTime
		requested        sql.NullTime
	)
	err := row.Scan(&r.TokenHash, &id, &userID, &r.Kind, &r.OldEmail, &r.NewEmail, &created, &expires, &used, &verified, &session, &requested)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.ID, r.UserID, r.SessionID = bytesToULID(id), bytesToULID(userID), bytesToULID(session)
	r.CreatedAt, r.ExpiresAt, r.UsedAt = created.UTC(), expires.UTC(), nullTimeToPtr(used)
	r.OldEmailVerifiedAt, r.RequestedAt = nullTimeToPtr(verified), nullTimeToPtr(requested)
	return &r, nil
}

func insertEmailChange(ctx context.Context, tx *sql.Tx, r theauth.EmailChangeRecord) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO email_changes (`+emailChangeCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nonNilBytes(r.TokenHash), ulidToBytes(r.ID), ulidToBytes(r.UserID), r.Kind, r.OldEmail, r.NewEmail,
		timeUTC(r.CreatedAt), timeUTC(r.ExpiresAt), timePtrToNull(r.UsedAt), timePtrToNull(r.OldEmailVerifiedAt), ulidToBytes(r.SessionID), timePtrToNull(r.RequestedAt))
	return err
}

// lockUser serialises email changes of one user and returns the stored address.
func lockUser(ctx context.Context, tx *sql.Tx, userID []byte) (string, error) {
	var addr string
	err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&addr)
	if errors.Is(err, sql.ErrNoRows) {
		return "", storage.ErrNotFound
	}
	return addr, err
}

func (s *Store) emailTx(ctx context.Context, op string, fn func(tx *sql.Tx) error) error {
	// Read committed avoids gap locks between users replacing their pending change.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("mysql: %s: %w", op, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return fmt.Errorf("mysql: %s: %w", op, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("mysql: %s: commit: %w", op, err)
	}
	return nil
}

// CreateEmailChange replaces the user's pending change.
func (s *Store) CreateEmailChange(ctx context.Context, r theauth.EmailChangeRecord) error {
	return s.emailTx(ctx, "create email change", func(tx *sql.Tx) error {
		uid := ulidToBytes(r.UserID)
		if _, err := lockUser(ctx, tx, uid); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_changes WHERE user_id = ? AND kind = ?`, uid, theauth.EmailChangeKindConfirm); err != nil {
			return err
		}
		return insertEmailChange(ctx, tx, r)
	})
}

// DeletePendingEmailChanges removes the user's confirm records.
func (s *Store) DeletePendingEmailChanges(ctx context.Context, userID theauth.ULID) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM email_changes WHERE user_id = ? AND kind = ?`,
		ulidToBytes(userID), theauth.EmailChangeKindConfirm)
	if err != nil {
		return 0, fmt.Errorf("mysql: delete pending email changes: %w", err)
	}
	return res.RowsAffected()
}

// CancelEmailChangeUndos removes the user's live undo records leading to newEmail and returns them.
// MySQL has no DELETE RETURNING, so the user lock keeps the read and the delete in step.
func (s *Store) CancelEmailChangeUndos(ctx context.Context, userID theauth.ULID, newEmail string, at time.Time) ([]theauth.EmailChangeRecord, error) {
	const where = ` WHERE user_id = ? AND kind = ? AND new_email = ? AND used_at IS NULL AND expires_at > ?`
	args := []any{ulidToBytes(userID), theauth.EmailChangeKindUndo, strings.ToLower(newEmail), timeUTC(at)}
	var removed []theauth.EmailChangeRecord
	err := s.emailTx(ctx, "cancel email change undos", func(tx *sql.Tx) error {
		if _, err := lockUser(ctx, tx, ulidToBytes(userID)); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+emailChangeCols+` FROM email_changes`+where+` FOR UPDATE`, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			r, err := scanEmailChange(rows)
			if err != nil {
				return err
			}
			removed = append(removed, *r)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM email_changes`+where, args...)
		return err
	})
	// An unknown user has nothing to cancel, as in the other stores.
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return removed, nil
}

// EmailChangeByTokenHash returns the record in any state.
func (s *Store) EmailChangeByTokenHash(ctx context.Context, tokenHash []byte) (*theauth.EmailChangeRecord, error) {
	r, err := scanEmailChange(s.db.QueryRowContext(ctx, `SELECT `+emailChangeCols+` FROM email_changes WHERE token_hash = ?`, nonNilBytes(tokenHash)))
	if err != nil {
		return nil, fmt.Errorf("mysql: email change by token hash: %w", err)
	}
	return r, nil
}

// spendEmailChange locks the owning user, then marks an unused, unexpired record of a kind used. It
// returns the record and the user's current address.
func spendEmailChange(ctx context.Context, tx *sql.Tx, tokenHash []byte, kind string, at time.Time) (*theauth.EmailChangeRecord, string, error) {
	var owner []byte
	err := tx.QueryRowContext(ctx, `SELECT user_id FROM email_changes WHERE token_hash = ?`, nonNilBytes(tokenHash)).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", storage.ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	current, err := lockUser(ctx, tx, owner)
	if err != nil {
		return nil, "", err
	}
	res, err := tx.ExecContext(ctx, `UPDATE email_changes SET used_at = ? WHERE token_hash = ? AND kind = ? AND used_at IS NULL AND expires_at > ?`,
		timeUTC(at), nonNilBytes(tokenHash), kind, timeUTC(at))
	if err != nil {
		return nil, "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, "", err
	}
	if n == 0 {
		return nil, "", storage.ErrNotFound
	}
	r, err := scanEmailChange(tx.QueryRowContext(ctx, `SELECT `+emailChangeCols+` FROM email_changes WHERE token_hash = ?`, nonNilBytes(tokenHash)))
	return r, current, err
}

// moveEmail rewrites the address and its verified state and drops the reset tokens and magic links.
func moveEmail(ctx context.Context, tx *sql.Tx, userID theauth.ULID, addr string, verified *time.Time, at time.Time, linked ...string) error {
	uid := ulidToBytes(userID)
	if _, err := tx.ExecContext(ctx, `UPDATE users SET email = ?, email_verified_at = ?, updated_at = ? WHERE id = ?`,
		strings.ToLower(addr), timePtrToNull(verified), timeUTC(at), uid); err != nil {
		if isMySQL1062(err) {
			return theauth.ErrEmailChangeAddressTaken
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM password_reset_tokens WHERE user_id = ?`, uid); err != nil {
		return err
	}
	for _, a := range linked {
		if _, err := tx.ExecContext(ctx, `DELETE FROM magic_links WHERE email = ?`, strings.ToLower(a)); err != nil {
			return err
		}
	}
	return nil
}

// ApplyEmailChange spends a confirm record and moves the user to the new address in one transaction.
func (s *Store) ApplyEmailChange(ctx context.Context, tokenHash []byte, at time.Time, undo *theauth.EmailChangeRecord) (*theauth.EmailChangeRecord, error) {
	var out *theauth.EmailChangeRecord
	err := s.emailTx(ctx, "apply email change", func(tx *sql.Tx) error {
		r, current, err := spendEmailChange(ctx, tx, tokenHash, theauth.EmailChangeKindConfirm, at)
		if err != nil {
			return err
		}
		if !strings.EqualFold(current, r.OldEmail) {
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
	err := s.emailTx(ctx, "revert email change", func(tx *sql.Tx) error {
		r, current, err := spendEmailChange(ctx, tx, tokenHash, theauth.EmailChangeKindUndo, at)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_changes WHERE user_id = ? AND token_hash <> ? AND (kind = ? OR created_at >= ?)`,
			ulidToBytes(r.UserID), nonNilBytes(tokenHash), theauth.EmailChangeKindConfirm, timeUTC(r.CreatedAt)); err != nil {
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
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM email_changes
WHERE old_email = ? AND kind = ? AND used_at IS NULL AND expires_at > ? AND user_id <> ?)`,
		strings.ToLower(email), theauth.EmailChangeKindUndo, timeUTC(at), ulidToBytes(except)).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("mysql: email reserved for undo: %w", err)
	}
	return held, nil
}

// EmailChangeIdentityManaged reports whether SAML or SCIM owns the user's address.
func (s *Store) EmailChangeIdentityManaged(ctx context.Context, userID theauth.ULID) (bool, error) {
	var managed bool
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(u.external_id, '') <> ''
OR EXISTS (SELECT 1 FROM saml_identities i WHERE i.user_id = u.id)
OR EXISTS (SELECT 1 FROM organization_members m JOIN scim_tokens t ON t.organization_id = m.organization_id
           WHERE m.user_id = u.id AND t.revoked_at IS NULL)
FROM users u WHERE u.id = ?`, ulidToBytes(userID)).Scan(&managed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, storage.ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("mysql: email change identity managed: %w", err)
	}
	return managed, nil
}

// DeleteExpiredEmailChanges removes records expired at or before the given time.
func (s *Store) DeleteExpiredEmailChanges(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM email_changes WHERE expires_at <= ?`, timeUTC(before))
	if err != nil {
		return 0, fmt.Errorf("mysql: delete expired email changes: %w", err)
	}
	return res.RowsAffected()
}
