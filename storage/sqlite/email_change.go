package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var _ theauth.EmailChangeStorage = (*Store)(nil)

const emailChangeCols = `token_hash, id, user_id, kind, old_email, new_email, created_at, expires_at, used_at, old_email_verified_at, session_id, requested_at`

func (s *Store) insertEmailChange(ctx context.Context, tx DBTX, r theauth.EmailChangeRecord) error {
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO theauth_email_changes (`+emailChangeCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		nonNilBytes(r.TokenHash), idStr(r.ID), idStr(r.UserID), r.Kind, r.OldEmail, r.NewEmail,
		toMicro(r.CreatedAt), toMicro(r.ExpiresAt), toNullMicro(r.UsedAt), toNullMicro(r.OldEmailVerifiedAt), idStr(r.SessionID), toNullMicro(r.RequestedAt))
	return err
}

func scanEmailChange(row interface{ Scan(...any) error }) (*theauth.EmailChangeRecord, error) {
	var (
		r                theauth.EmailChangeRecord
		id, userID       string
		session          string
		created, expires int64
		used, verified   sql.NullInt64
		requested        sql.NullInt64
	)
	err := row.Scan(&r.TokenHash, &id, &userID, &r.Kind, &r.OldEmail, &r.NewEmail, &created, &expires, &used, &verified, &session, &requested)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, theauth.ErrStorageNotFound
	}
	if err != nil {
		return nil, err
	}
	if r.ID, err = parseID(id); err != nil {
		return nil, err
	}
	if r.UserID, err = parseID(userID); err != nil {
		return nil, err
	}
	if r.SessionID, err = parseID(session); err != nil {
		return nil, err
	}
	r.CreatedAt, r.ExpiresAt, r.UsedAt = fromMicro(created), fromMicro(expires), fromNullMicro(used)
	r.OldEmailVerifiedAt, r.RequestedAt = fromNullMicro(verified), fromNullMicro(requested)
	return &r, nil
}

func (s *Store) emailChange(ctx context.Context, tx DBTX, tokenHash []byte) (*theauth.EmailChangeRecord, error) {
	return scanEmailChange(tx.QueryRowContext(ctx, s.q(`SELECT `+emailChangeCols+` FROM theauth_email_changes WHERE token_hash = ?`), nonNilBytes(tokenHash)))
}

// CreateEmailChange replaces the user's pending change.
func (s *Store) CreateEmailChange(ctx context.Context, r theauth.EmailChangeRecord) error {
	return s.inTx(ctx, "create email change", func(tx DBTX) error {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM theauth_email_changes WHERE user_id = ? AND kind = ?`),
			idStr(r.UserID), theauth.EmailChangeKindConfirm); err != nil {
			return err
		}
		return s.insertEmailChange(ctx, tx, r)
	})
}

// DeletePendingEmailChanges removes the user's confirm records.
func (s *Store) DeletePendingEmailChanges(ctx context.Context, userID theauth.ULID) (int64, error) {
	return s.deleteCount(ctx, "delete pending email changes",
		`DELETE FROM theauth_email_changes WHERE user_id = ? AND kind = ?`, idStr(userID), theauth.EmailChangeKindConfirm)
}

// CancelEmailChangeUndos removes the user's live undo records leading to newEmail and returns them.
func (s *Store) CancelEmailChangeUndos(ctx context.Context, userID theauth.ULID, newEmail string, at time.Time) ([]theauth.EmailChangeRecord, error) {
	var removed []theauth.EmailChangeRecord
	err := s.inTx(ctx, "cancel email change undos", func(tx DBTX) error {
		rows, err := tx.QueryContext(ctx, s.q(`DELETE FROM theauth_email_changes
WHERE user_id = ? AND kind = ? AND new_email = ? AND used_at IS NULL AND expires_at > ? RETURNING `+emailChangeCols),
			idStr(userID), theauth.EmailChangeKindUndo, newEmail, toMicro(at))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		removed = nil
		for rows.Next() {
			r, err := scanEmailChange(rows)
			if err != nil {
				return err
			}
			removed = append(removed, *r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}

// EmailChangeByTokenHash returns the record in any state.
func (s *Store) EmailChangeByTokenHash(ctx context.Context, tokenHash []byte) (*theauth.EmailChangeRecord, error) {
	r, err := s.emailChange(ctx, s.db, tokenHash)
	if err != nil {
		return nil, wrap("email change by token hash", err)
	}
	return r, nil
}

// spendEmailChange marks an unused, unexpired record of a kind used and returns it. The write comes
// first so the transaction holds the write lock before it reads.
func (s *Store) spendEmailChange(ctx context.Context, tx DBTX, tokenHash []byte, kind string, at time.Time) (*theauth.EmailChangeRecord, error) {
	res, err := tx.ExecContext(ctx, s.q(`UPDATE theauth_email_changes SET used_at = ?
WHERE token_hash = ? AND kind = ? AND used_at IS NULL AND expires_at > ?`), toMicro(at), nonNilBytes(tokenHash), kind, toMicro(at))
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, theauth.ErrStorageNotFound
	}
	return s.emailChange(ctx, tx, tokenHash)
}

// moveEmail rewrites the address and its verified state and drops the reset tokens and magic links.
func (s *Store) moveEmail(ctx context.Context, tx DBTX, userID theauth.ULID, addr string, verified *time.Time, at time.Time, linked ...string) error {
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE theauth_users SET email = ?, email_verified_at = ?, updated_at = ? WHERE id = ?`),
		addr, toNullMicro(verified), toMicro(at), idStr(userID)); err != nil {
		if isUniqueOn(err, "email") {
			return theauth.ErrEmailChangeAddressTaken
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM theauth_password_reset_tokens WHERE user_id = ?`), idStr(userID)); err != nil {
		return err
	}
	for _, a := range linked {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM theauth_magic_links WHERE email = ? COLLATE NOCASE`), a); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) userEmail(ctx context.Context, tx DBTX, userID theauth.ULID) (string, error) {
	var addr string
	err := tx.QueryRowContext(ctx, s.q(`SELECT email FROM theauth_users WHERE id = ?`), idStr(userID)).Scan(&addr)
	if errors.Is(err, sql.ErrNoRows) {
		return "", theauth.ErrStorageNotFound
	}
	return addr, err
}

// ApplyEmailChange spends a confirm record and moves the user to the new address in one transaction.
func (s *Store) ApplyEmailChange(ctx context.Context, tokenHash []byte, at time.Time, undo *theauth.EmailChangeRecord) (*theauth.EmailChangeRecord, error) {
	var out *theauth.EmailChangeRecord
	err := s.inTx(ctx, "apply email change", func(tx DBTX) error {
		r, err := s.spendEmailChange(ctx, tx, tokenHash, theauth.EmailChangeKindConfirm, at)
		if err != nil {
			return err
		}
		var one int
		err = tx.QueryRowContext(ctx, s.q(`SELECT 1 FROM theauth_users WHERE id = ? AND email = ? COLLATE NOCASE`),
			idStr(r.UserID), r.OldEmail).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return theauth.ErrStorageNotFound
		}
		if err != nil {
			return err
		}
		if err := s.moveEmail(ctx, tx, r.UserID, r.NewEmail, &at, at, r.OldEmail, r.NewEmail); err != nil {
			return err
		}
		if undo != nil {
			if err := s.insertEmailChange(ctx, tx, *undo); err != nil {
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
	err := s.inTx(ctx, "revert email change", func(tx DBTX) error {
		r, err := s.spendEmailChange(ctx, tx, tokenHash, theauth.EmailChangeKindUndo, at)
		if err != nil {
			return err
		}
		if previous, err = s.userEmail(ctx, tx, r.UserID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM theauth_email_changes
WHERE user_id = ? AND token_hash <> ? AND (kind = ? OR created_at >= ?)`),
			idStr(r.UserID), nonNilBytes(tokenHash), theauth.EmailChangeKindConfirm, toMicro(r.CreatedAt)); err != nil {
			return err
		}
		if err := s.moveEmail(ctx, tx, r.UserID, r.OldEmail, r.OldEmailVerifiedAt, at, r.OldEmail, r.NewEmail, previous); err != nil {
			return err
		}
		out = r
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return out, previous, nil
}

// EmailReservedForUndo reports whether a live undo record of another user holds the address.
func (s *Store) EmailReservedForUndo(ctx context.Context, email string, except theauth.ULID, at time.Time) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM theauth_email_changes
WHERE old_email = ? AND kind = ? AND used_at IS NULL AND expires_at > ? AND user_id <> ?`),
		email, theauth.EmailChangeKindUndo, toMicro(at), idStr(except)).Scan(&n)
	if err != nil {
		return false, wrap("email reserved for undo", err)
	}
	return n > 0, nil
}

// EmailChangeIdentityManaged reports whether SAML or SCIM owns the user's address.
func (s *Store) EmailChangeIdentityManaged(ctx context.Context, userID theauth.ULID) (bool, error) {
	var managed bool
	err := s.db.QueryRowContext(ctx, s.q(`SELECT u.external_id <> ''
OR EXISTS (SELECT 1 FROM theauth_saml_identities i WHERE i.user_id = u.id)
OR EXISTS (SELECT 1 FROM theauth_organization_members m JOIN theauth_scim_tokens t ON t.organization_id = m.organization_id
           WHERE m.user_id = u.id AND t.revoked_at IS NULL)
FROM theauth_users u WHERE u.id = ?`), idStr(userID)).Scan(&managed)
	if err != nil {
		return false, notFoundOr("email change identity managed", err)
	}
	return managed, nil
}

// DeleteExpiredEmailChanges removes records expired at or before the given time.
func (s *Store) DeleteExpiredEmailChanges(ctx context.Context, before time.Time) (int64, error) {
	return s.deleteCount(ctx, "delete expired email changes",
		`DELETE FROM theauth_email_changes WHERE expires_at <= ?`, toMicro(before))
}
