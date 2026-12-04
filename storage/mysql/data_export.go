package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var (
	_ theauth.SAMLIdentityListStorage = (*Store)(nil)
	_ theauth.KnownDeviceListStorage  = (*Store)(nil)
	_ theauth.EmailChangeListStorage  = (*Store)(nil)
)

// listRows runs a query and collects one value per row.
func listRows[T any](ctx context.Context, s *Store, op string, scan func(rowScanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: %s: %w", op, err)
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("mysql: %s: %w", op, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: %s: %w", op, err)
	}
	return out, nil
}

// SAMLIdentitiesByUserID returns the user's SAML identities, oldest first.
func (s *Store) SAMLIdentitiesByUserID(ctx context.Context, userID theauth.ULID) ([]theauth.SAMLIdentity, error) {
	return listRows(ctx, s, "saml identities by user", func(row rowScanner) (theauth.SAMLIdentity, error) {
		var (
			i         theauth.SAMLIdentity
			id, conn  []byte
			lastLogin sql.NullTime
			created   time.Time
		)
		err := row.Scan(&id, &conn, &i.NameID, &i.NameIDFormat, &lastLogin, &created)
		i.ID, i.ConnectionID, i.UserID = bytesToULID(id), bytesToULID(conn), userID
		i.LastLoginAt, i.CreatedAt = nullTimeToPtr(lastLogin), created.UTC()
		return i, err
	}, `SELECT id, connection_id, name_id, name_id_format, last_login_at, created_at FROM saml_identities
WHERE user_id = ? ORDER BY created_at, id`, ulidToBytes(userID))
}

// ListKnownDevices returns the user's known devices, oldest first.
func (s *Store) ListKnownDevices(ctx context.Context, userID theauth.ULID) ([]theauth.KnownDeviceRecord, error) {
	return listRows(ctx, s, "list known devices", func(row rowScanner) (theauth.KnownDeviceRecord, error) {
		var first, last time.Time
		err := row.Scan(&first, &last)
		return theauth.KnownDeviceRecord{FirstSeenAt: first.UTC(), LastSeenAt: last.UTC()}, err
	}, `SELECT created_at, last_seen_at FROM known_devices WHERE user_id = ? ORDER BY created_at`, ulidToBytes(userID))
}

// ListSigninReports returns the user's report links without their hashes, oldest first.
func (s *Store) ListSigninReports(ctx context.Context, userID theauth.ULID) ([]theauth.SigninReportRecord, error) {
	return listRows(ctx, s, "list signin reports", func(row rowScanner) (theauth.SigninReportRecord, error) {
		var (
			r                theauth.SigninReportRecord
			id               []byte
			created, expires time.Time
			used             sql.NullTime
		)
		err := row.Scan(&id, &r.UserAgent, &r.IPPrefix, &created, &expires, &used)
		r.ID, r.UserID = bytesToULID(id), userID
		r.CreatedAt, r.ExpiresAt, r.UsedAt = created.UTC(), expires.UTC(), nullTimeToPtr(used)
		return r, err
	}, `SELECT id, user_agent, ip_prefix, created_at, expires_at, used_at FROM signin_reports
WHERE user_id = ? ORDER BY created_at, id`, ulidToBytes(userID))
}

// ListPendingEmailChanges returns the user's live confirm records without their hashes.
func (s *Store) ListPendingEmailChanges(ctx context.Context, userID theauth.ULID, at time.Time) ([]theauth.EmailChangeRecord, error) {
	return listRows(ctx, s, "list pending email changes", func(row rowScanner) (theauth.EmailChangeRecord, error) {
		r, err := scanEmailChange(row)
		if err != nil {
			return theauth.EmailChangeRecord{}, err
		}
		r.TokenHash = nil
		return *r, nil
	}, `SELECT `+emailChangeCols+` FROM email_changes
WHERE user_id = ? AND kind = ? AND used_at IS NULL AND expires_at > ? ORDER BY created_at DESC`,
		ulidToBytes(userID), theauth.EmailChangeKindConfirm, timeUTC(at))
}
