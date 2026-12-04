package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	_ theauth.SAMLIdentityListStorage = (*Store)(nil)
	_ theauth.KnownDeviceListStorage  = (*Store)(nil)
	_ theauth.EmailChangeListStorage  = (*Store)(nil)
)

// listRows runs a query and collects one value per row.
func listRows[T any](ctx context.Context, s *Store, op string, scan func(pgx.Row) (T, error), query string, args ...any) ([]T, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("postgres: %s: %w", op, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	return out, nil
}

// SAMLIdentitiesByUserID returns the user's SAML identities, oldest first.
func (s *Store) SAMLIdentitiesByUserID(ctx context.Context, userID theauth.ULID) ([]theauth.SAMLIdentity, error) {
	return listRows(ctx, s, "saml identities by user", func(row pgx.Row) (theauth.SAMLIdentity, error) {
		var (
			i                  theauth.SAMLIdentity
			id, conn           pgtype.UUID
			lastLogin, created pgtype.Timestamptz
		)
		err := row.Scan(&id, &conn, &i.NameID, &i.NameIDFormat, &lastLogin, &created)
		i.ID, i.ConnectionID, i.UserID = pgUUIDToULID(id), pgUUIDToULID(conn), userID
		i.LastLoginAt, i.CreatedAt = tsToTimePtr(lastLogin), tsToTime(created)
		return i, err
	}, `SELECT id, connection_id, name_id, name_id_format, last_login_at, created_at FROM saml_identities
WHERE user_id = $1 ORDER BY created_at, id`, ulidToPgUUID(userID))
}

// ListKnownDevices returns the user's known devices, oldest first.
func (s *Store) ListKnownDevices(ctx context.Context, userID theauth.ULID) ([]theauth.KnownDeviceRecord, error) {
	return listRows(ctx, s, "list known devices", func(row pgx.Row) (theauth.KnownDeviceRecord, error) {
		var first, last pgtype.Timestamptz
		err := row.Scan(&first, &last)
		return theauth.KnownDeviceRecord{FirstSeenAt: tsToTime(first), LastSeenAt: tsToTime(last)}, err
	}, `SELECT created_at, last_seen_at FROM known_devices WHERE user_id = $1 ORDER BY created_at`, ulidToPgUUID(userID))
}

// ListSigninReports returns the user's report links without their hashes, oldest first.
func (s *Store) ListSigninReports(ctx context.Context, userID theauth.ULID) ([]theauth.SigninReportRecord, error) {
	return listRows(ctx, s, "list signin reports", func(row pgx.Row) (theauth.SigninReportRecord, error) {
		var (
			r                      theauth.SigninReportRecord
			id                     pgtype.UUID
			created, expires, used pgtype.Timestamptz
		)
		err := row.Scan(&id, &r.UserAgent, &r.IPPrefix, &created, &expires, &used)
		r.ID, r.UserID = pgUUIDToULID(id), userID
		r.CreatedAt, r.ExpiresAt, r.UsedAt = tsToTime(created), tsToTime(expires), tsToTimePtr(used)
		return r, err
	}, `SELECT id, user_agent, ip_prefix, created_at, expires_at, used_at FROM signin_reports
WHERE user_id = $1 ORDER BY created_at, id`, ulidToPgUUID(userID))
}

// ListPendingEmailChanges returns the user's live confirm records without their hashes.
func (s *Store) ListPendingEmailChanges(ctx context.Context, userID theauth.ULID, at time.Time) ([]theauth.EmailChangeRecord, error) {
	return listRows(ctx, s, "list pending email changes", func(row pgx.Row) (theauth.EmailChangeRecord, error) {
		r, err := scanEmailChange(row)
		if err != nil {
			return theauth.EmailChangeRecord{}, err
		}
		r.TokenHash = nil
		return *r, nil
	}, `SELECT `+emailChangeCols+` FROM email_changes
WHERE user_id = $1 AND kind = $2 AND used_at IS NULL AND expires_at > $3 ORDER BY created_at DESC`,
		ulidToPgUUID(userID), theauth.EmailChangeKindConfirm, timeToTs(at))
}
