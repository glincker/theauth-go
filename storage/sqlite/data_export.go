package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var (
	_ theauth.SAMLIdentityListStorage = (*Store)(nil)
	_ theauth.KnownDeviceListStorage  = (*Store)(nil)
	_ theauth.EmailChangeListStorage  = (*Store)(nil)
)

// listRows runs a query and collects one value per row.
func listRows[T any](ctx context.Context, s *Store, op string, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, wrap(op, err)
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, wrap(op, err)
		}
		out = append(out, v)
	}
	return out, wrap(op, rows.Err())
}

// SAMLIdentitiesByUserID returns the user's SAML identities, oldest first.
func (s *Store) SAMLIdentitiesByUserID(ctx context.Context, userID theauth.ULID) ([]theauth.SAMLIdentity, error) {
	return listRows(ctx, s, "saml identities by user", scanSAMLIdentity,
		`SELECT `+samlIdentityCols+` FROM theauth_saml_identities WHERE user_id = ? ORDER BY created_at, id`, idStr(userID))
}

// ListKnownDevices returns the user's known devices, oldest first.
func (s *Store) ListKnownDevices(ctx context.Context, userID theauth.ULID) ([]theauth.KnownDeviceRecord, error) {
	return listRows(ctx, s, "list known devices", func(r scanner) (theauth.KnownDeviceRecord, error) {
		var first, last int64
		err := r.Scan(&first, &last)
		return theauth.KnownDeviceRecord{FirstSeenAt: fromMicro(first), LastSeenAt: fromMicro(last)}, err
	}, `SELECT created_at, last_seen_at FROM theauth_known_devices WHERE user_id = ? ORDER BY created_at`, idStr(userID))
}

// ListSigninReports returns the user's report links without their hashes, oldest first.
func (s *Store) ListSigninReports(ctx context.Context, userID theauth.ULID) ([]theauth.SigninReportRecord, error) {
	return listRows(ctx, s, "list signin reports", func(row scanner) (theauth.SigninReportRecord, error) {
		var (
			r                theauth.SigninReportRecord
			id               string
			created, expires int64
			used             sql.NullInt64
		)
		if err := row.Scan(&id, &r.UserAgent, &r.IPPrefix, &created, &expires, &used); err != nil {
			return r, err
		}
		var err error
		r.ID, err = parseID(id)
		r.UserID = userID
		r.CreatedAt, r.ExpiresAt, r.UsedAt = fromMicro(created), fromMicro(expires), fromNullMicro(used)
		return r, err
	}, `SELECT id, user_agent, ip_prefix, created_at, expires_at, used_at FROM theauth_signin_reports
WHERE user_id = ? ORDER BY created_at, id`, idStr(userID))
}

// ListPendingEmailChanges returns the user's live confirm records without their hashes.
func (s *Store) ListPendingEmailChanges(ctx context.Context, userID theauth.ULID, at time.Time) ([]theauth.EmailChangeRecord, error) {
	return listRows(ctx, s, "list pending email changes", func(row scanner) (theauth.EmailChangeRecord, error) {
		r, err := scanEmailChange(row)
		if err != nil {
			return theauth.EmailChangeRecord{}, err
		}
		r.TokenHash = nil
		return *r, nil
	}, `SELECT `+emailChangeCols+` FROM theauth_email_changes
WHERE user_id = ? AND kind = ? AND used_at IS NULL AND expires_at > ? ORDER BY created_at DESC`,
		idStr(userID), theauth.EmailChangeKindConfirm, toMicro(at))
}
