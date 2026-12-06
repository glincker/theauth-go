package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var _ theauth.SSODomainStorage = (*Store)(nil)

const ssoDomainCols = `id, connection_id, domain, token, created_at, verified_at, last_checked_at, failed_checks`

func scanSSODomain(r scanner) (theauth.SSODomain, error) {
	var (
		d                 theauth.SSODomain
		id, conn          string
		created           int64
		verified, checked sql.NullInt64
	)
	if err := r.Scan(&id, &conn, &d.Domain, &d.Token, &created, &verified, &checked, &d.FailedChecks); err != nil {
		return theauth.SSODomain{}, err
	}
	var err error
	if d.ID, err = parseID(id); err != nil {
		return theauth.SSODomain{}, err
	}
	if d.ConnectionID, err = parseID(conn); err != nil {
		return theauth.SSODomain{}, err
	}
	d.CreatedAt, d.VerifiedAt, d.LastCheckedAt = fromMicro(created), fromNullMicro(verified), fromNullMicro(checked)
	return d, nil
}

func (s *Store) ssoDomains(ctx context.Context, op, query string, args ...any) ([]theauth.SSODomain, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, wrap(op, err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.SSODomain
	for rows.Next() {
		d, err := scanSSODomain(rows)
		if err != nil {
			return nil, wrap(op, err)
		}
		out = append(out, d)
	}
	return out, wrap(op, rows.Err())
}

// CreateSSODomain stores a claim on an existing connection.
func (s *Store) CreateSSODomain(ctx context.Context, d theauth.SSODomain) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO theauth_sso_domains (`+ssoDomainCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		idStr(d.ID), idStr(d.ConnectionID), d.Domain, d.Token, toMicro(d.CreatedAt),
		toNullMicro(d.VerifiedAt), toNullMicro(d.LastCheckedAt), d.FailedChecks)
	if isUniqueOn(err, "connection_id") {
		return theauth.ErrSSODomainExists
	}
	if isUniqueOn(err, "sso_domains.domain") {
		return theauth.ErrSSODomainTaken
	}
	return wrap("create sso domain", err)
}

// SSODomainByID returns one claim.
func (s *Store) SSODomainByID(ctx context.Context, id theauth.ULID) (*theauth.SSODomain, error) {
	d, err := scanSSODomain(s.db.QueryRowContext(ctx, s.q(`SELECT `+ssoDomainCols+` FROM theauth_sso_domains WHERE id = ?`), idStr(id)))
	if err != nil {
		return nil, notFoundOr("sso domain by id", err)
	}
	return &d, nil
}

// SSODomainsByConnection returns the connection's claims ordered by domain.
func (s *Store) SSODomainsByConnection(ctx context.Context, connectionID theauth.ULID) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains by connection",
		`SELECT `+ssoDomainCols+` FROM theauth_sso_domains WHERE connection_id = ? ORDER BY domain`, idStr(connectionID))
}

// SSODomainsByName returns every claim on a domain, the verified one first.
func (s *Store) SSODomainsByName(ctx context.Context, domain string) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains by name",
		`SELECT `+ssoDomainCols+` FROM theauth_sso_domains WHERE domain = ? ORDER BY (verified_at IS NULL), created_at, id`, domain)
}

// MarkSSODomainVerified records a successful proof.
func (s *Store) MarkSSODomainVerified(ctx context.Context, id theauth.ULID, at time.Time) (theauth.SSODomain, error) {
	d, err := scanSSODomain(s.db.QueryRowContext(ctx, s.q(`UPDATE theauth_sso_domains
SET verified_at = COALESCE(verified_at, ?), last_checked_at = ?, failed_checks = 0 WHERE id = ?
RETURNING `+ssoDomainCols), toMicro(at), toMicro(at), idStr(id)))
	if isUniqueOn(err, "sso_domains.domain") {
		return theauth.SSODomain{}, theauth.ErrSSODomainTaken
	}
	if err != nil {
		return theauth.SSODomain{}, notFoundOr("mark sso domain verified", err)
	}
	return d, nil
}

// SSODomainsDueForRecheck returns the verified claims last checked at or before checkedBefore.
func (s *Store) SSODomainsDueForRecheck(ctx context.Context, checkedBefore time.Time) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains due", `SELECT `+ssoDomainCols+` FROM theauth_sso_domains
WHERE verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at <= ?) ORDER BY id`, toMicro(checkedBefore))
}

// ClaimSSODomainRecheck takes a due claim for one checker.
func (s *Store) ClaimSSODomainRecheck(ctx context.Context, id theauth.ULID, checkedBefore, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_sso_domains SET last_checked_at = ?
WHERE id = ? AND verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at <= ?)`),
		toMicro(at), idStr(id), toMicro(checkedBefore))
	if err != nil {
		return false, wrap("claim sso domain recheck", err)
	}
	n, err := res.RowsAffected()
	return n == 1, wrap("claim sso domain recheck", err)
}

// RecordSSODomainFailure counts a failed recheck and clears verification at grace.
func (s *Store) RecordSSODomainFailure(ctx context.Context, id theauth.ULID, grace int) (theauth.SSODomain, bool, error) {
	d, err := scanSSODomain(s.db.QueryRowContext(ctx, s.q(`UPDATE theauth_sso_domains
SET failed_checks = failed_checks + 1,
    verified_at = CASE WHEN failed_checks + 1 >= ? THEN NULL ELSE verified_at END
WHERE id = ? AND verified_at IS NOT NULL
RETURNING `+ssoDomainCols), grace, idStr(id)))
	if errors.Is(err, sql.ErrNoRows) {
		have, err := s.SSODomainByID(ctx, id)
		if err != nil {
			return theauth.SSODomain{}, false, err
		}
		return *have, false, nil
	}
	if err != nil {
		return theauth.SSODomain{}, false, wrap("record sso domain failure", err)
	}
	return d, d.VerifiedAt == nil, nil
}

// DeleteSSODomain removes a claim.
func (s *Store) DeleteSSODomain(ctx context.Context, id theauth.ULID) error {
	res, err := s.db.ExecContext(ctx, s.q(`DELETE FROM theauth_sso_domains WHERE id = ?`), idStr(id))
	if err != nil {
		return wrap("delete sso domain", err)
	}
	return requireRows("delete sso domain", res)
}
