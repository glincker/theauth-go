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

var _ theauth.SSODomainStorage = (*Store)(nil)

const ssoDomainCols = `id, connection_id, domain, token, created_at, verified_at, last_checked_at, failed_checks`

func scanSSODomain(row rowScanner) (theauth.SSODomain, error) {
	var (
		d                 theauth.SSODomain
		id, conn          []byte
		created           time.Time
		verified, checked sql.NullTime
	)
	err := row.Scan(&id, &conn, &d.Domain, &d.Token, &created, &verified, &checked, &d.FailedChecks)
	if errors.Is(err, sql.ErrNoRows) {
		return theauth.SSODomain{}, storage.ErrNotFound
	}
	if err != nil {
		return theauth.SSODomain{}, err
	}
	d.ID, d.ConnectionID = bytesToULID(id), bytesToULID(conn)
	d.CreatedAt, d.VerifiedAt, d.LastCheckedAt = created.UTC(), nullTimeToPtr(verified), nullTimeToPtr(checked)
	return d, nil
}

func (s *Store) ssoDomains(ctx context.Context, op, query string, args ...any) ([]theauth.SSODomain, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: %s: %w", op, err)
	}
	defer func() { _ = rows.Close() }()
	var out []theauth.SSODomain
	for rows.Next() {
		d, err := scanSSODomain(rows)
		if err != nil {
			return nil, fmt.Errorf("mysql: %s: %w", op, err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: %s: %w", op, err)
	}
	return out, nil
}

// CreateSSODomain stores a claim on an existing connection.
func (s *Store) CreateSSODomain(ctx context.Context, d theauth.SSODomain) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sso_domains (`+ssoDomainCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ulidToBytes(d.ID), ulidToBytes(d.ConnectionID), d.Domain, d.Token, timeUTC(d.CreatedAt),
		timePtrToNull(d.VerifiedAt), timePtrToNull(d.LastCheckedAt), d.FailedChecks)
	if isMySQL1062(err) && strings.Contains(err.Error(), "uq_sso_domains_connection_domain") {
		return theauth.ErrSSODomainExists
	}
	if isMySQL1062(err) && strings.Contains(err.Error(), "uq_sso_domains_verified") {
		return theauth.ErrSSODomainTaken
	}
	if err != nil {
		return fmt.Errorf("mysql: create sso domain: %w", err)
	}
	return nil
}

// SSODomainByID returns one claim.
func (s *Store) SSODomainByID(ctx context.Context, id theauth.ULID) (*theauth.SSODomain, error) {
	d, err := scanSSODomain(s.db.QueryRowContext(ctx, `SELECT `+ssoDomainCols+` FROM sso_domains WHERE id = ?`, ulidToBytes(id)))
	if err != nil {
		return nil, fmt.Errorf("mysql: sso domain by id: %w", err)
	}
	return &d, nil
}

// SSODomainsByConnection returns the connection's claims ordered by domain.
func (s *Store) SSODomainsByConnection(ctx context.Context, connectionID theauth.ULID) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains by connection",
		`SELECT `+ssoDomainCols+` FROM sso_domains WHERE connection_id = ? ORDER BY domain`, ulidToBytes(connectionID))
}

// SSODomainsByName returns every claim on a domain, the verified one first.
func (s *Store) SSODomainsByName(ctx context.Context, domain string) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains by name",
		`SELECT `+ssoDomainCols+` FROM sso_domains WHERE domain = ? ORDER BY (verified_at IS NULL), created_at, id`, domain)
}

// ssoDomainTx runs fn on the locked row and returns the row as fn leaves it.
func (s *Store) ssoDomainTx(ctx context.Context, op string, id theauth.ULID, fn func(tx *sql.Tx, d theauth.SSODomain) error) (theauth.SSODomain, error) {
	fail := func(err error) (theauth.SSODomain, error) {
		return theauth.SSODomain{}, fmt.Errorf("mysql: %s: %w", op, err)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tx.Rollback() }()
	const read = `SELECT ` + ssoDomainCols + ` FROM sso_domains WHERE id = ? FOR UPDATE`
	d, err := scanSSODomain(tx.QueryRowContext(ctx, read, ulidToBytes(id)))
	if err != nil {
		return fail(err)
	}
	if err := fn(tx, d); err != nil {
		return fail(err)
	}
	if d, err = scanSSODomain(tx.QueryRowContext(ctx, read, ulidToBytes(id))); err != nil {
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	return d, nil
}

// MarkSSODomainVerified records a successful proof.
func (s *Store) MarkSSODomainVerified(ctx context.Context, id theauth.ULID, at time.Time) (theauth.SSODomain, error) {
	return s.ssoDomainTx(ctx, "mark sso domain verified", id, func(tx *sql.Tx, _ theauth.SSODomain) error {
		_, err := tx.ExecContext(ctx, `UPDATE sso_domains
SET verified_at = COALESCE(verified_at, ?), last_checked_at = ?, failed_checks = 0 WHERE id = ?`,
			timeUTC(at), timeUTC(at), ulidToBytes(id))
		if isMySQL1062(err) {
			return theauth.ErrSSODomainTaken
		}
		return err
	})
}

// SSODomainsDueForRecheck returns the verified claims last checked at or before checkedBefore.
func (s *Store) SSODomainsDueForRecheck(ctx context.Context, checkedBefore time.Time) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains due", `SELECT `+ssoDomainCols+` FROM sso_domains
WHERE verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at <= ?) ORDER BY id`, timeUTC(checkedBefore))
}

// ClaimSSODomainRecheck takes a due claim for one checker.
func (s *Store) ClaimSSODomainRecheck(ctx context.Context, id theauth.ULID, checkedBefore, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE sso_domains SET last_checked_at = ?
WHERE id = ? AND verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at <= ?)`,
		timeUTC(at), ulidToBytes(id), timeUTC(checkedBefore))
	if err != nil {
		return false, fmt.Errorf("mysql: claim sso domain recheck: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mysql: claim sso domain recheck: %w", err)
	}
	return n == 1, nil
}

// RecordSSODomainFailure counts a failed recheck and clears verification at grace.
func (s *Store) RecordSSODomainFailure(ctx context.Context, id theauth.ULID, grace int) (theauth.SSODomain, bool, error) {
	lost := false
	d, err := s.ssoDomainTx(ctx, "record sso domain failure", id, func(tx *sql.Tx, d theauth.SSODomain) error {
		if d.VerifiedAt == nil {
			return nil
		}
		lost = d.FailedChecks+1 >= grace
		_, err := tx.ExecContext(ctx, `UPDATE sso_domains SET failed_checks = ?, verified_at = IF(?, NULL, verified_at) WHERE id = ?`,
			d.FailedChecks+1, lost, ulidToBytes(id))
		return err
	})
	if err != nil {
		return theauth.SSODomain{}, false, err
	}
	return d, lost, nil
}

// DeleteSSODomain removes a claim.
func (s *Store) DeleteSSODomain(ctx context.Context, id theauth.ULID) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sso_domains WHERE id = ?`, ulidToBytes(id))
	if err != nil {
		return fmt.Errorf("mysql: delete sso domain: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: delete sso domain: %w", err)
	}
	if n == 0 {
		return storage.ErrNotFound
	}
	return nil
}
