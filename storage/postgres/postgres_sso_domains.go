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

var _ theauth.SSODomainStorage = (*Store)(nil)

const ssoDomainCols = `id, connection_id, domain, token, created_at, verified_at, last_checked_at, failed_checks`

func scanSSODomain(row pgx.Row) (theauth.SSODomain, error) {
	var (
		d                          theauth.SSODomain
		id, conn                   pgtype.UUID
		created, verified, checked pgtype.Timestamptz
	)
	err := row.Scan(&id, &conn, &d.Domain, &d.Token, &created, &verified, &checked, &d.FailedChecks)
	if errors.Is(err, pgx.ErrNoRows) {
		return theauth.SSODomain{}, storage.ErrNotFound
	}
	if err != nil {
		return theauth.SSODomain{}, err
	}
	d.ID, d.ConnectionID = pgUUIDToULID(id), pgUUIDToULID(conn)
	d.CreatedAt, d.VerifiedAt, d.LastCheckedAt = tsToTime(created), tsToTimePtr(verified), tsToTimePtr(checked)
	return d, nil
}

func (s *Store) ssoDomains(ctx context.Context, op, query string, args ...any) ([]theauth.SSODomain, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	defer rows.Close()
	var out []theauth.SSODomain
	for rows.Next() {
		d, err := scanSSODomain(rows)
		if err != nil {
			return nil, fmt.Errorf("postgres: %s: %w", op, err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	return out, nil
}

// CreateSSODomain stores a claim on an existing connection.
func (s *Store) CreateSSODomain(ctx context.Context, d theauth.SSODomain) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO sso_domains (`+ssoDomainCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		ulidToPgUUID(d.ID), ulidToPgUUID(d.ConnectionID), d.Domain, d.Token, timeToTs(d.CreatedAt),
		timePtrToTs(d.VerifiedAt), timePtrToTs(d.LastCheckedAt), d.FailedChecks)
	if isUniqueViolation(err, "uq_sso_domains_connection_domain") {
		return theauth.ErrSSODomainExists
	}
	if isUniqueViolation(err, "uq_sso_domains_verified") {
		return theauth.ErrSSODomainTaken
	}
	if err != nil {
		return fmt.Errorf("postgres: create sso domain: %w", err)
	}
	return nil
}

// SSODomainByID returns one claim.
func (s *Store) SSODomainByID(ctx context.Context, id theauth.ULID) (*theauth.SSODomain, error) {
	d, err := scanSSODomain(s.pool.QueryRow(ctx, `SELECT `+ssoDomainCols+` FROM sso_domains WHERE id = $1`, ulidToPgUUID(id)))
	if err != nil {
		return nil, fmt.Errorf("postgres: sso domain by id: %w", err)
	}
	return &d, nil
}

// SSODomainsByConnection returns the connection's claims ordered by domain.
func (s *Store) SSODomainsByConnection(ctx context.Context, connectionID theauth.ULID) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains by connection",
		`SELECT `+ssoDomainCols+` FROM sso_domains WHERE connection_id = $1 ORDER BY domain COLLATE "C"`, ulidToPgUUID(connectionID))
}

// SSODomainsByName returns every claim on a domain, the verified one first.
func (s *Store) SSODomainsByName(ctx context.Context, domain string) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains by name",
		`SELECT `+ssoDomainCols+` FROM sso_domains WHERE domain = $1 ORDER BY (verified_at IS NULL), created_at, id`, domain)
}

// MarkSSODomainVerified records a successful proof.
func (s *Store) MarkSSODomainVerified(ctx context.Context, id theauth.ULID, at time.Time) (theauth.SSODomain, error) {
	d, err := scanSSODomain(s.pool.QueryRow(ctx, `UPDATE sso_domains
SET verified_at = COALESCE(verified_at, $2), last_checked_at = $2, failed_checks = 0 WHERE id = $1
RETURNING `+ssoDomainCols, ulidToPgUUID(id), timeToTs(at)))
	if isUniqueViolation(err, "uq_sso_domains_verified") {
		return theauth.SSODomain{}, theauth.ErrSSODomainTaken
	}
	if err != nil {
		return theauth.SSODomain{}, fmt.Errorf("postgres: mark sso domain verified: %w", err)
	}
	return d, nil
}

// SSODomainsDueForRecheck returns the verified claims last checked at or before checkedBefore.
func (s *Store) SSODomainsDueForRecheck(ctx context.Context, checkedBefore time.Time) ([]theauth.SSODomain, error) {
	return s.ssoDomains(ctx, "sso domains due", `SELECT `+ssoDomainCols+` FROM sso_domains
WHERE verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at <= $1) ORDER BY id`, timeToTs(checkedBefore))
}

// ClaimSSODomainRecheck takes a due claim for one checker.
func (s *Store) ClaimSSODomainRecheck(ctx context.Context, id theauth.ULID, checkedBefore, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE sso_domains SET last_checked_at = $3
WHERE id = $1 AND verified_at IS NOT NULL AND (last_checked_at IS NULL OR last_checked_at <= $2)`,
		ulidToPgUUID(id), timeToTs(checkedBefore), timeToTs(at))
	if err != nil {
		return false, fmt.Errorf("postgres: claim sso domain recheck: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RecordSSODomainFailure counts a failed recheck and clears verification at grace.
func (s *Store) RecordSSODomainFailure(ctx context.Context, id theauth.ULID, grace int) (theauth.SSODomain, bool, error) {
	d, err := scanSSODomain(s.pool.QueryRow(ctx, `UPDATE sso_domains
SET failed_checks = failed_checks + 1,
    verified_at = CASE WHEN failed_checks + 1 >= $2 THEN NULL ELSE verified_at END
WHERE id = $1 AND verified_at IS NOT NULL
RETURNING `+ssoDomainCols, ulidToPgUUID(id), clampInt32(grace)))
	if errors.Is(err, storage.ErrNotFound) {
		have, err := s.SSODomainByID(ctx, id)
		if err != nil {
			return theauth.SSODomain{}, false, err
		}
		return *have, false, nil
	}
	if err != nil {
		return theauth.SSODomain{}, false, fmt.Errorf("postgres: record sso domain failure: %w", err)
	}
	return d, d.VerifiedAt == nil, nil
}

// DeleteSSODomain removes a claim.
func (s *Store) DeleteSSODomain(ctx context.Context, id theauth.ULID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sso_domains WHERE id = $1`, ulidToPgUUID(id))
	if err != nil {
		return fmt.Errorf("postgres: delete sso domain: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}
