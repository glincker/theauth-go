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

var _ theauth.KnownDeviceStorage = (*Store)(nil)

const signinReportCols = `token_hash, id, user_id, device_hash, user_agent, ip_prefix, created_at, expires_at, used_at`

func (s *Store) noticeExec(ctx context.Context, op, query string, args ...any) (int64, error) {
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("postgres: %s: %w", op, err)
	}
	return tag.RowsAffected(), nil
}

// TouchKnownDevice reports whether the user knows the device and moves its last seen time.
func (s *Store) TouchKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) (bool, error) {
	n, err := s.noticeExec(ctx, "touch known device",
		`UPDATE known_devices SET last_seen_at = $1 WHERE user_id = $2 AND device_hash = $3`,
		timeToTs(at), ulidToPgUUID(userID), deviceHash)
	return n > 0, err
}

// RecordKnownDevice stores the device, or moves its last seen time when already stored.
func (s *Store) RecordKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) error {
	_, err := s.noticeExec(ctx, "record known device",
		`INSERT INTO known_devices (user_id, device_hash, created_at, last_seen_at) VALUES ($1, $2, $3, $3)
ON CONFLICT (user_id, device_hash) DO UPDATE SET last_seen_at = excluded.last_seen_at`,
		ulidToPgUUID(userID), deviceHash, timeToTs(at))
	return err
}

// ForgetKnownDevice removes one device of the user.
func (s *Store) ForgetKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte) error {
	_, err := s.noticeExec(ctx, "forget known device",
		`DELETE FROM known_devices WHERE user_id = $1 AND device_hash = $2`, ulidToPgUUID(userID), deviceHash)
	return err
}

// DeleteStaleKnownDevices removes devices last seen before the given time.
func (s *Store) DeleteStaleKnownDevices(ctx context.Context, lastSeenBefore time.Time) (int64, error) {
	return s.noticeExec(ctx, "delete stale known devices",
		`DELETE FROM known_devices WHERE last_seen_at < $1`, timeToTs(lastSeenBefore))
}

// CreateSigninReport stores a report link by its token hash.
func (s *Store) CreateSigninReport(ctx context.Context, r theauth.SigninReportRecord) error {
	_, err := s.noticeExec(ctx, "create signin report",
		`INSERT INTO signin_reports (`+signinReportCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		r.TokenHash, ulidToPgUUID(r.ID), ulidToPgUUID(r.UserID), r.DeviceHash, r.UserAgent, r.IPPrefix,
		timeToTs(r.CreatedAt), timeToTs(r.ExpiresAt), timePtrToTs(r.UsedAt))
	return err
}

func (s *Store) signinReport(ctx context.Context, op, query string, args ...any) (*theauth.SigninReportRecord, error) {
	var (
		r                      theauth.SigninReportRecord
		id, userID             pgtype.UUID
		created, expires, used pgtype.Timestamptz
	)
	err := s.pool.QueryRow(ctx, query, args...).
		Scan(&r.TokenHash, &id, &userID, &r.DeviceHash, &r.UserAgent, &r.IPPrefix, &created, &expires, &used)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("postgres: %s: %w", op, storage.ErrNotFound)
		}
		return nil, fmt.Errorf("postgres: %s: %w", op, err)
	}
	r.ID, r.UserID = pgUUIDToULID(id), pgUUIDToULID(userID)
	r.CreatedAt, r.ExpiresAt, r.UsedAt = tsToTime(created), tsToTime(expires), tsToTimePtr(used)
	return &r, nil
}

// SigninReportByTokenHash returns the report in any state.
func (s *Store) SigninReportByTokenHash(ctx context.Context, tokenHash []byte) (*theauth.SigninReportRecord, error) {
	return s.signinReport(ctx, "signin report by token hash",
		`SELECT `+signinReportCols+` FROM signin_reports WHERE token_hash = $1`, tokenHash)
}

// ConsumeSigninReport spends an unused, unexpired report in one conditional update.
func (s *Store) ConsumeSigninReport(ctx context.Context, tokenHash []byte, at time.Time) (*theauth.SigninReportRecord, error) {
	return s.signinReport(ctx, "consume signin report",
		`UPDATE signin_reports SET used_at = $1 WHERE token_hash = $2 AND used_at IS NULL AND expires_at > $1
RETURNING `+signinReportCols, timeToTs(at), tokenHash)
}

// DeleteExpiredSigninReports removes reports expired at or before the given time.
func (s *Store) DeleteExpiredSigninReports(ctx context.Context, before time.Time) (int64, error) {
	return s.noticeExec(ctx, "delete expired signin reports",
		`DELETE FROM signin_reports WHERE expires_at <= $1`, timeToTs(before))
}
