package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.KnownDeviceStorage = (*Store)(nil)

const signinReportCols = `token_hash, id, user_id, device_hash, user_agent, ip_prefix, created_at, expires_at, used_at`

func (s *Store) noticeExec(ctx context.Context, op, query string, args ...any) (int64, error) {
	r, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("mysql: %s: %w", op, err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("mysql: %s: %w", op, err)
	}
	return n, nil
}

// TouchKnownDevice reports whether the user knows the device and moves its last seen time.
func (s *Store) TouchKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) (bool, error) {
	n, err := s.noticeExec(ctx, "touch known device",
		`UPDATE known_devices SET last_seen_at = ? WHERE user_id = ? AND device_hash = ?`,
		at.UTC(), ulidToBytes(userID), deviceHash)
	if err != nil || n > 0 {
		return n > 0, err
	}
	// MySQL counts changed rows, so an unchanged timestamp reports zero.
	var one int
	err = s.db.QueryRowContext(ctx, `SELECT 1 FROM known_devices WHERE user_id = ? AND device_hash = ?`,
		ulidToBytes(userID), deviceHash).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("mysql: touch known device: %w", err)
	}
	return true, nil
}

// RecordKnownDevice stores the device, or moves its last seen time when already stored.
func (s *Store) RecordKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) error {
	_, err := s.noticeExec(ctx, "record known device",
		`INSERT INTO known_devices (user_id, device_hash, created_at, last_seen_at) VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE last_seen_at = ?`,
		ulidToBytes(userID), deviceHash, at.UTC(), at.UTC(), at.UTC())
	return err
}

// ForgetKnownDevice removes one device of the user.
func (s *Store) ForgetKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte) error {
	_, err := s.noticeExec(ctx, "forget known device",
		`DELETE FROM known_devices WHERE user_id = ? AND device_hash = ?`, ulidToBytes(userID), deviceHash)
	return err
}

// DeleteStaleKnownDevices removes devices last seen before the given time.
func (s *Store) DeleteStaleKnownDevices(ctx context.Context, lastSeenBefore time.Time) (int64, error) {
	return s.noticeExec(ctx, "delete stale known devices",
		`DELETE FROM known_devices WHERE last_seen_at < ?`, lastSeenBefore.UTC())
}

// CreateSigninReport stores a report link by its token hash.
func (s *Store) CreateSigninReport(ctx context.Context, r theauth.SigninReportRecord) error {
	var used sql.NullTime
	if r.UsedAt != nil {
		used = sql.NullTime{Time: r.UsedAt.UTC(), Valid: true}
	}
	_, err := s.noticeExec(ctx, "create signin report",
		`INSERT INTO signin_reports (`+signinReportCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TokenHash, ulidToBytes(r.ID), ulidToBytes(r.UserID), r.DeviceHash, r.UserAgent, r.IPPrefix,
		r.CreatedAt.UTC(), r.ExpiresAt.UTC(), used)
	return err
}

// SigninReportByTokenHash returns the report in any state.
func (s *Store) SigninReportByTokenHash(ctx context.Context, tokenHash []byte) (*theauth.SigninReportRecord, error) {
	var (
		r                theauth.SigninReportRecord
		id, userID       []byte
		created, expires time.Time
		used             sql.NullTime
	)
	err := s.db.QueryRowContext(ctx, `SELECT `+signinReportCols+` FROM signin_reports WHERE token_hash = ?`, tokenHash).
		Scan(&r.TokenHash, &id, &userID, &r.DeviceHash, &r.UserAgent, &r.IPPrefix, &created, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("mysql: signin report by token hash: %w", storage.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("mysql: signin report by token hash: %w", err)
	}
	r.ID, r.UserID = bytesToULID(id), bytesToULID(userID)
	r.CreatedAt, r.ExpiresAt, r.UsedAt = created.UTC(), expires.UTC(), nullTimeToPtr(used)
	return &r, nil
}

// ConsumeSigninReport spends an unused, unexpired report in one conditional update.
func (s *Store) ConsumeSigninReport(ctx context.Context, tokenHash []byte, at time.Time) (*theauth.SigninReportRecord, error) {
	n, err := s.noticeExec(ctx, "consume signin report",
		`UPDATE signin_reports SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		at.UTC(), tokenHash, at.UTC())
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("mysql: consume signin report: %w", storage.ErrNotFound)
	}
	return s.SigninReportByTokenHash(ctx, tokenHash)
}

// DeleteExpiredSigninReports removes reports expired at or before the given time.
func (s *Store) DeleteExpiredSigninReports(ctx context.Context, before time.Time) (int64, error) {
	return s.noticeExec(ctx, "delete expired signin reports",
		`DELETE FROM signin_reports WHERE expires_at <= ?`, before.UTC())
}
