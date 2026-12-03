package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var _ theauth.KnownDeviceStorage = (*Store)(nil)

// TouchKnownDevice reports whether the user knows the device and moves its last seen time.
func (s *Store) TouchKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) (bool, error) {
	r, err := s.db.ExecContext(ctx, s.q(`UPDATE theauth_known_devices SET last_seen_at = ? WHERE user_id = ? AND device_hash = ?`),
		toMicro(at), idStr(userID), nonNilBytes(deviceHash))
	if err != nil {
		return false, wrap("touch known device", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, wrap("touch known device", err)
	}
	return n > 0, nil
}

// RecordKnownDevice stores the device, or moves its last seen time when already stored.
func (s *Store) RecordKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO theauth_known_devices (user_id, device_hash, created_at, last_seen_at)
VALUES (?, ?, ?, ?) ON CONFLICT (user_id, device_hash) DO UPDATE SET last_seen_at = excluded.last_seen_at`),
		idStr(userID), nonNilBytes(deviceHash), toMicro(at), toMicro(at))
	return wrap("record known device", err)
}

// ForgetKnownDevice removes one device of the user.
func (s *Store) ForgetKnownDevice(ctx context.Context, userID theauth.ULID, deviceHash []byte) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM theauth_known_devices WHERE user_id = ? AND device_hash = ?`),
		idStr(userID), nonNilBytes(deviceHash))
	return wrap("forget known device", err)
}

func (s *Store) deleteCount(ctx context.Context, op, query string, args ...any) (int64, error) {
	r, err := s.db.ExecContext(ctx, s.q(query), args...)
	if err != nil {
		return 0, wrap(op, err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, wrap(op, err)
	}
	return n, nil
}

// DeleteStaleKnownDevices removes devices last seen before the given time.
func (s *Store) DeleteStaleKnownDevices(ctx context.Context, lastSeenBefore time.Time) (int64, error) {
	return s.deleteCount(ctx, "delete stale known devices",
		`DELETE FROM theauth_known_devices WHERE last_seen_at < ?`, toMicro(lastSeenBefore))
}

// CreateSigninReport stores a report link by its token hash.
func (s *Store) CreateSigninReport(ctx context.Context, r theauth.SigninReportRecord) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO theauth_signin_reports
(token_hash, id, user_id, device_hash, user_agent, ip_prefix, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		nonNilBytes(r.TokenHash), idStr(r.ID), idStr(r.UserID), r.DeviceHash, r.UserAgent, r.IPPrefix,
		toMicro(r.CreatedAt), toMicro(r.ExpiresAt), toNullMicro(r.UsedAt))
	return wrap("create signin report", err)
}

// SigninReportByTokenHash returns the report in any state.
func (s *Store) SigninReportByTokenHash(ctx context.Context, tokenHash []byte) (*theauth.SigninReportRecord, error) {
	var (
		r                theauth.SigninReportRecord
		id, userID       string
		created, expires int64
		used             sql.NullInt64
	)
	err := s.db.QueryRowContext(ctx, s.q(`SELECT token_hash, id, user_id, device_hash, user_agent, ip_prefix, created_at, expires_at, used_at
FROM theauth_signin_reports WHERE token_hash = ?`), nonNilBytes(tokenHash)).
		Scan(&r.TokenHash, &id, &userID, &r.DeviceHash, &r.UserAgent, &r.IPPrefix, &created, &expires, &used)
	if err != nil {
		return nil, notFoundOr("signin report by token hash", err)
	}
	if r.ID, err = parseID(id); err != nil {
		return nil, wrap("signin report by token hash", err)
	}
	if r.UserID, err = parseID(userID); err != nil {
		return nil, wrap("signin report by token hash", err)
	}
	r.CreatedAt, r.ExpiresAt, r.UsedAt = fromMicro(created), fromMicro(expires), fromNullMicro(used)
	return &r, nil
}

// ConsumeSigninReport spends an unused, unexpired report in one conditional update.
func (s *Store) ConsumeSigninReport(ctx context.Context, tokenHash []byte, at time.Time) (*theauth.SigninReportRecord, error) {
	n, err := s.deleteCount(ctx, "consume signin report",
		`UPDATE theauth_signin_reports SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		toMicro(at), nonNilBytes(tokenHash), toMicro(at))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, notFoundOr("consume signin report", sql.ErrNoRows)
	}
	return s.SigninReportByTokenHash(ctx, tokenHash)
}

// DeleteExpiredSigninReports removes reports expired at or before the given time.
func (s *Store) DeleteExpiredSigninReports(ctx context.Context, before time.Time) (int64, error) {
	return s.deleteCount(ctx, "delete expired signin reports",
		`DELETE FROM theauth_signin_reports WHERE expires_at <= ?`, toMicro(before))
}
