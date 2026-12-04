package sqlite

import (
	"context"
	"time"
)

// SweepResult counts rows removed by SweepExpired.
type SweepResult struct {
	Sessions            int64
	MagicLinks          int64
	PasswordResetTokens int64
	TrustedDevices      int64
	SessionLinks        int64
	DeviceCodes         int64
	DeviceJoinTokens    int64
	SessionFamilies     int64
	GrantRevocations    int64
	SigninReports       int64
	EmailChanges        int64
}

// SweepExpired deletes expired rows (sessions, magic links, reset tokens, trusted devices,
// session links, device codes, join tokens, session families, connected app watermarks, sign-in report links, email change links). Consumed tokens go only once expired, so replay
// detection is not weakened early. Tables from migrations the host has not applied are skipped.
func (s *Store) SweepExpired(ctx context.Context, now time.Time) (SweepResult, error) {
	var res SweepResult
	cutoff := toMicro(now)
	err := s.inTx(ctx, "sweep expired", func(tx DBTX) error {
		// Token history goes first so it never outlives its family when foreign keys are off.
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM theauth_session_family_tokens WHERE family_id IN
(SELECT id FROM theauth_session_families WHERE expires_at <= ?)`), cutoff); err != nil && !isMissingTable(err) {
			return err
		}
		targets := []struct {
			table string
			out   *int64
		}{
			{"theauth_sessions", &res.Sessions},
			{"theauth_magic_links", &res.MagicLinks},
			{"theauth_password_reset_tokens", &res.PasswordResetTokens},
			{"theauth_trusted_devices", &res.TrustedDevices},
			{"theauth_session_links", &res.SessionLinks},
			{"theauth_device_codes", &res.DeviceCodes},
			{"theauth_device_join_tokens", &res.DeviceJoinTokens},
			{"theauth_session_families", &res.SessionFamilies},
			{"theauth_oauth_grant_revocations", &res.GrantRevocations},
			{"theauth_signin_reports", &res.SigninReports},
			{"theauth_email_changes", &res.EmailChanges},
		}
		for _, t := range targets {
			r, err := tx.ExecContext(ctx, s.q(`DELETE FROM `+t.table+` WHERE expires_at <= ?`), cutoff)
			if err != nil {
				if isMissingTable(err) {
					continue
				}
				return err
			}
			if *t.out, err = r.RowsAffected(); err != nil {
				return err
			}
		}
		return nil
	})
	return res, err
}
