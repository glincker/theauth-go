package persist

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// Verify resolves a remember token to its family when the token belongs to the family's history.
// Logout uses it so a dead session can still end its device.
func (s *Service) Verify(ctx context.Context, token string) (*models.SessionFamily, error) {
	id, verifier, ok := parseToken(token)
	if !ok {
		return nil, ErrInvalid
	}
	fam, err := s.store.SessionFamilyByID(ctx, id)
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if _, err := s.generationOf(ctx, fam, hashVerifier(verifier)); err != nil {
		return nil, err
	}
	return fam, nil
}

// Usable reports whether fam can still refresh: not revoked, forgotten or past a deadline.
func (s *Service) Usable(f models.SessionFamily) bool {
	now := s.clock()
	return f.RevokedAt == nil && f.ForgottenAt == nil && now.Before(f.ExpiresAt) && now.Before(IdleDeadline(f))
}

// RevokeFamily ends a family and its current session.
func (s *Service) RevokeFamily(ctx context.Context, id models.ULID, reason string) error {
	_, err := s.revoke(ctx, id, reason)
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil
	}
	return err
}

// RevokeBySession ends the family whose current session is sessionID, if any.
func (s *Service) RevokeBySession(ctx context.Context, sessionID models.ULID, reason string) error {
	fam, err := s.store.SessionFamilyBySessionID(ctx, sessionID)
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("theauth: load session family: %w", err)
	}
	if fam.RevokedAt != nil {
		return nil
	}
	return s.RevokeFamily(ctx, fam.ID, reason)
}

// RevokeUser ends every family of userID except the one bound to keepSession (zero for none).
func (s *Service) RevokeUser(ctx context.Context, userID, keepSession models.ULID, reason string) (int, error) {
	fams, err := s.store.RevokeUserSessionFamilies(ctx, userID, keepSession, reason, s.clock())
	if err != nil {
		return 0, fmt.Errorf("theauth: revoke session families: %w", err)
	}
	var errs []error
	for _, f := range fams {
		if err := s.sessions.RevokeSession(ctx, f.SessionID); err != nil && !errors.Is(err, models.ErrStorageNotFound) {
			errs = append(errs, err)
		}
		s.audit(ctx, "session.family_revoked", f, map[string]any{"reason": reason})
	}
	return len(fams), errors.Join(errs...)
}

// Rebind moves the family of session from to session to, after a session rotation.
func (s *Service) Rebind(ctx context.Context, from, to models.ULID) error {
	fam, err := s.store.SessionFamilyBySessionID(ctx, from)
	if errors.Is(err, models.ErrStorageNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("theauth: load session family: %w", err)
	}
	if _, err := s.store.RebindSessionFamily(ctx, fam.ID, from, to); err != nil {
		return fmt.Errorf("theauth: rebind session family: %w", err)
	}
	return nil
}

// BySession returns the family whose current session is sessionID.
func (s *Service) BySession(ctx context.Context, sessionID models.ULID) (*models.SessionFamily, error) {
	return s.store.SessionFamilyBySessionID(ctx, sessionID)
}

// Owned loads a family of userID. Another user's family reports ErrStorageNotFound.
func (s *Service) Owned(ctx context.Context, userID, id models.ULID) (*models.SessionFamily, error) {
	fam, err := s.store.SessionFamilyByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if fam.UserID != userID || fam.RevokedAt != nil {
		return nil, models.ErrStorageNotFound
	}
	return fam, nil
}

// List returns the user's families that can still refresh or still hold a live session.
func (s *Service) List(ctx context.Context, userID models.ULID) ([]models.SessionFamily, error) {
	rows, err := s.store.ListUserSessionFamilies(ctx, userID)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	out := rows[:0]
	for _, f := range rows {
		if f.RevokedAt != nil || !now.Before(f.ExpiresAt) || !now.Before(IdleDeadline(f)) {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

// Rename sets the user-facing label of a family.
func (s *Service) Rename(ctx context.Context, userID, id models.ULID, label string) error {
	if _, err := s.Owned(ctx, userID, id); err != nil {
		return err
	}
	return s.store.RenameSessionFamily(ctx, id, label)
}

// Forget turns remember off for one device. Its current session keeps working until it ends.
func (s *Service) Forget(ctx context.Context, userID, id models.ULID) error {
	fam, err := s.Owned(ctx, userID, id)
	if err != nil {
		return err
	}
	if _, err := s.store.ForgetSessionFamily(ctx, id, s.clock()); err != nil {
		return err
	}
	s.audit(ctx, "session.family_revoked", *fam, map[string]any{"reason": "forgotten"})
	return nil
}

// IdleDeadline is when the family expires unless it is used again.
func IdleDeadline(f models.SessionFamily) time.Time { return lastActivity(f).Add(f.IdleTimeout) }

// Reconcile ends every family of userID whose current session was revoked. Callers run it right
// after a revocation that acted on sessions only, while the revoked rows still exist.
func (s *Service) Reconcile(ctx context.Context, userID models.ULID) error {
	rows, err := s.store.ListUserSessionFamilies(ctx, userID)
	if err != nil {
		return fmt.Errorf("theauth: list session families: %w", err)
	}
	var errs []error
	for _, f := range rows {
		sess, err := s.sessions.SessionByID(ctx, f.SessionID)
		if err != nil || sess.RevokedAt == nil {
			continue
		}
		if err := s.RevokeFamily(ctx, f.ID, ReasonSessionRevoked); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
