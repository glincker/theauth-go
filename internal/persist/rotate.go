package persist

import (
	"context"
	"errors"
	"log/slog"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

// errRetry means the family moved on while we looked at it; Refresh re-reads and re-evaluates.
var errRetry = errors.New("theauth: session family changed")

// advance rotates the family. done is false when another caller won the conditional write.
func (s *Service) advance(ctx context.Context, fam *models.SessionFamily, in RefreshInput, parent int64, rerotate bool) (Result, bool, error) {
	newGen := fam.Generation + 1
	verifier, sessTok := derive(s.cfg.Secret, fam.ID, newGen, in.RememberToken)
	idle, abs := s.limitsFor(ctx, fam.UserID, fam.Method)
	if idle > fam.IdleTimeout {
		idle = fam.IdleTimeout
	}
	expires := fam.CreatedAt.Add(abs)
	if fam.ExpiresAt.Before(expires) {
		expires = fam.ExpiresAt
	}
	now := s.clock()
	if !now.Before(expires) {
		return Result{}, true, ErrExpired
	}
	hash := hashVerifier(verifier)
	if err := s.store.AddSessionFamilyToken(ctx, models.SessionFamilyToken{
		FamilyID: fam.ID, VerifierHash: hash, Generation: newGen, CreatedAt: now,
	}); err != nil {
		return Result{}, true, transient("store token", err)
	}
	newID := ulid.New()
	ok, err := s.store.AdvanceSessionFamily(ctx, models.SessionFamilyAdvance{
		FamilyID: fam.ID, FromGeneration: fam.Generation, ParentGeneration: parent, Rerotate: rerotate,
		VerifierHash: hash, SessionID: newID, UserAgent: in.UserAgent, IP: in.IP, At: now,
		IdleTimeout: idle, ExpiresAt: expires,
	})
	if err != nil {
		return Result{}, true, transient("advance family", err)
	}
	if !ok {
		return Result{}, false, nil
	}
	next := *fam
	next.Generation, next.ParentGeneration, next.VerifierHash, next.SessionID = newGen, parent, hash, newID
	if rerotate {
		next.RerotatedFrom = parent
	}
	next.UserAgent, next.IP, next.RotatedAt, next.LastUsedAt, next.UsedAt = in.UserAgent, in.IP, now, now, nil
	next.IdleTimeout, next.ExpiresAt = idle, expires
	row, err := s.sessions.CreateSession(ctx, s.newSessionRow(next, newID, sessTok))
	if err != nil {
		// The family already moved; a retry inside the grace window recreates the same session.
		return Result{}, true, transient("create session", err)
	}
	if err := s.sessions.RevokeSession(ctx, fam.SessionID); err != nil && !errors.Is(err, models.ErrStorageNotFound) {
		slog.Warn("theauth: revoke replaced session failed", "session_id", fam.SessionID.String(), "err", err.Error())
	}
	// Logout wins: a family revoked while we rotated takes the new session with it. When the family
	// cannot be read back the new session is withdrawn too, so it never outlives a revocation.
	if err := s.stillLive(ctx, fam.ID, newID); err != nil {
		return Result{}, true, err
	}
	s.audit(ctx, "session.refreshed", next, map[string]any{"generation": newGen, "rerotated": rerotate})
	return Result{
		Rotated: true, SessionToken: sessTok, RememberToken: formatToken(fam.ID, verifier),
		Session: row, Family: next, RememberExpiry: RememberExpiry(next),
	}, true, nil
}

// replay returns the successor already issued for the parent token, identical for every caller.
func (s *Service) replay(ctx context.Context, fam *models.SessionFamily, presented string) (Result, error) {
	var verifier, sessTok string
	found := false
	for _, secret := range append([][]byte{s.cfg.Secret}, s.cfg.Previous...) {
		v, st := derive(secret, fam.ID, fam.Generation, presented)
		if equalHash(hashVerifier(v), fam.VerifierHash) {
			verifier, sessTok, found = v, st, true
			break
		}
	}
	if !found {
		return Result{}, ErrUnavailable
	}
	sess, err := s.ensureSession(ctx, fam, sessTok)
	if err != nil {
		return Result{}, err
	}
	return Result{
		Rotated: true, SessionToken: sessTok, RememberToken: formatToken(fam.ID, verifier),
		Session: *sess, Family: *fam, RememberExpiry: RememberExpiry(*fam),
	}, nil
}

// ensureSession returns the family's current session, recreating it when a crash lost the insert.
func (s *Service) ensureSession(ctx context.Context, fam *models.SessionFamily, sessTok string) (*models.Session, error) {
	for range 2 {
		sess, err := s.sessions.SessionByID(ctx, fam.SessionID)
		if errors.Is(err, models.ErrStorageNotFound) {
			if _, cerr := s.sessions.CreateSession(ctx, s.newSessionRow(*fam, fam.SessionID, sessTok)); cerr != nil {
				slog.Warn("theauth: recreate refreshed session failed", "session_id", fam.SessionID.String(), "err", cerr.Error())
			} else if err := s.stillLive(ctx, fam.ID, fam.SessionID); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, transient("load session", err)
		}
		if sess.RevokedAt != nil {
			if err := s.sessionRevoked(ctx, fam); err != nil {
				return nil, err
			}
		}
		if !equalHash(sess.TokenHash, crypto.HashToken(sessTok)) {
			return nil, ErrUnavailable
		}
		return sess, nil
	}
	return nil, ErrUnavailable
}

// sessionRevoked handles a family whose current session was revoked by someone else: every
// revocation path that ends the session ends the family too.
func (s *Service) sessionRevoked(ctx context.Context, fam *models.SessionFamily) error {
	cur, err := s.store.SessionFamilyByID(ctx, fam.ID)
	if err != nil {
		return transient("reload family", err)
	}
	if cur.Generation != fam.Generation || cur.SessionID != fam.SessionID {
		return errRetry
	}
	if _, err := s.revoke(ctx, fam.ID, ReasonSessionRevoked); err != nil {
		return transient("revoke family", err)
	}
	return ErrInvalid
}

// checks re-validates the user and the consumer policy on every refresh.
func (s *Service) checks(ctx context.Context, fam *models.SessionFamily) error {
	sess, err := s.sessions.SessionByID(ctx, fam.SessionID)
	switch {
	case err == nil && sess != nil && sess.RevokedAt != nil:
		return s.sessionRevoked(ctx, fam)
	case err != nil && !errors.Is(err, models.ErrStorageNotFound):
		return transient("load session", err)
	}
	user, err := s.sessions.UserByID(ctx, fam.UserID)
	if errors.Is(err, models.ErrStorageNotFound) {
		s.revokeQuiet(ctx, fam.ID, ReasonUserDeleted)
		return ErrDenied
	}
	if err != nil {
		return transient("load user", err)
	}
	if s.cfg.Account != nil {
		if revoke, err := s.cfg.Account(ctx, fam.UserID); err != nil {
			if !revoke {
				return transient("account state", err)
			}
			s.revokeQuiet(ctx, fam.ID, ReasonAccount)
			return ErrDenied
		}
	}
	if s.cfg.Check != nil {
		d, err := s.cfg.Check(ctx, user, *fam)
		if err != nil {
			return transient("refresh check", err)
		}
		switch d {
		case Deny:
			return ErrDenied
		case Revoke:
			s.revokeQuiet(ctx, fam.ID, ReasonPolicy)
			return ErrDenied
		}
	}
	return nil
}

func (s *Service) reuse(ctx context.Context, fam *models.SessionFamily, presented int64) error {
	s.revokeQuiet(ctx, fam.ID, ReasonReuse)
	s.audit(ctx, "session.reuse_detected", *fam, map[string]any{
		"presented_generation": presented, "current_generation": fam.Generation,
	})
	if s.cfg.OnReuse != nil {
		s.cfg.OnReuse(ctx, *fam)
	}
	return ErrReused
}

func (s *Service) revokeQuiet(ctx context.Context, id models.ULID, reason string) {
	if _, err := s.revoke(ctx, id, reason); err != nil {
		slog.Error("theauth: revoke session family failed", "family_id", id.String(), "reason", reason, "err", err.Error())
	}
}

// revoke marks the family first and then ends its current session, so a refresh racing with it
// either fails its conditional write or sees the revocation in its final re-read.
func (s *Service) revoke(ctx context.Context, id models.ULID, reason string) (*models.SessionFamily, error) {
	fam, err := s.store.RevokeSessionFamily(ctx, id, reason, s.clock())
	if err != nil {
		return nil, err
	}
	if err := s.sessions.RevokeSession(ctx, fam.SessionID); err != nil && !errors.Is(err, models.ErrStorageNotFound) {
		return fam, err
	}
	s.audit(ctx, "session.family_revoked", *fam, map[string]any{"reason": reason})
	return fam, nil
}

// stillLive re-reads the family after a session was written for it and withdraws that session when
// the family was revoked, forgotten or deleted meanwhile, or cannot be read.
func (s *Service) stillLive(ctx context.Context, famID, sessionID models.ULID) error {
	cur, err := s.store.SessionFamilyByID(ctx, famID)
	switch {
	case err == nil && cur.RevokedAt == nil && cur.ForgottenAt == nil:
		return nil
	case err != nil && !errors.Is(err, models.ErrStorageNotFound):
		_ = s.sessions.RevokeSession(ctx, sessionID)
		return transient("reload family", err)
	}
	_ = s.sessions.RevokeSession(ctx, sessionID)
	return ErrInvalid
}
