package persist

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
)

// RefreshInput is what a refresh presents.
type RefreshInput struct {
	RememberToken string
	// SessionToken is the session cookie, if any. A live session of the same family makes the
	// refresh a no-op.
	SessionToken string
	UserAgent    string
	IP           string
}

// Result is a successful refresh. When Rotated is false the caller keeps its cookies.
type Result struct {
	Rotated        bool
	SessionToken   string
	RememberToken  string
	Session        models.Session
	Family         models.SessionFamily
	RememberExpiry time.Time
}

// maxAttempts bounds re-evaluation after losing a conditional write.
const maxAttempts = 4

// Refresh validates a remember token and returns a session for it.
func (s *Service) Refresh(ctx context.Context, in RefreshInput) (Result, error) {
	famID, verifier, ok := parseToken(in.RememberToken)
	if !ok {
		return Result{}, ErrInvalid
	}
	hash := hashVerifier(verifier)
	for range maxAttempts {
		res, err := s.attempt(ctx, famID, hash, in)
		if errors.Is(err, errRetry) {
			continue
		}
		return res, err
	}
	return Result{}, ErrUnavailable
}

// attempt evaluates the token against the family's current state once. errRetry asks for another
// pass after a concurrent change.
func (s *Service) attempt(ctx context.Context, famID models.ULID, hash []byte, in RefreshInput) (Result, error) {
	fam, err := s.store.SessionFamilyByID(ctx, famID)
	if errors.Is(err, models.ErrStorageNotFound) {
		return Result{}, ErrInvalid
	}
	if err != nil {
		return Result{}, transient("load family", err)
	}
	gen, err := s.generationOf(ctx, fam, hash)
	if err != nil {
		return Result{}, err
	}
	if fam.RevokedAt != nil || fam.ForgottenAt != nil {
		return Result{}, ErrInvalid
	}
	now := s.clock()
	if !now.Before(fam.ExpiresAt) || !now.Before(lastActivity(*fam).Add(fam.IdleTimeout)) {
		return Result{}, ErrExpired
	}
	rerotate := false
	switch gen {
	case fam.Generation:
		if res, ok := s.noop(ctx, fam, in.SessionToken); ok {
			return res, nil
		}
	case fam.ParentGeneration:
		if !now.After(fam.RotatedAt.Add(s.cfg.Grace)) {
			if err := s.checks(ctx, fam); err != nil {
				return Result{}, err
			}
			return s.replay(ctx, fam, in.RememberToken)
		}
		if fam.UsedAt != nil || fam.RerotatedFrom == gen {
			return Result{}, s.reuse(ctx, fam, gen)
		}
		// Lost response: the successor was never used, so one re-rotation from the parent is allowed.
		rerotate = true
	default:
		return Result{}, s.reuse(ctx, fam, gen)
	}
	if err := s.checks(ctx, fam); err != nil {
		return Result{}, err
	}
	if s.cfg.Cap != nil {
		if deny, err := s.cfg.Cap(ctx, fam.UserID, fam.SessionID); err != nil {
			if deny {
				return Result{}, ErrDenied
			}
			return Result{}, transient("session cap", err)
		}
	}
	res, done, err := s.advance(ctx, fam, in, gen, rerotate)
	if !done && err == nil {
		return Result{}, errRetry
	}
	return res, err
}

func transient(op string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrUnavailable, op, err)
}

func (s *Service) generationOf(ctx context.Context, fam *models.SessionFamily, hash []byte) (int64, error) {
	if equalHash(hash, fam.VerifierHash) {
		return fam.Generation, nil
	}
	gen, err := s.store.SessionFamilyTokenGeneration(ctx, fam.ID, hash)
	if errors.Is(err, models.ErrStorageNotFound) {
		return 0, ErrInvalid
	}
	if err != nil {
		return 0, transient("load token", err)
	}
	return gen, nil
}

// noop reports whether the caller already holds the family's live session.
func (s *Service) noop(ctx context.Context, fam *models.SessionFamily, sessionToken string) (Result, bool) {
	if sessionToken == "" {
		return Result{}, false
	}
	sess, err := s.sessions.SessionByID(ctx, fam.SessionID)
	if err != nil || sess == nil {
		return Result{}, false
	}
	now := s.clock()
	if sess.RevokedAt != nil || sess.Expired(now) || s.idleDead(sess, now) ||
		!equalHash(sess.TokenHash, crypto.HashToken(sessionToken)) {
		return Result{}, false
	}
	if err := s.store.MarkSessionFamilyUsed(ctx, fam.SessionID, now); err != nil {
		slog.Warn("theauth: mark session family used failed", "family_id", fam.ID.String(), "err", err.Error())
	}
	return Result{Session: *sess, Family: *fam, RememberExpiry: RememberExpiry(*fam)}, true
}
