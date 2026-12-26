// Package mailboxclaim settles an account the first time someone proves control of its mailbox:
// what was set up before that proof is removed unless the same signed-in user is the one proving it.
package mailboxclaim

import (
	"context"
	"errors"
	"fmt"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// Host is what the root supplies.
type Host interface {
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	MarkEmailVerified(ctx context.Context, userID models.ULID) error
	// HoldsAccount reports whether this request already carries a full session of userID.
	HoldsAccount(ctx context.Context, userID models.ULID) bool
	EndSessions(ctx context.Context, userID models.ULID) error
	RemoveCredentials(ctx context.Context, userID models.ULID) error
}

// Prove runs for a user whose mailbox was just proven and is a no-op on a verified account. It
// fails closed: on error the account stays unverified, so the next proof repeats the cleanup.
// With mark false the cleanup runs and the verified flag is left alone.
func Prove(ctx context.Context, h Host, userID models.ULID, mark bool) error {
	user, err := h.UserByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("theauth: mailbox proof: load user: %w", err)
	}
	if user.EmailVerifiedAt != nil {
		return nil
	}
	if !h.HoldsAccount(ctx, userID) {
		// Sessions end before and after, so none of them can add a credential in between.
		err := errors.Join(h.EndSessions(ctx, userID), h.RemoveCredentials(ctx, userID), h.EndSessions(ctx, userID))
		if err != nil {
			return fmt.Errorf("theauth: mailbox proof: %w", err)
		}
	}
	if !mark {
		return nil
	}
	if err := h.MarkEmailVerified(ctx, userID); err != nil {
		return fmt.Errorf("theauth: mailbox proof: mark verified: %w", err)
	}
	return nil
}
