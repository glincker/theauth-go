package theauth

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// EmailChangeRecord is the stored state behind one confirm or undo link. Storage adapters read and
// write it.
type EmailChangeRecord = models.EmailChange

// The kinds of an EmailChangeRecord.
const (
	EmailChangeKindConfirm = models.EmailChangeKindConfirm
	EmailChangeKindUndo    = models.EmailChangeKindUndo
)

// ErrEmailChangeAddressTaken is returned by EmailChangeStorage when the unique email constraint
// refuses the target address.
var ErrEmailChangeAddressTaken = models.ErrEmailChangeAddressTaken

// EmailChangeStorage is the optional capability behind Config.EmailChange. It is detected by type
// assertion and is not part of Storage. Only token hashes are stored. ApplyEmailChange and
// RevertEmailChange must each be one transaction; storagetest.RunEmailChange checks the contract.
type EmailChangeStorage interface {
	// CreateEmailChange stores a pending confirm record and removes the user's other confirm records.
	CreateEmailChange(ctx context.Context, r EmailChangeRecord) error
	// DeletePendingEmailChanges removes the user's confirm records and returns how many there were.
	// Account recovery calls it.
	DeletePendingEmailChanges(ctx context.Context, userID ULID) (int64, error)
	// CancelEmailChangeUndos removes, atomically, the user's unused undo records that expire after at
	// and whose NewEmail is newEmail (compared case insensitively), and returns the removed records.
	CancelEmailChangeUndos(ctx context.Context, userID ULID, newEmail string, at time.Time) ([]EmailChangeRecord, error)
	// EmailChangeByTokenHash returns the record in any state, or ErrStorageNotFound.
	EmailChangeByTokenHash(ctx context.Context, tokenHash []byte) (*EmailChangeRecord, error)
	// ApplyEmailChange spends an unused confirm record that expires after at, moves the user from
	// OldEmail to NewEmail marked verified at at, stores undo when non nil, and deletes the user's
	// password reset tokens and the magic links of both addresses. It returns ErrStorageNotFound when
	// the record cannot be spent or the user no longer has OldEmail, and ErrEmailChangeAddressTaken
	// when another account holds NewEmail. A failure changes nothing.
	ApplyEmailChange(ctx context.Context, tokenHash []byte, at time.Time, undo *EmailChangeRecord) (*EmailChangeRecord, error)
	// RevertEmailChange spends an unused undo record that expires after at, restores OldEmail with the
	// record's OldEmailVerifiedAt (never marking it verified on its own), deletes the user's confirm records, the undo records created at or after this
	// one, the user's password reset tokens and the magic links of the involved addresses. It returns
	// the record and the address the user had just before. Errors are as for ApplyEmailChange.
	RevertEmailChange(ctx context.Context, tokenHash []byte, at time.Time) (r *EmailChangeRecord, previousEmail string, err error)
	// EmailReservedForUndo reports whether an unused undo record that expires after at holds email
	// (compared case insensitively) for a user other than except.
	EmailReservedForUndo(ctx context.Context, email string, except ULID, at time.Time) (bool, error)
	// EmailChangeIdentityManaged reports whether an external directory owns the user's address: the
	// user has a SAML identity or a SCIM external id, or belongs to an organization with a live SCIM
	// token.
	EmailChangeIdentityManaged(ctx context.Context, userID ULID) (bool, error)
	// DeleteExpiredEmailChanges removes records that expired at or before the given time.
	DeleteExpiredEmailChanges(ctx context.Context, before time.Time) (int64, error)
}
