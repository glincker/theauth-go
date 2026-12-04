package models

import (
	"errors"
	"time"
)

// Email change record kinds.
const (
	EmailChangeKindConfirm = "confirm"
	EmailChangeKindUndo    = "undo"
)

// ErrEmailChangeAddressTaken is returned by storage when the unique email constraint refuses the
// target address.
var ErrEmailChangeAddressTaken = errors.New("theauth: email address is already in use")

// EmailChange is the stored state behind one confirm or undo link. Only the token hash is kept.
type EmailChange struct {
	ID     ULID
	UserID ULID
	// SessionID is the session that asked for a confirm record; the link dies with it.
	SessionID ULID
	Kind      string
	TokenHash []byte
	// OldEmail is the address before the change; an undo link restores it.
	OldEmail string
	// OldEmailVerifiedAt is the verified state of OldEmail before the change; an undo restores it.
	OldEmailVerifiedAt *time.Time
	NewEmail           string
	// RequestedAt, on an undo record, is when the change was asked for: the undo removes
	// credentials added since.
	RequestedAt *time.Time
	CreatedAt   time.Time
	ExpiresAt   time.Time
	UsedAt      *time.Time
}
