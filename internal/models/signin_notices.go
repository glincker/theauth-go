package models

import "time"

// SigninReport is the stored state behind one "this was not me" link. Only SHA-256 hashes of the
// link token and of the device id are stored.
type SigninReport struct {
	// ID is the notice the link was sent with.
	ID        ULID
	UserID    ULID
	TokenHash []byte
	// DeviceHash is the device the sign-in was recorded for, empty when there was none.
	DeviceHash []byte
	UserAgent  string
	IPPrefix   string
	// CreatedAt is when the reported sign-in completed.
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}
