package models

import "time"

// KnownDevice is one recognized device of a user as listed for data export. It carries no hash.
type KnownDevice struct {
	FirstSeenAt time.Time
	LastSeenAt  time.Time
}
