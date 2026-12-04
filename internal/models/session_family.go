package models

import "time"

// SessionFamily is the stored state of one remembered device sign-in: which generation of the
// remember token is current, the session paired with it and the lifetime limits. Only SHA-256
// hashes of remember token verifiers are stored.
type SessionFamily struct {
	ID     ULID
	UserID ULID
	// SessionID is the session minted with the current generation.
	SessionID  ULID
	Generation int64
	// ParentGeneration is the generation whose token derived the current one, -1 for the first.
	ParentGeneration int64
	// RerotatedFrom is the parent generation a lost-response re-rotation already used, -1 for none.
	RerotatedFrom int64
	// VerifierHash is the SHA-256 of the current token's verifier.
	VerifierHash []byte
	Method       string
	AuthMethods  []string
	AuthTime     time.Time
	UserAgent    string
	IP           string
	Label        string
	// CreatedAt is the original sign-in; the absolute lifetime counts from it.
	CreatedAt  time.Time
	RotatedAt  time.Time
	LastUsedAt time.Time
	// UsedAt is set once the current generation was used: its session authenticated a request or
	// its token was presented while the session was alive.
	UsedAt       *time.Time
	IdleTimeout  time.Duration
	ExpiresAt    time.Time
	ForgottenAt  *time.Time
	RevokedAt    *time.Time
	RevokeReason string
}

// SessionFamilyToken is one entry of a family's token history, so any earlier token is recognised.
type SessionFamilyToken struct {
	FamilyID     ULID
	VerifierHash []byte
	Generation   int64
	CreatedAt    time.Time
}

// SessionFamilyAdvance is a conditional rotation: it applies only while the family is at
// FromGeneration, not revoked or forgotten, and (when Rerotate) RerotatedFrom differs from
// ParentGeneration.
type SessionFamilyAdvance struct {
	FamilyID         ULID
	FromGeneration   int64
	ParentGeneration int64
	Rerotate         bool
	VerifierHash     []byte
	SessionID        ULID
	UserAgent        string
	IP               string
	At               time.Time
	IdleTimeout      time.Duration
	ExpiresAt        time.Time
}
