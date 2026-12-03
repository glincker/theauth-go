// Package persist implements persistent sessions: a long-lived remember credential per device
// that mints a new short session when the old one dies. Tokens rotate on every refresh, only
// hashes are stored, and a token presented out of order revokes its whole family.
package persist

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// Store persists session families. Implementations must make AdvanceSessionFamily a single
// conditional write so that concurrent refreshes on several instances agree on one winner.
type Store interface {
	// CreateSessionFamily stores a new family and its first token history row.
	CreateSessionFamily(ctx context.Context, f models.SessionFamily) error
	SessionFamilyByID(ctx context.Context, id models.ULID) (*models.SessionFamily, error)
	// SessionFamilyBySessionID returns the family whose current session is sessionID.
	SessionFamilyBySessionID(ctx context.Context, sessionID models.ULID) (*models.SessionFamily, error)
	// SessionFamilyTokenGeneration returns the generation of a token in the family's history.
	SessionFamilyTokenGeneration(ctx context.Context, familyID models.ULID, verifierHash []byte) (int64, error)
	// AddSessionFamilyToken inserts a history row; an existing identical row is not an error.
	AddSessionFamilyToken(ctx context.Context, t models.SessionFamilyToken) error
	// AdvanceSessionFamily applies the rotation when its conditions hold and reports whether it did.
	AdvanceSessionFamily(ctx context.Context, in models.SessionFamilyAdvance) (bool, error)
	// MarkSessionFamilyUsed sets UsedAt and LastUsedAt on the family whose current session is
	// sessionID, when UsedAt is unset.
	MarkSessionFamilyUsed(ctx context.Context, sessionID models.ULID, at time.Time) error
	// RebindSessionFamily moves a live family from session from to session to.
	RebindSessionFamily(ctx context.Context, familyID, from, to models.ULID) (bool, error)
	// RevokeSessionFamily marks the family revoked (keeping an earlier revocation) and returns it.
	RevokeSessionFamily(ctx context.Context, id models.ULID, reason string, at time.Time) (*models.SessionFamily, error)
	// RevokeUserSessionFamilies revokes every unrevoked family of userID except the one whose
	// current session is keepSession, and returns the families it revoked.
	RevokeUserSessionFamilies(ctx context.Context, userID, keepSession models.ULID, reason string, at time.Time) ([]models.SessionFamily, error)
	// ForgetSessionFamily turns remember off for a family without touching its session.
	ForgetSessionFamily(ctx context.Context, id models.ULID, at time.Time) (bool, error)
	RenameSessionFamily(ctx context.Context, id models.ULID, label string) error
	// ListUserSessionFamilies returns the user's unrevoked families, forgotten ones included.
	ListUserSessionFamilies(ctx context.Context, userID models.ULID) ([]models.SessionFamily, error)
}

// Sessions is the session storage subset the service needs.
type Sessions interface {
	CreateSession(ctx context.Context, s models.Session) (models.Session, error)
	SessionByID(ctx context.Context, id models.ULID) (*models.Session, error)
	RevokeSession(ctx context.Context, id models.ULID) error
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
}
