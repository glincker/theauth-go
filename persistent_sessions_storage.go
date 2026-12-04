package theauth

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// SessionFamilyRecord is the stored state of one remembered device sign-in. Storage adapters read
// and write it; applications use SessionFamily.
type SessionFamilyRecord = models.SessionFamily

// SessionFamilyToken is one row of a family's remember token hash history.
type SessionFamilyToken = models.SessionFamilyToken

// SessionFamilyAdvance is a conditional rotation of a session family.
type SessionFamilyAdvance = models.SessionFamilyAdvance

// PersistentSessionStorage is the optional capability behind Config.PersistentSessions. It is
// detected by type assertion and is not part of Storage. Only hashes of remember tokens are
// stored. AdvanceSessionFamily must be one conditional write so that several instances agree on
// a single rotation; storagetest.RunPersistentSessions checks the contract.
//
// Experimental: may change in a minor release. See docs/STABILITY-AND-SECURITY.md.
type PersistentSessionStorage interface {
	// CreateSessionFamily stores a new family and its first token history row.
	CreateSessionFamily(ctx context.Context, f SessionFamilyRecord) error
	SessionFamilyByID(ctx context.Context, id ULID) (*SessionFamilyRecord, error)
	// SessionFamilyBySessionID returns the family whose current session is sessionID, or else the
	// family whose session before its last advance or rebind was sessionID.
	SessionFamilyBySessionID(ctx context.Context, sessionID ULID) (*SessionFamilyRecord, error)
	// SessionFamilyTokenGeneration returns the generation of a hash in the family's history.
	SessionFamilyTokenGeneration(ctx context.Context, familyID ULID, verifierHash []byte) (int64, error)
	// AddSessionFamilyToken inserts a history row; an identical existing row is not an error.
	AddSessionFamilyToken(ctx context.Context, t SessionFamilyToken) error
	// AdvanceSessionFamily applies the rotation only while the family is at in.FromGeneration, is
	// neither revoked nor forgotten, and (when in.Rerotate) RerotatedFrom differs from
	// in.ParentGeneration. It sets UsedAt to nil and reports whether it applied.
	AdvanceSessionFamily(ctx context.Context, in SessionFamilyAdvance) (bool, error)
	// MarkSessionFamilyUsed sets UsedAt and LastUsedAt to at on the unrevoked family whose current
	// session is sessionID, when UsedAt is nil.
	MarkSessionFamilyUsed(ctx context.Context, sessionID ULID, at time.Time) error
	// RebindSessionFamily moves an unrevoked family from session from to session to.
	RebindSessionFamily(ctx context.Context, familyID, from, to ULID) (bool, error)
	// RevokeSessionFamily sets RevokedAt and RevokeReason unless already revoked, and returns the row.
	RevokeSessionFamily(ctx context.Context, id ULID, reason string, at time.Time) (*SessionFamilyRecord, error)
	// RevokeUserSessionFamilies revokes the user's unrevoked families except the one whose current
	// session is keepSession (zero for none) and returns the rows it revoked.
	RevokeUserSessionFamilies(ctx context.Context, userID, keepSession ULID, reason string, at time.Time) ([]SessionFamilyRecord, error)
	// ForgetSessionFamily sets ForgottenAt on an unrevoked family.
	ForgetSessionFamily(ctx context.Context, id ULID, at time.Time) (bool, error)
	RenameSessionFamily(ctx context.Context, id ULID, label string) error
	// ListUserSessionFamilies returns the user's unrevoked families, forgotten ones included.
	ListUserSessionFamilies(ctx context.Context, userID ULID) ([]SessionFamilyRecord, error)
}
