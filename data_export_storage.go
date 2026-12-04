package theauth

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// The list capabilities behind sections of a data export. Each is optional, detected by type
// assertion and not part of Storage: without one the section is reported unavailable. All return
// only rows of the given user, and storagetest.RunDataExport checks the contract.

// KnownDeviceRecord is one recognized device of a user, without its hash.
type KnownDeviceRecord = models.KnownDevice

// SAMLIdentityListStorage lists the SAML identities linked to a user.
type SAMLIdentityListStorage interface {
	// SAMLIdentitiesByUserID returns the user's SAML identities, oldest first.
	SAMLIdentitiesByUserID(ctx context.Context, userID ULID) ([]SAMLIdentity, error)
}

// KnownDeviceListStorage lists what sign-in notices keep about a user.
type KnownDeviceListStorage interface {
	// ListKnownDevices returns the user's known devices, oldest first.
	ListKnownDevices(ctx context.Context, userID ULID) ([]KnownDeviceRecord, error)
	// ListSigninReports returns the user's stored report links in any state, oldest first. TokenHash
	// and DeviceHash may be left empty.
	ListSigninReports(ctx context.Context, userID ULID) ([]SigninReportRecord, error)
}

// EmailChangeListStorage lists the pending email changes of a user.
type EmailChangeListStorage interface {
	// ListPendingEmailChanges returns the user's unused confirm records that expire after at, newest
	// first. TokenHash may be left empty.
	ListPendingEmailChanges(ctx context.Context, userID ULID, at time.Time) ([]EmailChangeRecord, error)
}
