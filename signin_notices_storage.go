package theauth

import (
	"context"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// SigninReportRecord is the stored state behind one "this was not me" link. Storage adapters read
// and write it; applications see SigninReport.
type SigninReportRecord = models.SigninReport

// KnownDeviceStorage is the optional capability behind Config.SigninNotices. It is detected by
// type assertion and is not part of Storage. Only hashes of device ids and link tokens are stored;
// storagetest.RunKnownDevices checks the contract.
type KnownDeviceStorage interface {
	// TouchKnownDevice reports whether the device is known for the user and, if so, moves its last
	// seen time to at.
	TouchKnownDevice(ctx context.Context, userID ULID, deviceHash []byte, at time.Time) (bool, error)
	// RecordKnownDevice stores the device for the user; recording it again only moves its last seen time.
	RecordKnownDevice(ctx context.Context, userID ULID, deviceHash []byte, at time.Time) error
	// ForgetKnownDevice removes one device of the user. A missing device is not an error.
	ForgetKnownDevice(ctx context.Context, userID ULID, deviceHash []byte) error
	// DeleteStaleKnownDevices removes devices of every user last seen before the given time.
	DeleteStaleKnownDevices(ctx context.Context, lastSeenBefore time.Time) (int64, error)
	CreateSigninReport(ctx context.Context, r SigninReportRecord) error
	// SigninReportByTokenHash returns the report in any state, or ErrStorageNotFound.
	SigninReportByTokenHash(ctx context.Context, tokenHash []byte) (*SigninReportRecord, error)
	// ConsumeSigninReport sets UsedAt to at in one conditional write, only while the report is unused
	// and expires after at, and returns the row. Otherwise it returns ErrStorageNotFound.
	ConsumeSigninReport(ctx context.Context, tokenHash []byte, at time.Time) (*SigninReportRecord, error)
	// DeleteExpiredSigninReports removes reports that expired at or before the given time.
	DeleteExpiredSigninReports(ctx context.Context, before time.Time) (int64, error)
}
