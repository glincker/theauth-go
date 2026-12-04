package storagetest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// KnownDevicesSuiteStorage is the storage RunKnownDevices needs.
type KnownDevicesSuiteStorage interface {
	theauth.UserStorage
	theauth.KnownDeviceStorage
}

// RunKnownDevices runs the contract behind Config.SigninNotices: per user known devices and single
// use report tokens. Times are whole seconds, which every backend must round-trip.
func RunKnownDevices(t *testing.T, store KnownDevicesSuiteStorage) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	owner := mkUser(t, store, "kd-owner@storagetest.example")
	other := mkUser(t, store, "kd-other@storagetest.example")

	touch := func(t *testing.T, user theauth.ULID, hash []byte, at time.Time) bool {
		t.Helper()
		known, err := store.TouchKnownDevice(ctx, user, hash, at)
		if err != nil {
			t.Fatalf("TouchKnownDevice: %v", err)
		}
		return known
	}
	record := func(t *testing.T, user theauth.ULID, hash []byte, at time.Time) {
		t.Helper()
		if err := store.RecordKnownDevice(ctx, user, hash, at); err != nil {
			t.Fatalf("RecordKnownDevice: %v", err)
		}
	}
	mk := func(t *testing.T, user theauth.ULID, tag string, expires time.Time) theauth.SigninReportRecord {
		t.Helper()
		r := theauth.SigninReportRecord{
			ID: newID(), UserID: user, TokenHash: sha256Hash([]byte(tag)), DeviceHash: sha256Hash([]byte("dev-" + tag)),
			UserAgent: "ua-" + tag, IPPrefix: "203.0.113.0/24", CreatedAt: now, ExpiresAt: expires,
		}
		if err := store.CreateSigninReport(ctx, r); err != nil {
			t.Fatalf("CreateSigninReport: %v", err)
		}
		return r
	}

	t.Run("DevicesArePerUser", func(t *testing.T) {
		h := sha256Hash([]byte("kd-device-1"))
		if touch(t, owner, h, now) {
			t.Fatal("unknown device reported known")
		}
		record(t, owner, h, now)
		record(t, owner, h, now.Add(time.Second))
		if !touch(t, owner, h, now.Add(time.Minute)) {
			t.Fatal("recorded device not known")
		}
		// A second touch at the same instant must still report the device as known.
		if !touch(t, owner, h, now.Add(time.Minute)) {
			t.Fatal("touching with an unchanged time lost the device")
		}
		if touch(t, other, h, now) {
			t.Fatal("device leaked to another user")
		}
	})

	t.Run("Forget", func(t *testing.T) {
		h, keep := sha256Hash([]byte("kd-forget")), sha256Hash([]byte("kd-keep"))
		record(t, owner, h, now)
		record(t, owner, keep, now)
		record(t, other, h, now)
		if err := store.ForgetKnownDevice(ctx, owner, h); err != nil {
			t.Fatalf("ForgetKnownDevice: %v", err)
		}
		if err := store.ForgetKnownDevice(ctx, owner, h); err != nil {
			t.Fatalf("ForgetKnownDevice twice: %v", err)
		}
		if touch(t, owner, h, now) || !touch(t, owner, keep, now) || !touch(t, other, h, now) {
			t.Fatal("forget removed the wrong rows")
		}
	})

	t.Run("StaleDevicesAreSwept", func(t *testing.T) {
		old, fresh := sha256Hash([]byte("kd-old")), sha256Hash([]byte("kd-fresh"))
		record(t, owner, old, now.Add(-48*time.Hour))
		record(t, owner, fresh, now.Add(-48*time.Hour))
		touch(t, owner, fresh, now)
		n, err := store.DeleteStaleKnownDevices(ctx, now.Add(-24*time.Hour))
		if err != nil || n < 1 {
			t.Fatalf("DeleteStaleKnownDevices = %d, %v", n, err)
		}
		if touch(t, owner, old, now) || !touch(t, owner, fresh, now) {
			t.Fatal("sweep kept a stale device or removed a fresh one")
		}
	})

	t.Run("ReportRoundTrip", func(t *testing.T) {
		r := mk(t, owner, "kd-rt", now.Add(time.Hour))
		got, err := store.SigninReportByTokenHash(ctx, r.TokenHash)
		if err != nil {
			t.Fatalf("SigninReportByTokenHash: %v", err)
		}
		if got.ID != r.ID || got.UserID != owner || !bytes.Equal(got.TokenHash, r.TokenHash) || !bytes.Equal(got.DeviceHash, r.DeviceHash) {
			t.Fatalf("ids or hashes not kept: %+v", got)
		}
		if got.UserAgent != r.UserAgent || got.IPPrefix != r.IPPrefix || !got.CreatedAt.Equal(now) || !got.ExpiresAt.Equal(r.ExpiresAt) || got.UsedAt != nil {
			t.Fatalf("fields not kept: %+v", got)
		}
		if _, err := store.SigninReportByTokenHash(ctx, sha256Hash([]byte("kd-missing"))); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("missing report = %v, want ErrStorageNotFound", err)
		}
	})

	t.Run("ReportWithoutDevice", func(t *testing.T) {
		r := theauth.SigninReportRecord{ID: newID(), UserID: owner, TokenHash: sha256Hash([]byte("kd-nodev")), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := store.CreateSigninReport(ctx, r); err != nil {
			t.Fatalf("CreateSigninReport: %v", err)
		}
		got, err := store.SigninReportByTokenHash(ctx, r.TokenHash)
		if err != nil || len(got.DeviceHash) != 0 {
			t.Fatalf("report without device = %+v, %v", got, err)
		}
	})

	t.Run("ConsumeIsSingleUse", func(t *testing.T) {
		r := mk(t, owner, "kd-once", now.Add(time.Hour))
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := store.ConsumeSigninReport(ctx, r.TokenHash, now.Add(time.Minute))
				switch {
				case err == nil:
					if got.ID != r.ID || got.UserID != owner || got.UsedAt == nil {
						t.Errorf("consumed row = %+v", got)
					}
					wins.Add(1)
				case !errors.Is(err, theauth.ErrStorageNotFound):
					t.Errorf("ConsumeSigninReport: %v", err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("consumed %d times, want 1", wins.Load())
		}
		got, err := store.SigninReportByTokenHash(ctx, r.TokenHash)
		if err != nil || got.UsedAt == nil {
			t.Fatalf("used report = %+v, %v", got, err)
		}
	})

	t.Run("ExpiredIsNotConsumed", func(t *testing.T) {
		r := mk(t, owner, "kd-expired", now.Add(time.Hour))
		for _, at := range []time.Time{r.ExpiresAt, r.ExpiresAt.Add(time.Second)} {
			if _, err := store.ConsumeSigninReport(ctx, r.TokenHash, at); !errors.Is(err, theauth.ErrStorageNotFound) {
				t.Fatalf("consume at %s = %v, want ErrStorageNotFound", at, err)
			}
		}
	})

	t.Run("ExpiredReportsAreSwept", func(t *testing.T) {
		gone := mk(t, owner, "kd-sweep-old", now.Add(-time.Hour))
		kept := mk(t, owner, "kd-sweep-new", now.Add(time.Hour))
		n, err := store.DeleteExpiredSigninReports(ctx, now)
		if err != nil || n < 1 {
			t.Fatalf("DeleteExpiredSigninReports = %d, %v", n, err)
		}
		if _, err := store.SigninReportByTokenHash(ctx, gone.TokenHash); !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("expired report survived the sweep: %v", err)
		}
		if _, err := store.SigninReportByTokenHash(ctx, kept.TokenHash); err != nil {
			t.Fatalf("live report swept: %v", err)
		}
	})
}
