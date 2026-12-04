package memory

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.KnownDeviceStorage = (*Store)(nil)

type knownDeviceKey struct {
	user theauth.ULID
	hash string
}

// signinNotices holds known devices and report links behind their own lock, created on first use.
type signinNotices struct {
	mu      sync.Mutex
	devices map[knownDeviceKey]theauth.KnownDeviceRecord
	reports map[string]theauth.SigninReportRecord
}

func (st *signinNotices) ready() {
	if st.devices == nil {
		st.devices = map[knownDeviceKey]theauth.KnownDeviceRecord{}
		st.reports = map[string]theauth.SigninReportRecord{}
	}
}

func cloneReport(r theauth.SigninReportRecord) theauth.SigninReportRecord {
	r.TokenHash, r.DeviceHash = bytes.Clone(r.TokenHash), bytes.Clone(r.DeviceHash)
	if r.UsedAt != nil {
		t := *r.UsedAt
		r.UsedAt = &t
	}
	return r
}

// TouchKnownDevice implements theauth.KnownDeviceStorage.
func (s *Store) TouchKnownDevice(_ context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) (bool, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	k := knownDeviceKey{userID, string(deviceHash)}
	d, ok := st.devices[k]
	if !ok {
		return false, nil
	}
	d.LastSeenAt = at
	st.devices[k] = d
	return true, nil
}

// RecordKnownDevice implements theauth.KnownDeviceStorage.
func (s *Store) RecordKnownDevice(_ context.Context, userID theauth.ULID, deviceHash []byte, at time.Time) error {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	k := knownDeviceKey{userID, string(deviceHash)}
	d, ok := st.devices[k]
	if !ok {
		d.FirstSeenAt = at
	}
	d.LastSeenAt = at
	st.devices[k] = d
	return nil
}

// ForgetKnownDevice implements theauth.KnownDeviceStorage.
func (s *Store) ForgetKnownDevice(_ context.Context, userID theauth.ULID, deviceHash []byte) error {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.devices, knownDeviceKey{userID, string(deviceHash)})
	return nil
}

// DeleteStaleKnownDevices implements theauth.KnownDeviceStorage.
func (s *Store) DeleteStaleKnownDevices(_ context.Context, lastSeenBefore time.Time) (int64, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	var n int64
	for k, d := range st.devices {
		if d.LastSeenAt.Before(lastSeenBefore) {
			delete(st.devices, k)
			n++
		}
	}
	return n, nil
}

// CreateSigninReport implements theauth.KnownDeviceStorage.
func (s *Store) CreateSigninReport(_ context.Context, r theauth.SigninReportRecord) error {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	st.reports[string(r.TokenHash)] = cloneReport(r)
	return nil
}

// SigninReportByTokenHash implements theauth.KnownDeviceStorage.
func (s *Store) SigninReportByTokenHash(_ context.Context, tokenHash []byte) (*theauth.SigninReportRecord, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	r, ok := st.reports[string(tokenHash)]
	if !ok {
		return nil, storage.ErrNotFound
	}
	r = cloneReport(r)
	return &r, nil
}

// ConsumeSigninReport implements theauth.KnownDeviceStorage.
func (s *Store) ConsumeSigninReport(_ context.Context, tokenHash []byte, at time.Time) (*theauth.SigninReportRecord, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	r, ok := st.reports[string(tokenHash)]
	if !ok || r.UsedAt != nil || !r.ExpiresAt.After(at) {
		return nil, storage.ErrNotFound
	}
	r.UsedAt = &at
	st.reports[string(tokenHash)] = cloneReport(r)
	r = cloneReport(r)
	return &r, nil
}

// DeleteExpiredSigninReports implements theauth.KnownDeviceStorage.
func (s *Store) DeleteExpiredSigninReports(_ context.Context, before time.Time) (int64, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	var n int64
	for k, r := range st.reports {
		if !r.ExpiresAt.After(before) {
			delete(st.reports, k)
			n++
		}
	}
	return n, nil
}

// deleteUser drops every device and report of the user.
func (st *signinNotices) deleteUser(userID theauth.ULID) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for k := range st.devices {
		if k.user == userID {
			delete(st.devices, k)
		}
	}
	for k, r := range st.reports {
		if r.UserID == userID {
			delete(st.reports, k)
		}
	}
}
