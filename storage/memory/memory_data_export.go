package memory

import (
	"context"
	"slices"
	"time"

	"github.com/glincker/theauth-go/v2"
)

var (
	_ theauth.SAMLIdentityListStorage = (*Store)(nil)
	_ theauth.KnownDeviceListStorage  = (*Store)(nil)
	_ theauth.EmailChangeListStorage  = (*Store)(nil)
)

// SAMLIdentitiesByUserID implements theauth.SAMLIdentityListStorage.
func (s *Store) SAMLIdentitiesByUserID(_ context.Context, userID theauth.ULID) ([]theauth.SAMLIdentity, error) {
	// A write lock: ensureV07 may build the state.
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []theauth.SAMLIdentity
	for _, i := range s.ensureV07().samlIdentities {
		if i.UserID == userID {
			i.LastLoginAt = cloneTime(i.LastLoginAt)
			out = append(out, i)
		}
	}
	slices.SortFunc(out, func(a, b theauth.SAMLIdentity) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// ListKnownDevices implements theauth.KnownDeviceListStorage.
func (s *Store) ListKnownDevices(_ context.Context, userID theauth.ULID) ([]theauth.KnownDeviceRecord, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []theauth.KnownDeviceRecord
	for k, d := range st.devices {
		if k.user == userID {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b theauth.KnownDeviceRecord) int { return a.FirstSeenAt.Compare(b.FirstSeenAt) })
	return out, nil
}

// ListSigninReports implements theauth.KnownDeviceListStorage.
func (s *Store) ListSigninReports(_ context.Context, userID theauth.ULID) ([]theauth.SigninReportRecord, error) {
	st := &s.notices
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []theauth.SigninReportRecord
	for _, r := range st.reports {
		if r.UserID == userID {
			c := cloneReport(r)
			c.TokenHash, c.DeviceHash = nil, nil
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b theauth.SigninReportRecord) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// ListPendingEmailChanges implements theauth.EmailChangeListStorage.
func (s *Store) ListPendingEmailChanges(_ context.Context, userID theauth.ULID, at time.Time) ([]theauth.EmailChangeRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []theauth.EmailChangeRecord
	for _, r := range s.emailChanges {
		if r.UserID == userID && r.Kind == theauth.EmailChangeKindConfirm && r.UsedAt == nil && r.ExpiresAt.After(at) {
			c := cloneEmailChange(r)
			c.TokenHash = nil
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b theauth.EmailChangeRecord) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}
