package memory

import (
	"bytes"
	"context"
	"sort"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.PersistentSessionStorage = (*Store)(nil)

// families holds persistent session state behind its own lock, created on first use.
type families struct {
	mu     sync.Mutex
	rows   map[theauth.ULID]theauth.SessionFamilyRecord
	tokens map[theauth.ULID]map[string]int64
	// prev maps a family to the session it held before its last advance or rebind.
	prev map[theauth.ULID]theauth.ULID
}

// fam returns the family state with its maps ready. Callers lock st.mu first.
func (s *Store) fam() *families { return &s.families }

func (st *families) ready() {
	if st.rows == nil {
		st.rows = map[theauth.ULID]theauth.SessionFamilyRecord{}
		st.tokens = map[theauth.ULID]map[string]int64{}
		st.prev = map[theauth.ULID]theauth.ULID{}
	}
}

func cloneFamily(f theauth.SessionFamilyRecord) theauth.SessionFamilyRecord {
	f.VerifierHash = bytes.Clone(f.VerifierHash)
	f.AuthMethods = append([]string(nil), f.AuthMethods...)
	for _, p := range []**time.Time{&f.UsedAt, &f.ForgottenAt, &f.RevokedAt} {
		if *p != nil {
			t := **p
			*p = &t
		}
	}
	return f
}

// CreateSessionFamily implements theauth.PersistentSessionStorage.
func (s *Store) CreateSessionFamily(_ context.Context, f theauth.SessionFamilyRecord) error {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	st.rows[f.ID] = cloneFamily(f)
	st.tokens[f.ID] = map[string]int64{string(f.VerifierHash): f.Generation}
	return nil
}

// SessionFamilyByID implements theauth.PersistentSessionStorage.
func (s *Store) SessionFamilyByID(_ context.Context, id theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	f, ok := st.rows[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	c := cloneFamily(f)
	return &c, nil
}

// SessionFamilyBySessionID implements theauth.PersistentSessionStorage.
func (s *Store) SessionFamilyBySessionID(_ context.Context, sessionID theauth.ULID) (*theauth.SessionFamilyRecord, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	for _, f := range st.rows {
		if f.SessionID == sessionID {
			c := cloneFamily(f)
			return &c, nil
		}
	}
	for id, p := range st.prev {
		if p == sessionID {
			c := cloneFamily(st.rows[id])
			return &c, nil
		}
	}
	return nil, storage.ErrNotFound
}

// SessionFamilyTokenGeneration implements theauth.PersistentSessionStorage.
func (s *Store) SessionFamilyTokenGeneration(_ context.Context, familyID theauth.ULID, hash []byte) (int64, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	g, ok := st.tokens[familyID][string(hash)]
	if !ok {
		return 0, storage.ErrNotFound
	}
	return g, nil
}

// AddSessionFamilyToken implements theauth.PersistentSessionStorage.
func (s *Store) AddSessionFamilyToken(_ context.Context, t theauth.SessionFamilyToken) error {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	m := st.tokens[t.FamilyID]
	if m == nil {
		m = map[string]int64{}
		st.tokens[t.FamilyID] = m
	}
	if _, ok := m[string(t.VerifierHash)]; !ok {
		m[string(t.VerifierHash)] = t.Generation
	}
	return nil
}

// AdvanceSessionFamily implements theauth.PersistentSessionStorage.
func (s *Store) AdvanceSessionFamily(_ context.Context, in theauth.SessionFamilyAdvance) (bool, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	f, ok := st.rows[in.FamilyID]
	if !ok || f.Generation != in.FromGeneration || f.RevokedAt != nil || f.ForgottenAt != nil {
		return false, nil
	}
	if in.Rerotate {
		if f.RerotatedFrom == in.ParentGeneration {
			return false, nil
		}
		f.RerotatedFrom = in.ParentGeneration
	}
	st.prev[in.FamilyID] = f.SessionID
	f.Generation = in.FromGeneration + 1
	f.ParentGeneration = in.ParentGeneration
	f.VerifierHash = bytes.Clone(in.VerifierHash)
	f.SessionID = in.SessionID
	f.UserAgent, f.IP = in.UserAgent, in.IP
	f.RotatedAt, f.LastUsedAt, f.UsedAt = in.At, in.At, nil
	f.IdleTimeout, f.ExpiresAt = in.IdleTimeout, in.ExpiresAt
	st.rows[in.FamilyID] = f
	return true, nil
}

// MarkSessionFamilyUsed implements theauth.PersistentSessionStorage.
func (s *Store) MarkSessionFamilyUsed(_ context.Context, sessionID theauth.ULID, at time.Time) error {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	for id, f := range st.rows {
		if f.SessionID == sessionID && f.RevokedAt == nil && f.UsedAt == nil {
			t := at
			f.UsedAt = &t
			if at.After(f.LastUsedAt) {
				f.LastUsedAt = at
			}
			st.rows[id] = f
		}
	}
	return nil
}

// RebindSessionFamily implements theauth.PersistentSessionStorage.
func (s *Store) RebindSessionFamily(_ context.Context, familyID, from, to theauth.ULID) (bool, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	f, ok := st.rows[familyID]
	if !ok || f.SessionID != from || f.RevokedAt != nil {
		return false, nil
	}
	st.prev[familyID] = f.SessionID
	f.SessionID = to
	st.rows[familyID] = f
	return true, nil
}

// RevokeSessionFamily implements theauth.PersistentSessionStorage.
func (s *Store) RevokeSessionFamily(_ context.Context, id theauth.ULID, reason string, at time.Time) (*theauth.SessionFamilyRecord, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	f, ok := st.rows[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	if f.RevokedAt == nil {
		t := at
		f.RevokedAt, f.RevokeReason = &t, reason
		st.rows[id] = f
	}
	c := cloneFamily(f)
	return &c, nil
}

// RevokeUserSessionFamilies implements theauth.PersistentSessionStorage.
func (s *Store) RevokeUserSessionFamilies(_ context.Context, userID, keepSession theauth.ULID, reason string, at time.Time) ([]theauth.SessionFamilyRecord, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	var out []theauth.SessionFamilyRecord
	for id, f := range st.rows {
		if f.UserID != userID || f.RevokedAt != nil || (keepSession != (theauth.ULID{}) && f.SessionID == keepSession) {
			continue
		}
		t := at
		f.RevokedAt, f.RevokeReason = &t, reason
		st.rows[id] = f
		out = append(out, cloneFamily(f))
	}
	return out, nil
}

// ForgetSessionFamily implements theauth.PersistentSessionStorage.
func (s *Store) ForgetSessionFamily(_ context.Context, id theauth.ULID, at time.Time) (bool, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	f, ok := st.rows[id]
	if !ok || f.RevokedAt != nil {
		return false, nil
	}
	if f.ForgottenAt == nil {
		t := at
		f.ForgottenAt = &t
		st.rows[id] = f
	}
	return true, nil
}

// RenameSessionFamily implements theauth.PersistentSessionStorage.
func (s *Store) RenameSessionFamily(_ context.Context, id theauth.ULID, label string) error {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	f, ok := st.rows[id]
	if !ok {
		return storage.ErrNotFound
	}
	f.Label = label
	st.rows[id] = f
	return nil
}

// ListUserSessionFamilies implements theauth.PersistentSessionStorage.
func (s *Store) ListUserSessionFamilies(_ context.Context, userID theauth.ULID) ([]theauth.SessionFamilyRecord, error) {
	st := s.fam()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ready()
	var out []theauth.SessionFamilyRecord
	for _, f := range st.rows {
		if f.UserID == userID && f.RevokedAt == nil {
			out = append(out, cloneFamily(f))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}
