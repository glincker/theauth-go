package memory

import (
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

var _ theauth.EmailChangeStorage = (*Store)(nil)

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

func cloneEmailChange(r theauth.EmailChangeRecord) theauth.EmailChangeRecord {
	r.TokenHash = bytes.Clone(r.TokenHash)
	r.UsedAt = cloneTime(r.UsedAt)
	r.OldEmailVerifiedAt = cloneTime(r.OldEmailVerifiedAt)
	r.RequestedAt = cloneTime(r.RequestedAt)
	return r
}

func (s *Store) putEmailChange(r theauth.EmailChangeRecord) {
	if s.emailChanges == nil {
		s.emailChanges = map[string]theauth.EmailChangeRecord{}
	}
	s.emailChanges[string(r.TokenHash)] = cloneEmailChange(r)
}

// CreateEmailChange implements theauth.EmailChangeStorage.
func (s *Store) CreateEmailChange(_ context.Context, r theauth.EmailChangeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[r.UserID]; !ok {
		return storage.ErrNotFound
	}
	for k, old := range s.emailChanges {
		if old.UserID == r.UserID && old.Kind == theauth.EmailChangeKindConfirm {
			delete(s.emailChanges, k)
		}
	}
	s.putEmailChange(r)
	return nil
}

// DeletePendingEmailChanges implements theauth.EmailChangeStorage.
func (s *Store) DeletePendingEmailChanges(_ context.Context, userID theauth.ULID) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, r := range s.emailChanges {
		if r.UserID == userID && r.Kind == theauth.EmailChangeKindConfirm {
			delete(s.emailChanges, k)
			n++
		}
	}
	return n, nil
}

// CancelEmailChangeUndos implements theauth.EmailChangeStorage.
func (s *Store) CancelEmailChangeUndos(_ context.Context, userID theauth.ULID, newEmail string, at time.Time) ([]theauth.EmailChangeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed []theauth.EmailChangeRecord
	for k, r := range s.emailChanges {
		if r.UserID == userID && r.Kind == theauth.EmailChangeKindUndo && r.UsedAt == nil &&
			r.ExpiresAt.After(at) && strings.EqualFold(r.NewEmail, newEmail) {
			removed = append(removed, cloneEmailChange(r))
			delete(s.emailChanges, k)
		}
	}
	return removed, nil
}

// EmailChangeByTokenHash implements theauth.EmailChangeStorage.
func (s *Store) EmailChangeByTokenHash(_ context.Context, tokenHash []byte) (*theauth.EmailChangeRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.emailChanges[string(tokenHash)]
	if !ok {
		return nil, storage.ErrNotFound
	}
	r = cloneEmailChange(r)
	return &r, nil
}

// spendable returns the unused, unexpired record of a kind and its user. Callers hold s.mu.
func (s *Store) spendable(tokenHash []byte, kind string, at time.Time) (theauth.EmailChangeRecord, theauth.User, error) {
	r, ok := s.emailChanges[string(tokenHash)]
	if !ok || r.Kind != kind || r.UsedAt != nil || !r.ExpiresAt.After(at) {
		return r, theauth.User{}, storage.ErrNotFound
	}
	u, ok := s.users[r.UserID]
	if !ok {
		return r, u, storage.ErrNotFound
	}
	return r, u, nil
}

func (s *Store) emailHeld(addr string, except theauth.ULID) bool {
	for id, u := range s.users {
		if id != except && strings.EqualFold(u.Email, addr) {
			return true
		}
	}
	return false
}

// moveEmail rewrites the address and its verified state and drops the reset tokens and magic links.
// Callers hold s.mu.
func (s *Store) moveEmail(u theauth.User, addr string, verified *time.Time, at time.Time, linked ...string) {
	u.Email, u.EmailVerifiedAt, u.UpdatedAt = addr, cloneTime(verified), at
	s.users[u.ID] = u
	for id, v := range s.resetTokens {
		if v.UserID == u.ID {
			delete(s.resetTokens, id)
		}
	}
	for id, v := range s.magicLinks {
		for _, a := range linked {
			if strings.EqualFold(v.Email, a) {
				delete(s.magicLinks, id)
			}
		}
	}
}

// ApplyEmailChange implements theauth.EmailChangeStorage.
func (s *Store) ApplyEmailChange(_ context.Context, tokenHash []byte, at time.Time, undo *theauth.EmailChangeRecord) (*theauth.EmailChangeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, u, err := s.spendable(tokenHash, theauth.EmailChangeKindConfirm, at)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Email, r.OldEmail) {
		return nil, storage.ErrNotFound
	}
	if s.emailHeld(r.NewEmail, u.ID) {
		return nil, theauth.ErrEmailChangeAddressTaken
	}
	r.UsedAt = &at
	s.putEmailChange(r)
	if undo != nil {
		s.putEmailChange(*undo)
	}
	s.moveEmail(u, r.NewEmail, &at, at, r.OldEmail, r.NewEmail)
	r = cloneEmailChange(r)
	return &r, nil
}

// RevertEmailChange implements theauth.EmailChangeStorage.
func (s *Store) RevertEmailChange(_ context.Context, tokenHash []byte, at time.Time) (*theauth.EmailChangeRecord, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, u, err := s.spendable(tokenHash, theauth.EmailChangeKindUndo, at)
	if err != nil {
		return nil, "", err
	}
	if s.emailHeld(r.OldEmail, u.ID) {
		return nil, "", theauth.ErrEmailChangeAddressTaken
	}
	r.UsedAt = &at
	s.putEmailChange(r)
	for k, o := range s.emailChanges {
		if o.UserID != u.ID || k == string(tokenHash) {
			continue
		}
		if o.Kind == theauth.EmailChangeKindConfirm || !o.CreatedAt.Before(r.CreatedAt) {
			delete(s.emailChanges, k)
		}
	}
	previous := u.Email
	s.moveEmail(u, r.OldEmail, r.OldEmailVerifiedAt, at, r.OldEmail, r.NewEmail, previous)
	r = cloneEmailChange(r)
	return &r, previous, nil
}

// EmailReservedForUndo implements theauth.EmailChangeStorage.
func (s *Store) EmailReservedForUndo(_ context.Context, email string, except theauth.ULID, at time.Time) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.emailChanges {
		if r.Kind == theauth.EmailChangeKindUndo && r.UsedAt == nil && r.ExpiresAt.After(at) &&
			r.UserID != except && strings.EqualFold(r.OldEmail, email) {
			return true, nil
		}
	}
	return false, nil
}

// EmailChangeIdentityManaged implements theauth.EmailChangeStorage.
func (s *Store) EmailChangeIdentityManaged(_ context.Context, userID theauth.ULID) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[userID]
	if !ok {
		return false, storage.ErrNotFound
	}
	if u.ExternalID != "" {
		return true, nil
	}
	v := s.v07
	if v == nil {
		return false, nil
	}
	for _, i := range v.samlIdentities {
		if i.UserID == userID {
			return true, nil
		}
	}
	for _, t := range v.scimTokens {
		if _, member := v.members[memberKey{t.OrganizationID, userID}]; member && t.RevokedAt == nil {
			return true, nil
		}
	}
	return false, nil
}

// DeleteExpiredEmailChanges implements theauth.EmailChangeStorage.
func (s *Store) DeleteExpiredEmailChanges(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, r := range s.emailChanges {
		if !r.ExpiresAt.After(before) {
			delete(s.emailChanges, k)
			n++
		}
	}
	return n, nil
}
