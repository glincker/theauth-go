package memory

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

// memory_connected_apps.go: in-memory ConnectedAppStorage over the authorization server maps.

var _ theauth.ConnectedAppStorage = (*Store)(nil)

type grantKey struct {
	user   theauth.ULID
	client string
}

type grantState struct {
	mu    sync.Mutex
	marks map[grantKey]theauth.OAuthGrantRevocation
}

func sameUser(id *theauth.ULID, user theauth.ULID) bool { return id != nil && *id == user }

func (s *Store) ListUserOAuthGrants(_ context.Context, userID theauth.ULID, now time.Time) ([]theauth.OAuthGrantRow, error) {
	v := s.ensureV20()
	v.mu.RLock()
	defer v.mu.RUnlock()
	var out []theauth.OAuthGrantRow
	for _, t := range v.refreshTokens {
		if !sameUser(t.UserID, userID) || t.RevokedAt != nil || !t.ExpiresAt.After(now) {
			continue
		}
		first := t.IssuedAt
		for _, k := range v.refreshTokensByF[t.FamilyID] {
			if at := v.refreshTokens[k].IssuedAt; at.Before(first) {
				first = at
			}
		}
		out = append(out, theauth.OAuthGrantRow{
			ClientID: t.ClientID, FamilyID: t.FamilyID, Scope: slices.Clone(t.Scope), Resource: t.Resource,
			FirstIssuedAt: first, IssuedAt: t.IssuedAt, ExpiresAt: t.ExpiresAt,
		})
	}
	return out, nil
}

func (s *Store) PutOAuthGrantRevocation(_ context.Context, r theauth.OAuthGrantRevocation) error {
	g := &s.grants
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.marks == nil {
		g.marks = map[grantKey]theauth.OAuthGrantRevocation{}
	}
	now := time.Now()
	for k, m := range g.marks {
		if !m.ExpiresAt.After(now) {
			delete(g.marks, k)
		}
	}
	k := grantKey{r.UserID, r.ClientID}
	if old, ok := g.marks[k]; ok {
		if old.CompletedAt.After(r.CompletedAt) {
			r.CompletedAt = old.CompletedAt
		}
		if old.RevokedAt.After(r.RevokedAt) {
			r.RevokedAt = old.RevokedAt
		}
		if old.ExpiresAt.After(r.ExpiresAt) {
			r.ExpiresAt = old.ExpiresAt
		}
	}
	g.marks[k] = r
	return nil
}

func (s *Store) OAuthGrantRevocationByUserClient(_ context.Context, userID theauth.ULID, clientID string) (*theauth.OAuthGrantRevocation, error) {
	g := &s.grants
	g.mu.Lock()
	defer g.mu.Unlock()
	m, ok := g.marks[grantKey{userID, clientID}]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return &m, nil
}

func (s *Store) DeleteUserClientAuthorizationCodes(_ context.Context, userID theauth.ULID, clientID string) (int, error) {
	v := s.ensureV20()
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for k, c := range v.authzCodes {
		if c.UserID == userID && c.ClientID == clientID {
			delete(v.authzCodes, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) RevokeUserClientRefreshTokens(_ context.Context, userID theauth.ULID, clientID, reason string, at time.Time) (int, error) {
	v := s.ensureV20()
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for k, t := range v.refreshTokens {
		if sameUser(t.UserID, userID) && t.ClientID == clientID && t.RevokedAt == nil {
			when := at
			t.RevokedAt, t.RevocationNote = &when, reason
			v.refreshTokens[k] = t
			n++
		}
	}
	return n, nil
}

func (s *Store) UserClientTokenRefs(_ context.Context, userID theauth.ULID, clientID string, now, issuedAfter time.Time) ([]theauth.OAuthTokenRef, error) {
	v := s.ensureV20()
	v.mu.RLock()
	defer v.mu.RUnlock()
	var out []theauth.OAuthTokenRef
	for _, t := range v.refreshTokens {
		if sameUser(t.UserID, userID) && t.ClientID == clientID && (t.ExpiresAt.After(now) || t.IssuedAt.After(issuedAfter)) {
			out = append(out, theauth.OAuthTokenRef{JTI: t.ParentJTI, IssuedAt: t.IssuedAt})
		}
	}
	return out, nil
}

func (s *Store) RevokeOpaqueAccessTokensByJTI(_ context.Context, clientID string, jtis []string, at time.Time) (int, error) {
	st := &s.opaque
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for k, t := range st.tokens {
		if t.ClientID == clientID && t.RevokedAt == nil && slices.Contains(jtis, t.JTI) {
			when := at
			t.RevokedAt = &when
			st.tokens[k] = t
			n++
		}
	}
	return n, nil
}

func (s *Store) UserOAuthGrantEvidence(_ context.Context, userID theauth.ULID, now, issuedAfter time.Time) ([]theauth.OAuthGrantEvidence, error) {
	var out []theauth.OAuthGrantEvidence
	dated := func(client string, at time.Time) {
		out = append(out, theauth.OAuthGrantEvidence{ClientID: client, IssuedAt: at})
	}
	v := s.ensureV20()
	v.mu.RLock()
	for _, c := range v.authzCodes {
		if c.UserID == userID && c.ExpiresAt.After(now) {
			out = append(out, theauth.OAuthGrantEvidence{ClientID: c.ClientID, Pending: true})
		}
	}
	for _, t := range v.refreshTokens {
		switch {
		case !sameUser(t.UserID, userID):
		case t.RevokedAt == nil && t.ExpiresAt.After(now):
			out = append(out, theauth.OAuthGrantEvidence{ClientID: t.ClientID, Pending: true})
		case t.IssuedAt.After(issuedAfter):
			dated(t.ClientID, t.IssuedAt)
		}
	}
	v.mu.RUnlock()
	d := &s.devauth
	d.mu.Lock()
	for _, a := range d.devices {
		if sameUser(a.UserID, userID) && a.Status != theauth.DeviceAuthDenied && a.ExpiresAt.After(now) {
			at := a.CreatedAt
			if a.DecidedAt != nil {
				at = *a.DecidedAt
			}
			dated(a.ClientID, at)
		}
	}
	d.mu.Unlock()
	if c := s.ciba; c != nil {
		c.mu.RLock()
		defer c.mu.RUnlock()
		for _, r := range c.requests {
			if sameUser(r.UserID, userID) && r.Status != theauth.BackchannelStatusDenied && r.ExpiresAt.After(now) {
				dated(r.ClientID, r.CreatedAt)
			}
		}
	}
	return out, nil
}
