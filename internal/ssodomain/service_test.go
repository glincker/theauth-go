package ssodomain

import (
	"context"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

type routeStore struct {
	Store
	claims []models.SSODomain
}

func (s routeStore) SSODomainsByName(context.Context, string) ([]models.SSODomain, error) {
	return s.claims, nil
}

type routeConns map[models.ULID]models.SAMLConnection

func (c routeConns) SAMLConnectionByID(_ context.Context, id models.ULID) (*models.SAMLConnection, error) {
	if conn, ok := c[id]; ok {
		return &conn, nil
	}
	return nil, models.ErrStorageNotFound
}

func TestConnectionForEmailRoutesOnlyTheVerifiedHolder(t *testing.T) {
	at := time.Now()
	holder, claimant := models.ULID{1}, models.ULID{2}
	verified := models.SSODomain{ConnectionID: holder, Domain: "a.example", VerifiedAt: &at}
	pending := models.SSODomain{ConnectionID: claimant, Domain: "a.example"}
	both := routeConns{holder: {ID: holder}, claimant: {ID: claimant}}
	for name, tc := range map[string]struct {
		claims []models.SSODomain
		conns  routeConns
		want   models.ULID
		ok     bool
	}{
		"verified holder":           {[]models.SSODomain{verified, pending}, both, holder, true},
		"unverified claim only":     {[]models.SSODomain{pending}, both, models.ULID{}, false},
		"holder without connection": {[]models.SSODomain{verified, pending}, routeConns{claimant: {ID: claimant}}, models.ULID{}, false},
		// A second verified row cannot exist, but a missing holder must still end the search.
		"no fall through": {[]models.SSODomain{verified, {ConnectionID: claimant, VerifiedAt: &at}}, routeConns{claimant: {ID: claimant}}, models.ULID{}, false},
	} {
		s := New(routeStore{claims: tc.claims}, tc.conns, nil, Config{})
		got, ok, err := s.ConnectionForEmail(context.Background(), "x@a.example")
		if err != nil || ok != tc.ok || got.ID != tc.want {
			t.Errorf("%s: route = %s %v, %v", name, got.ID, ok, err)
		}
	}
}
