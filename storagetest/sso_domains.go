package storagetest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// SSODomainSuiteStorage is the storage RunSSODomains needs. Every in tree store satisfies it.
type SSODomainSuiteStorage interface {
	theauth.UserStorage
	theauth.OrganizationStorage
	theauth.SAMLStorage
	theauth.SSODomainStorage
}

// RunSSODomains runs the contract behind Config.SSODomains: one row per connection and domain, one
// verified holder per domain, atomic recheck claims and failure counting, and cascade with the
// connection. Times are whole seconds.
func RunSSODomains(t *testing.T, store SSODomainSuiteStorage) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	connection := func(t *testing.T, tag string) theauth.SAMLConnection {
		t.Helper()
		org := mustOrg(t, store, "ssod-"+tag)
		c, err := store.InsertSAMLConnection(ctx, theauth.SAMLConnection{
			ID: newID(), OrganizationID: org.ID, IdPEntityID: "https://idp.example/" + tag,
			IdPSSOURL: "https://idp.example/sso", IdPX509Cert: "cert",
			SPEntityID: "https://sp.example/meta", SPACSURL: "https://sp.example/acs",
			AttributeMap: theauth.DefaultSAMLAttributeMap(), CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatalf("InsertSAMLConnection: %v", err)
		}
		return c
	}
	add := func(t *testing.T, conn theauth.ULID, domain string, created time.Time) theauth.SSODomain {
		t.Helper()
		d := theauth.SSODomain{ID: newID(), ConnectionID: conn, Domain: domain, Token: "Tok-" + newID().String(), CreatedAt: created}
		if err := store.CreateSSODomain(ctx, d); err != nil {
			t.Fatalf("CreateSSODomain(%s): %v", domain, err)
		}
		return d
	}
	byID := func(t *testing.T, id theauth.ULID) theauth.SSODomain {
		t.Helper()
		d, err := store.SSODomainByID(ctx, id)
		if err != nil {
			t.Fatalf("SSODomainByID: %v", err)
		}
		return *d
	}
	verify := func(t *testing.T, id theauth.ULID, at time.Time) theauth.SSODomain {
		t.Helper()
		d, err := store.MarkSSODomainVerified(ctx, id, at)
		if err != nil {
			t.Fatalf("MarkSSODomainVerified: %v", err)
		}
		return d
	}
	missing := func(t *testing.T, label string, err error) {
		t.Helper()
		if !errors.Is(err, theauth.ErrStorageNotFound) {
			t.Fatalf("%s = %v, want ErrStorageNotFound", label, err)
		}
	}
	at := func(p *time.Time, want time.Time) bool { return p != nil && p.Equal(want) }

	t.Run("RoundTripAndDuplicate", func(t *testing.T) {
		c := connection(t, "rt")
		d := add(t, c.ID, "rt-b.example", now)
		add(t, c.ID, "rt-a.example", now)
		got := byID(t, d.ID)
		if got.ConnectionID != c.ID || got.Domain != d.Domain || got.Token != d.Token || !got.CreatedAt.Equal(now) ||
			got.VerifiedAt != nil || got.LastCheckedAt != nil || got.FailedChecks != 0 {
			t.Fatalf("round trip = %+v", got)
		}
		dup := theauth.SSODomain{ID: newID(), ConnectionID: c.ID, Domain: d.Domain, Token: "other", CreatedAt: now}
		if err := store.CreateSSODomain(ctx, dup); !errors.Is(err, theauth.ErrSSODomainExists) {
			t.Fatalf("duplicate = %v, want ErrSSODomainExists", err)
		}
		list, err := store.SSODomainsByConnection(ctx, c.ID)
		if err != nil || len(list) != 2 || list[0].Domain != "rt-a.example" || list[1].Domain != "rt-b.example" {
			t.Fatalf("SSODomainsByConnection = %+v, %v", list, err)
		}
		_, err = store.SSODomainByID(ctx, newID())
		missing(t, "missing id", err)
		orphan := theauth.SSODomain{ID: newID(), ConnectionID: newID(), Domain: "orphan.example", Token: "t", CreatedAt: now}
		if err := store.CreateSSODomain(ctx, orphan); err == nil {
			t.Fatal("a domain for an unknown connection was stored")
		}
	})

	t.Run("OneVerifiedHolder", func(t *testing.T) {
		a, b := connection(t, "hold-a"), connection(t, "hold-b")
		first := add(t, a.ID, "held.example", now)
		second := add(t, b.ID, "held.example", now.Add(time.Second))
		got := verify(t, second.ID, now.Add(time.Minute))
		if !at(got.VerifiedAt, now.Add(time.Minute)) || !at(got.LastCheckedAt, now.Add(time.Minute)) {
			t.Fatalf("verified = %+v", got)
		}
		if _, err := store.MarkSSODomainVerified(ctx, first.ID, now.Add(2*time.Minute)); !errors.Is(err, theauth.ErrSSODomainTaken) {
			t.Fatalf("second holder = %v, want ErrSSODomainTaken", err)
		}
		if byID(t, first.ID).VerifiedAt != nil {
			t.Fatal("refused verification was stored")
		}
		list, err := store.SSODomainsByName(ctx, "held.example")
		if err != nil || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
			t.Fatalf("SSODomainsByName puts the verified row first: %+v, %v", list, err)
		}
		again := verify(t, second.ID, now.Add(3*time.Minute))
		if !at(again.VerifiedAt, now.Add(time.Minute)) || !at(again.LastCheckedAt, now.Add(3*time.Minute)) {
			t.Fatalf("a repeat keeps the first verification time: %+v", again)
		}
		if err := store.DeleteSSODomain(ctx, second.ID); err != nil {
			t.Fatalf("DeleteSSODomain: %v", err)
		}
		missing(t, "delete twice", store.DeleteSSODomain(ctx, second.ID))
		verify(t, first.ID, now.Add(4*time.Minute))
		_, err = store.MarkSSODomainVerified(ctx, second.ID, now)
		missing(t, "verify removed", err)
		if list, err := store.SSODomainsByName(ctx, "nobody.example"); err != nil || len(list) != 0 {
			t.Fatalf("unknown name = %+v, %v", list, err)
		}
	})

	t.Run("CreateCannotAddASecondVerifiedHolder", func(t *testing.T) {
		a, b := connection(t, "pre-a"), connection(t, "pre-b")
		verify(t, add(t, a.ID, "preset.example", now).ID, now)
		second := theauth.SSODomain{ID: newID(), ConnectionID: b.ID, Domain: "preset.example", Token: "t", CreatedAt: now, VerifiedAt: &now}
		if err := store.CreateSSODomain(ctx, second); !errors.Is(err, theauth.ErrSSODomainTaken) {
			t.Fatalf("a second verified claim: err = %v, want ErrSSODomainTaken", err)
		}
	})

	t.Run("UnverifiedOrderIsOldestFirst", func(t *testing.T) {
		a, b := connection(t, "ord-a"), connection(t, "ord-b")
		young := add(t, a.ID, "order.example", now.Add(time.Hour))
		old := add(t, b.ID, "order.example", now)
		list, err := store.SSODomainsByName(ctx, "order.example")
		if err != nil || len(list) != 2 || list[0].ID != old.ID || list[1].ID != young.ID {
			t.Fatalf("SSODomainsByName = %+v, %v", list, err)
		}
	})

	t.Run("ConcurrentVerifyHasOneWinner", func(t *testing.T) {
		const n = 8
		rows := make([]theauth.SSODomain, n)
		for i := range rows {
			rows[i] = add(t, connection(t, "race-"+string(rune('a'+i))).ID, "race.example", now)
		}
		var wins atomic.Int32
		var wg sync.WaitGroup
		for _, r := range rows {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := store.MarkSSODomainVerified(ctx, r.ID, now)
				if err == nil {
					wins.Add(1)
				} else if !errors.Is(err, theauth.ErrSSODomainTaken) {
					t.Errorf("MarkSSODomainVerified: %v", err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("winners = %d, want 1", wins.Load())
		}
	})

	t.Run("RecheckClaimAndFailures", func(t *testing.T) {
		c := connection(t, "rc")
		d := add(t, c.ID, "recheck.example", now)
		pending := add(t, c.ID, "pending.example", now)
		verify(t, d.ID, now)
		due := func(before time.Time) map[theauth.ULID]bool {
			rows, err := store.SSODomainsDueForRecheck(ctx, before)
			if err != nil {
				t.Fatalf("SSODomainsDueForRecheck: %v", err)
			}
			m := map[theauth.ULID]bool{}
			for _, r := range rows {
				m[r.ID] = true
			}
			return m
		}
		if due(now.Add(-time.Second))[d.ID] {
			t.Fatal("a freshly checked domain is due")
		}
		if m := due(now); !m[d.ID] || m[pending.ID] {
			t.Fatalf("due = %v, want the verified row only", m)
		}
		claim := func(id theauth.ULID, before, to time.Time) bool {
			ok, err := store.ClaimSSODomainRecheck(ctx, id, before, to)
			if err != nil {
				t.Fatalf("ClaimSSODomainRecheck: %v", err)
			}
			return ok
		}
		if claim(pending.ID, now.Add(time.Hour), now) {
			t.Fatal("claimed an unverified domain")
		}
		var claims atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok, err := store.ClaimSSODomainRecheck(ctx, d.ID, now, now.Add(time.Hour))
				if err != nil {
					t.Errorf("ClaimSSODomainRecheck: %v", err)
				}
				if ok {
					claims.Add(1)
				}
			}()
		}
		wg.Wait()
		if claims.Load() != 1 || !at(byID(t, d.ID).LastCheckedAt, now.Add(time.Hour)) {
			t.Fatalf("claims = %d row %+v", claims.Load(), byID(t, d.ID))
		}

		got, lost, err := store.RecordSSODomainFailure(ctx, d.ID, 3)
		if err != nil || lost || got.FailedChecks != 1 || got.VerifiedAt == nil {
			t.Fatalf("first failure = %+v lost %v, %v", got, lost, err)
		}
		if got := verify(t, d.ID, now.Add(2*time.Hour)); got.FailedChecks != 0 {
			t.Fatalf("success keeps %d failures", got.FailedChecks)
		}
		for i := 1; i <= 2; i++ {
			got, lost, err = store.RecordSSODomainFailure(ctx, d.ID, 2)
			if err != nil || lost != (i == 2) || got.FailedChecks != i || (got.VerifiedAt == nil) != (i == 2) {
				t.Fatalf("failure %d = %+v lost %v, %v", i, got, lost, err)
			}
		}
		got, lost, err = store.RecordSSODomainFailure(ctx, d.ID, 2)
		if err != nil || lost || got.FailedChecks != 2 {
			t.Fatalf("failure on an unverified row = %+v lost %v, %v", got, lost, err)
		}
		_, _, err = store.RecordSSODomainFailure(ctx, newID(), 2)
		missing(t, "failure on a missing row", err)
		one := add(t, c.ID, "one.example", now)
		verify(t, one.ID, now)
		if got, lost, err := store.RecordSSODomainFailure(ctx, one.ID, 1); err != nil || !lost || got.VerifiedAt != nil {
			t.Fatalf("grace of one = %+v lost %v, %v", got, lost, err)
		}
	})

	t.Run("CascadeWithConnectionAndOrganization", func(t *testing.T) {
		c := connection(t, "casc")
		d := add(t, c.ID, "cascade.example", now)
		verify(t, d.ID, now)
		if err := store.DeleteSAMLConnection(ctx, c.ID); err != nil {
			t.Fatalf("DeleteSAMLConnection: %v", err)
		}
		_, err := store.SSODomainByID(ctx, d.ID)
		missing(t, "after connection delete", err)
		o := connection(t, "casc-org")
		e := add(t, o.ID, "cascade.example", now)
		verify(t, e.ID, now)
		if err := store.DeleteOrganization(ctx, o.OrganizationID); err != nil {
			t.Fatalf("DeleteOrganization: %v", err)
		}
		_, err = store.SSODomainByID(ctx, e.ID)
		missing(t, "after organization delete", err)
	})
}
