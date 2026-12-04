package integration

import (
	"context"
	"errors"
	"github.com/glincker/theauth-go/v2"
	"net"
	"sync"
	"testing"
)

// flakyTXT lets the first n lookups through and then fails like a resolver outage.
type flakyTXT struct {
	*fakeTXT
	mu   sync.Mutex
	left int
}

func (f *flakyTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.left == 0 {
		return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	}
	f.left--
	return f.fakeTXT.LookupTXT(ctx, name)
}

func TestSSODomainTakeoverFromALapsedHolder(t *testing.T) {
	ctx := context.Background()
	holds := func(t *testing.T, f ssoFixture, conn theauth.ULID) bool {
		t.Helper()
		list, err := f.auth.ListSSODomains(ctx, conn)
		if err != nil || len(list) != 1 {
			t.Fatalf("list = %+v, %v", list, err)
		}
		return list[0].VerifiedAt != nil
	}
	t.Run("holder record gone", func(t *testing.T) {
		f := newSSOFixture(t, nil)
		other := f.otherConnection(t)
		old := f.verified(t, f.conn.ID, "sold.example")
		next := f.add(t, other.ID, "sold.example")

		// A claimant that proves nothing never touches the holder.
		f.dns.publish(old.RecordName)
		asked := len(f.dns.asked)
		if _, err := f.auth.VerifySSODomain(ctx, next.ID); !errors.Is(err, theauth.ErrSSODomainUnproven) {
			t.Fatalf("unproven claimant = %v", err)
		}
		if !holds(t, f, f.conn.ID) || len(f.dns.asked) != asked+1 {
			t.Fatal("an unproven claimant reached the holder")
		}

		f.dns.publish(old.RecordName, next.RecordValue)
		got, err := f.auth.VerifySSODomain(ctx, next.ID)
		if err != nil || got.VerifiedAt == nil {
			t.Fatalf("takeover = %+v, %v", got, err)
		}
		if holds(t, f, f.conn.ID) {
			t.Fatal("the lapsed holder kept verification")
		}
		if id, ok := f.route(t, "a@sold.example"); !ok || id != other.ID {
			t.Fatalf("route = %s %v", id, ok)
		}
		waitForActions(t, f.auth, "sso.domain_unverified", "sso.domain_verified")
	})
	t.Run("holder record still published", func(t *testing.T) {
		f := newSSOFixture(t, nil)
		other := f.otherConnection(t)
		old := f.verified(t, f.conn.ID, "kept.example")
		next := f.add(t, other.ID, "kept.example")
		f.dns.publish(old.RecordName, old.RecordValue, next.RecordValue)
		if _, err := f.auth.VerifySSODomain(ctx, next.ID); !errors.Is(err, theauth.ErrSSODomainTaken) {
			t.Fatalf("claimant = %v", err)
		}
		if !holds(t, f, f.conn.ID) {
			t.Fatal("a proving holder lost verification")
		}
	})
	t.Run("holder lookup fails", func(t *testing.T) {
		dns := &flakyTXT{fakeTXT: &fakeTXT{}, left: 2}
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.Resolver = dns })
		f.dns = dns.fakeTXT
		other := f.otherConnection(t)
		old := f.add(t, f.conn.ID, "flaky.example")
		next := f.add(t, other.ID, "flaky.example")
		dns.publish(old.RecordName, old.RecordValue)
		if _, err := f.auth.VerifySSODomain(ctx, old.ID); err != nil {
			t.Fatal(err)
		}
		dns.publish(old.RecordName, next.RecordValue)
		if _, err := f.auth.VerifySSODomain(ctx, next.ID); !errors.Is(err, theauth.ErrSSODomainTaken) {
			t.Fatalf("claimant during an outage = %v", err)
		}
		if !holds(t, f, f.conn.ID) {
			t.Fatal("a resolver outage released the holder")
		}
	})
}
