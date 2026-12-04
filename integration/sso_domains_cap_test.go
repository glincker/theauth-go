package integration

import (
	"context"
	"errors"
	"fmt"
	"github.com/glincker/theauth-go/v2"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestSSODomainClaimCap(t *testing.T) {
	ctx := context.Background()
	t.Run("default is fifty", func(t *testing.T) {
		f := newSSOFixture(t, nil)
		for i := range 50 {
			f.add(t, f.conn.ID, fmt.Sprintf("d%d.example", i))
		}
		if _, err := f.auth.AddSSODomain(ctx, f.conn.ID, "over.example"); !errors.Is(err, theauth.ErrSSODomainLimit) {
			t.Fatalf("claim 51 = %v", err)
		}
	})
	t.Run("configured", func(t *testing.T) {
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.MaxDomainsPerConnection = 2 })
		first := f.add(t, f.conn.ID, "one.example")
		f.add(t, f.conn.ID, "two.example")
		if _, err := f.auth.AddSSODomain(ctx, f.conn.ID, "three.example"); !errors.Is(err, theauth.ErrSSODomainLimit) {
			t.Fatalf("over the cap = %v", err)
		}
		if again := f.add(t, f.conn.ID, "one.example"); again.ID != first.ID {
			t.Fatalf("a repeat add at the cap = %+v", again)
		}
		f.add(t, f.otherConnection(t).ID, "three.example")
		base := "/admin/v1/organizations/" + f.orgID.String() + "/saml/connections/" + f.conn.ID.String() + "/domains"
		resp, body := f.do(t, http.MethodPost, base, f.ownerTok, map[string]string{"domain": "three.example"})
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "sso.domain_limit") {
			t.Fatalf("admin add over the cap = %d %s", resp.StatusCode, body)
		}
		if err := f.auth.RemoveSSODomain(ctx, first.ID); err != nil {
			t.Fatal(err)
		}
		f.add(t, f.conn.ID, "three.example")
	})
	t.Run("concurrent adds stay under the cap", func(t *testing.T) {
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.MaxDomainsPerConnection = 3 })
		var wg sync.WaitGroup
		for i := range 24 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := f.auth.AddSSODomain(ctx, f.conn.ID, fmt.Sprintf("c%d.example", i))
				if err != nil && !errors.Is(err, theauth.ErrSSODomainLimit) {
					t.Errorf("add: %v", err)
				}
			}()
		}
		wg.Wait()
		if list, err := f.auth.ListSSODomains(ctx, f.conn.ID); err != nil || len(list) > 3 {
			t.Fatalf("claims = %d, %v", len(list), err)
		}
	})
}
