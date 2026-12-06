package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type fakeTXT struct {
	mu      sync.Mutex
	records map[string][]string
	err     error
	asked   []string
}

func (f *fakeTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, name)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	if r, ok := f.records[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeTXT) publish(name string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.records == nil {
		f.records = map[string][]string{}
	}
	f.records[name] = values
}

func (f *fakeTXT) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

type ssoFixture struct {
	adminFixture
	dns  *fakeTXT
	conn theauth.SAMLConnection
}

func ssoConnection(t *testing.T, a *theauth.TheAuth, org theauth.ULID) theauth.SAMLConnection {
	t.Helper()
	c, err := a.CreateSAMLConnection(context.Background(), theauth.SAMLConnectionInput{
		OrganizationID: org, IdPEntityID: samltest.IdPEntityID(), IdPSSOURL: samltest.IdPSSOURL(),
		IdPX509Cert: samltest.IdPCertPEM(), SPEntityID: "https://sp.example.test/saml",
		SPACSURL: "https://sp.example.test/auth/saml/acs", AttributeMap: theauth.DefaultSAMLAttributeMap(),
		AllowIDPInitiated: true,
	})
	if err != nil {
		t.Fatalf("CreateSAMLConnection: %v", err)
	}
	return c
}

func newSSOFixture(t *testing.T, mutate func(*theauth.SSODomainsConfig)) ssoFixture {
	t.Helper()
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dns := &fakeTXT{}
	fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, func(c *theauth.Config) {
		c.SAML = &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
		sd := &theauth.SSODomainsConfig{Resolver: dns, DiscoveryRateLimitPerIP: 100000}
		if mutate != nil {
			mutate(sd)
		}
		c.SSODomains = sd
	})
	return ssoFixture{adminFixture: fx, dns: dns, conn: ssoConnection(t, fx.auth, fx.orgID)}
}

// otherConnection is a connection of a second organization.
func (f ssoFixture) otherConnection(t *testing.T) theauth.SAMLConnection {
	t.Helper()
	org, err := f.auth.CreateOrganization(context.Background(), "Other", "other", f.ownerUser.ID)
	if err != nil {
		t.Fatal(err)
	}
	return ssoConnection(t, f.auth, org.ID)
}

func (f ssoFixture) add(t *testing.T, conn theauth.ULID, domain string) theauth.SSODomain {
	t.Helper()
	d, err := f.auth.AddSSODomain(context.Background(), conn, domain)
	if err != nil {
		t.Fatalf("AddSSODomain(%s): %v", domain, err)
	}
	return d
}

func (f ssoFixture) verified(t *testing.T, conn theauth.ULID, domain string) theauth.SSODomain {
	t.Helper()
	d := f.add(t, conn, domain)
	f.dns.publish(d.RecordName, d.RecordValue)
	got, err := f.auth.VerifySSODomain(context.Background(), d.ID)
	if err != nil {
		t.Fatalf("VerifySSODomain(%s): %v", domain, err)
	}
	return got
}

func (f ssoFixture) route(t *testing.T, email string) (theauth.ULID, bool) {
	t.Helper()
	c, ok, err := f.auth.SSOConnectionForEmail(context.Background(), email)
	if err != nil {
		t.Fatalf("SSOConnectionForEmail: %v", err)
	}
	return c.ID, ok
}

func (f ssoFixture) acs(t *testing.T, conn theauth.SAMLConnection, email string) (int, string) {
	t.Helper()
	as := samltest.Default(conn.SPEntityID, conn.SPACSURL)
	as.Email, as.NameID = email, email
	enc, err := as.SignAndEncode()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.PostForm(f.server.URL+"/auth/saml/"+conn.ID.String()+"/acs", url.Values{"SAMLResponse": {enc}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestSSODomainAddAndVerify(t *testing.T) {
	f := newSSOFixture(t, nil)
	ctx := context.Background()
	d := f.add(t, f.conn.ID, "Example.COM.")
	if d.Domain != "example.com" || d.RecordName != "_theauth-challenge.example.com" ||
		d.RecordValue != "theauth-domain-verification="+d.Token || len(d.Token) < 32 || d.VerifiedAt != nil {
		t.Fatalf("added = %+v", d)
	}
	if again := f.add(t, f.conn.ID, "example.com"); again.ID != d.ID || again.Token != d.Token {
		t.Fatalf("a repeat add changed the token: %+v", again)
	}

	unverified := func(label string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: err = %v, want %v", label, err, want)
		}
		list, lerr := f.auth.ListSSODomains(ctx, f.conn.ID)
		if lerr != nil || len(list) != 1 || list[0].VerifiedAt != nil || list[0].Token != d.Token || list[0].RecordName != d.RecordName {
			t.Fatalf("%s: list = %+v, %v", label, list, lerr)
		}
	}
	_, err := f.auth.VerifySSODomain(ctx, d.ID)
	unverified("no record", err, theauth.ErrSSODomainUnproven)
	for _, wrong := range []string{
		d.Token, strings.ToUpper(d.RecordValue), d.RecordValue + " ", " " + d.RecordValue, d.RecordValue + "x",
		"theauth-domain-verification=",
	} {
		f.dns.publish(d.RecordName, wrong)
		_, err = f.auth.VerifySSODomain(ctx, d.ID)
		unverified("wrong value "+wrong, err, theauth.ErrSSODomainUnproven)
	}
	f.dns.publish(d.RecordName, d.RecordValue)
	f.dns.fail(&net.DNSError{Err: "server misbehaving", IsTemporary: true})
	_, err = f.auth.VerifySSODomain(ctx, d.ID)
	unverified("dns error", err, theauth.ErrSSODomainLookupFailed)

	f.dns.fail(nil)
	f.dns.publish(d.RecordName, "v=spf1 -all", d.RecordValue)
	got, err := f.auth.VerifySSODomain(ctx, d.ID)
	if err != nil || got.VerifiedAt == nil {
		t.Fatalf("verify = %+v, %v", got, err)
	}
	if f.dns.asked[len(f.dns.asked)-1] != d.RecordName {
		t.Fatalf("looked up %q", f.dns.asked)
	}
	if _, err := f.auth.VerifySSODomain(ctx, theauth.ULID{1}); !errors.Is(err, theauth.ErrSSODomainNotFound) {
		t.Fatalf("unknown id = %v", err)
	}
	if _, err := f.auth.AddSSODomain(ctx, f.conn.ID, "co.uk"); !errors.Is(err, theauth.ErrSSODomainInvalid) {
		t.Fatalf("public suffix = %v", err)
	}
	if _, err := f.auth.AddSSODomain(ctx, theauth.ULID{1}, "example.org"); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("unknown connection = %v", err)
	}

	fx := f.adminFixture
	waitForActions(t, fx.auth, "sso.domain_added", "sso.domain_verified", "sso.domain_verification_failed")
}

func waitForActions(t *testing.T, a *theauth.TheAuth, want ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		events, _, err := a.QueryAudit(context.Background(), theauth.AuditQuery{Limit: 200})
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, e := range events {
			seen[e.Action] = true
		}
		missing := ""
		for _, w := range want {
			if !seen[w] {
				missing = w
			}
		}
		if missing == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit action %s missing, saw %v", missing, seen)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSSODomainOneVerifiedOwnerAndRemoval(t *testing.T) {
	f := newSSOFixture(t, nil)
	ctx := context.Background()
	other := f.otherConnection(t)
	mine := f.verified(t, f.conn.ID, "corp.example")
	theirs := f.add(t, other.ID, "corp.example")
	if theirs.Token == mine.Token {
		t.Fatal("two owners share a token")
	}
	f.dns.publish(mine.RecordName, mine.RecordValue, theirs.RecordValue)
	if _, err := f.auth.VerifySSODomain(ctx, theirs.ID); !errors.Is(err, theauth.ErrSSODomainTaken) {
		t.Fatalf("second owner = %v, want ErrSSODomainTaken", err)
	}
	if id, ok := f.route(t, "a@corp.example"); !ok || id != f.conn.ID {
		t.Fatalf("route = %s %v", id, ok)
	}
	if err := f.auth.RemoveSSODomain(ctx, mine.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.auth.RemoveSSODomain(ctx, mine.ID); !errors.Is(err, theauth.ErrSSODomainNotFound) {
		t.Fatalf("second removal = %v", err)
	}
	if list, err := f.auth.ListSSODomains(ctx, f.conn.ID); err != nil || len(list) != 0 {
		t.Fatalf("list after removal = %+v, %v", list, err)
	}
	if _, err := f.auth.VerifySSODomain(ctx, theirs.ID); err != nil {
		t.Fatalf("verify after removal: %v", err)
	}
	if id, ok := f.route(t, "a@corp.example"); !ok || id != other.ID {
		t.Fatalf("route after handover = %s %v", id, ok)
	}
	waitForActions(t, f.auth, "sso.domain_removed")
}

func TestSSODomainDiscoveryRouting(t *testing.T) {
	for _, require := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "require verified"}[require], func(t *testing.T) {
			f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.RequireVerified = require })
			other := f.otherConnection(t)
			first := f.add(t, f.conn.ID, "route.example")
			if id, ok := f.route(t, " Someone@ROUTE.example "); ok {
				t.Fatalf("an unverified claim routed to %s", id)
			}
			f.add(t, other.ID, "route.example")
			if id, ok := f.route(t, "x@route.example"); ok {
				t.Fatalf("two unverified claims routed to %s", id)
			}
			resp, _ := f.do(t, http.MethodPost, "/auth/sso/discover", "", map[string]string{"email": "x@route.example"})
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("discover of an unverified domain = %d", resp.StatusCode)
			}
			if err := f.auth.RemoveSSODomain(context.Background(), first.ID); err != nil {
				t.Fatal(err)
			}
			f.add(t, f.conn.ID, "route.example")
			f.verified(t, f.conn.ID, "route.example")
			if id, ok := f.route(t, "x@route.example"); !ok || id != f.conn.ID {
				t.Fatalf("the verified claim beats an older one: %s %v", id, ok)
			}
			for _, email := range []string{"x@sub.route.example", "x@nope.example", "garbage", "", "x@route.example."} {
				if _, ok := f.route(t, email); ok {
					t.Fatalf("routed %q", email)
				}
			}

			f.add(t, f.conn.ID, "bank.example")
			if _, ok := f.route(t, "x@ban\u212a.example"); ok {
				t.Fatal("a non ASCII letter folded into a claimed domain")
			}

			resp, body := f.do(t, http.MethodPost, "/auth/sso/discover", "", map[string]string{"email": "who@route.example"})
			var got struct{ ConnectionID, LoginURL string }
			if err := json.Unmarshal(body, &got); err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("discover = %d %s", resp.StatusCode, body)
			}
			if got.ConnectionID != f.conn.ID.String() || got.LoginURL != f.server.URL+"/auth/saml/"+f.conn.ID.String()+"/login" {
				t.Fatalf("discover = %+v", got)
			}
			var misses []string
			for _, email := range []string{"owner@example.test", "nobody@nope.example", "garbage"} {
				resp, body := f.do(t, http.MethodPost, "/auth/sso/discover", "", map[string]string{"email": email})
				if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), theauth.CodeSSOConnectionNotFound) {
					t.Fatalf("discover %s = %d %s", email, resp.StatusCode, body)
				}
				misses = append(misses, string(body))
			}
			if misses[0] != misses[1] || misses[1] != misses[2] {
				t.Fatalf("misses differ: %q", misses)
			}
			if resp, _ := f.do(t, http.MethodPost, "/auth/sso/discover", "", map[string]int{"email": 1}); resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("bad body = %d", resp.StatusCode)
			}
		})
	}
}

func TestSSODomainDiscoveryRateLimit(t *testing.T) {
	f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.DiscoveryRateLimitPerIP = 2 })
	var last int
	for range 4 {
		resp, _ := f.do(t, http.MethodPost, "/auth/sso/discover", "", map[string]string{"email": "a@nope.example"})
		last = resp.StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", last)
	}
}

func TestSSODomainSAMLSignIn(t *testing.T) {
	t.Run("require verified", func(t *testing.T) {
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.RequireVerified = true })
		const email = "saml-user@samltest.local"
		if status, _ := f.acs(t, f.conn, email); status != http.StatusForbidden {
			t.Fatalf("no domain: acs = %d", status)
		}
		d := f.add(t, f.conn.ID, "samltest.local")
		if status, _ := f.acs(t, f.conn, email); status != http.StatusForbidden {
			t.Fatalf("pending domain: acs = %d", status)
		}
		if _, err := f.store.UserByEmail(context.Background(), email); err == nil {
			t.Fatal("a refused sign-in created the user")
		}
		f.dns.publish(d.RecordName, d.RecordValue)
		if _, err := f.auth.VerifySSODomain(context.Background(), d.ID); err != nil {
			t.Fatal(err)
		}
		if status, _ := f.acs(t, f.conn, email); status != http.StatusFound {
			t.Fatalf("verified: acs = %d", status)
		}
		// Another tenant's IdP cannot assert an address in this domain.
		other := f.otherConnection(t)
		f.add(t, other.ID, "samltest.local")
		if status, _ := f.acs(t, other, email); status != http.StatusForbidden {
			t.Fatalf("other tenant: acs = %d", status)
		}
		if status, _ := f.acs(t, f.conn, "saml-user@other.local"); status != http.StatusForbidden {
			t.Fatalf("outside the domain: acs = %d", status)
		}
		as := samltest.Default(f.conn.SPEntityID, f.conn.SPACSURL)
		as.Email = email
		enc, err := as.SignAndEncode()
		if err != nil {
			t.Fatal(err)
		}
		if err := f.auth.RemoveSSODomain(context.Background(), d.ID); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.auth.FinishSAMLLogin(context.Background(), f.conn.ID, enc, "ua", "127.0.0.1"); !errors.Is(err, theauth.ErrSSODomainUnverified) {
			t.Fatalf("after removal = %v", err)
		}
	})
	t.Run("not required", func(t *testing.T) {
		f := newSSOFixture(t, nil)
		if status, _ := f.acs(t, f.conn, "saml-user@samltest.local"); status != http.StatusFound {
			t.Fatalf("acs = %d, existing connections must keep working", status)
		}
	})
}

func TestSSODomainRecheck(t *testing.T) {
	ctx := context.Background()
	recheck := func(t *testing.T, f ssoFixture, want theauth.SSORecheckResult) {
		t.Helper()
		time.Sleep(time.Millisecond)
		got, err := f.auth.RecheckSSODomains(ctx)
		if err != nil || got != want {
			t.Fatalf("recheck = %+v, %v; want %+v", got, err, want)
		}
	}
	t.Run("loses verification after consecutive failures", func(t *testing.T) {
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) {
			c.RequireVerified, c.RecheckInterval, c.GraceFailures = true, time.Nanosecond, 2
		})
		d := f.verified(t, f.conn.ID, "lapse.example")
		f.add(t, f.conn.ID, "pending.example")
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Passed: 1})
		f.dns.publish(d.RecordName, "new owner")
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Failed: 1})
		f.dns.publish(d.RecordName, d.RecordValue)
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Passed: 1})
		f.dns.publish(d.RecordName, "new owner")
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Failed: 1})
		// A resolver outage says nothing about the domain, however long it lasts.
		f.dns.fail(errors.New("timeout"))
		for range 3 {
			recheck(t, f, theauth.SSORecheckResult{Checked: 1, LookupFailed: 1})
		}
		if list, _ := f.auth.ListSSODomains(ctx, f.conn.ID); list[0].VerifiedAt == nil || list[0].FailedChecks != 1 {
			t.Fatalf("lookup failures counted: %+v", list)
		}
		if _, ok := f.route(t, "a@lapse.example"); !ok {
			t.Fatal("one failure inside the grace removed routing")
		}
		f.dns.fail(nil)
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Failed: 1, Unverified: 1})
		if _, ok := f.route(t, "a@lapse.example"); ok {
			t.Fatal("an unverified domain still routes")
		}
		recheck(t, f, theauth.SSORecheckResult{})
		f.dns.publish(d.RecordName, d.RecordValue)
		got, err := f.auth.VerifySSODomain(ctx, d.ID)
		if err != nil || got.VerifiedAt == nil || got.FailedChecks != 0 || got.Token != d.Token {
			t.Fatalf("verify again = %+v, %v", got, err)
		}
		waitForActions(t, f.auth, "sso.domain_unverified", "sso.domain_verification_failed")
	})
	t.Run("default grace is three", func(t *testing.T) {
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.RecheckInterval = time.Nanosecond })
		d := f.verified(t, f.conn.ID, "grace.example")
		f.dns.publish(d.RecordName)
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Failed: 1})
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Failed: 1})
		recheck(t, f, theauth.SSORecheckResult{Checked: 1, Failed: 1, Unverified: 1})
	})
	t.Run("not due, never, and cancelled", func(t *testing.T) {
		f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.RecheckInterval = time.Hour })
		f.verified(t, f.conn.ID, "fresh.example")
		recheck(t, f, theauth.SSORecheckResult{})
		g := newSSOFixture(t, nil)
		d := g.verified(t, g.conn.ID, "never.example")
		g.dns.publish(d.RecordName)
		recheck(t, g, theauth.SSORecheckResult{})
		h := newSSOFixture(t, func(c *theauth.SSODomainsConfig) { c.RecheckInterval, c.GraceFailures = time.Nanosecond, 1 })
		h.verified(t, h.conn.ID, "cancel.example")
		time.Sleep(time.Millisecond)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := h.auth.RecheckSSODomains(cctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled recheck = %v", err)
		}
		if list, _ := h.auth.ListSSODomains(ctx, h.conn.ID); list[0].VerifiedAt == nil {
			t.Fatal("a cancelled recheck counted as a failure")
		}
	})
}

// blockingTXT answers only when the lookup context ends.
type blockingTXT struct{}

func (blockingTXT) LookupTXT(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSSODomainLookupTimeoutAndPrefix(t *testing.T) {
	f := newSSOFixture(t, func(c *theauth.SSODomainsConfig) {
		c.Resolver, c.LookupTimeout, c.TXTPrefix = blockingTXT{}, 20*time.Millisecond, "_acme-check"
	})
	d := f.add(t, f.conn.ID, "slow.example")
	if d.RecordName != "_acme-check.slow.example" {
		t.Fatalf("record name = %q", d.RecordName)
	}
	start := time.Now()
	if _, err := f.auth.VerifySSODomain(context.Background(), d.ID); !errors.Is(err, theauth.ErrSSODomainLookupFailed) || time.Since(start) > 5*time.Second {
		t.Fatalf("verify = %v after %s", err, time.Since(start))
	}
}

func TestSSODomainAdminRoutes(t *testing.T) {
	f := newSSOFixture(t, nil)
	base := "/admin/v1/organizations/" + f.orgID.String() + "/saml/connections/" + f.conn.ID.String() + "/domains"

	for _, c := range []struct{ method, path string }{
		{http.MethodGet, base}, {http.MethodPost, base},
		{http.MethodPost, base + "/" + f.conn.ID.String() + "/verify"}, {http.MethodDelete, base + "/" + f.conn.ID.String()},
	} {
		if resp, body := f.do(t, c.method, c.path, f.memberTok, map[string]string{"domain": "admin.example"}); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("member %s %s = %d %s", c.method, c.path, resp.StatusCode, body)
		}
		if resp, _ := f.do(t, c.method, c.path, "", map[string]string{"domain": "admin.example"}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anonymous %s %s = %d", c.method, c.path, resp.StatusCode)
		}
	}

	expect := func(method, path string, body any, status int, contains string) []byte {
		t.Helper()
		resp, raw := f.do(t, method, path, f.ownerTok, body)
		if resp.StatusCode != status || !strings.Contains(string(raw), contains) {
			t.Fatalf("%s %s = %d %s, want %d %q", method, path, resp.StatusCode, raw, status, contains)
		}
		return raw
	}
	var d theauth.SSODomain
	if err := json.Unmarshal(expect(http.MethodPost, base, map[string]string{"domain": "Admin.example"}, http.StatusCreated, "recordValue"), &d); err != nil {
		t.Fatal(err)
	}
	expect(http.MethodPost, base, map[string]string{"domain": "localhost"}, http.StatusBadRequest, "sso.domain_invalid")
	expect(http.MethodPost, base, nil, http.StatusBadRequest, "validation.invalid")
	expect(http.MethodGet, base, nil, http.StatusOK, d.Token)
	one := base + "/" + d.ID.String()
	expect(http.MethodPost, one+"/verify", nil, http.StatusUnprocessableEntity, "sso.domain_unproven")
	f.dns.fail(errors.New("boom"))
	expect(http.MethodPost, one+"/verify", nil, http.StatusBadGateway, "sso.dns_lookup_failed")
	f.dns.fail(nil)
	f.dns.publish(d.RecordName, d.RecordValue)
	expect(http.MethodPost, one+"/verify", nil, http.StatusOK, "verifiedAt")

	// A connection of another organization, and a domain of another connection, are not found.
	other := f.otherConnection(t)
	foreign := f.add(t, other.ID, "foreign.example")
	org := "/admin/v1/organizations/" + f.orgID.String() + "/saml/connections/"
	expect(http.MethodGet, org+other.ID.String()+"/domains", nil, http.StatusNotFound, "admin.not_found")
	expect(http.MethodPost, org+other.ID.String()+"/domains", map[string]string{"domain": "x.example"}, http.StatusNotFound, "admin.not_found")
	expect(http.MethodPost, base+"/"+foreign.ID.String()+"/verify", nil, http.StatusNotFound, "admin.not_found")
	expect(http.MethodDelete, base+"/"+foreign.ID.String(), nil, http.StatusNotFound, "admin.not_found")
	expect(http.MethodDelete, base+"/nonsense", nil, http.StatusBadRequest, "validation.invalid")

	second := ssoConnection(t, f.auth, f.orgID)
	taken := f.add(t, second.ID, "admin.example")
	f.dns.publish(d.RecordName, d.RecordValue, taken.RecordValue)
	expect(http.MethodPost, org+second.ID.String()+"/domains/"+taken.ID.String()+"/verify", nil, http.StatusConflict, "sso.domain_taken")

	expect(http.MethodDelete, one, nil, http.StatusNoContent, "")
	expect(http.MethodDelete, one, nil, http.StatusNotFound, "admin.not_found")
}

func TestSSODomainsOff(t *testing.T) {
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, func(c *theauth.Config) {
		c.SAML = &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
	})
	conn := ssoConnection(t, fx.auth, fx.orgID)
	ctx := context.Background()
	if resp, _ := fx.do(t, http.MethodPost, "/auth/sso/discover", "", map[string]string{"email": "a@b.example"}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("discover = %d", resp.StatusCode)
	}
	path := "/admin/v1/organizations/" + fx.orgID.String() + "/saml/connections/" + conn.ID.String() + "/domains"
	if resp, _ := fx.do(t, http.MethodGet, path, fx.ownerTok, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("admin list = %d", resp.StatusCode)
	}
	if status, _ := (ssoFixture{adminFixture: fx}).acs(t, conn, "saml-user@samltest.local"); status != http.StatusFound {
		t.Fatalf("acs = %d", status)
	}
	_, e1 := fx.auth.AddSSODomain(ctx, conn.ID, "b.example")
	_, e2 := fx.auth.VerifySSODomain(ctx, conn.ID)
	_, e3 := fx.auth.ListSSODomains(ctx, conn.ID)
	e4 := fx.auth.RemoveSSODomain(ctx, conn.ID)
	_, _, e5 := fx.auth.SSOConnectionForEmail(ctx, "a@b.example")
	_, e6 := fx.auth.RecheckSSODomains(ctx)
	for i, err := range []error{e1, e2, e3, e4, e5, e6} {
		if !errors.Is(err, theauth.ErrSSODomainsDisabled) {
			t.Fatalf("call %d = %v", i+1, err)
		}
	}
}

func TestSSODomainsConfigRequirements(t *testing.T) {
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	saml := &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
	store := memory.New()
	base := theauth.Config{Storage: store, BaseURL: "http://localhost", SAML: saml, Organizations: &theauth.OrganizationsConfig{}}
	for name, mutate := range map[string]func(*theauth.Config){
		"no saml":          func(c *theauth.Config) { c.SAML = nil },
		"no capability":    func(c *theauth.Config) { c.Storage = struct{ theauth.Storage }{store} },
		"bad prefix":       func(c *theauth.Config) { c.SSODomains.TXTPrefix = "a b" },
		"negative timeout": func(c *theauth.Config) { c.SSODomains.LookupTimeout = -1 },
		"negative grace":   func(c *theauth.Config) { c.SSODomains.GraceFailures = -1 },
		"negative cap":     func(c *theauth.Config) { c.SSODomains.MaxDomainsPerConnection = -1 },
	} {
		c := base
		c.SSODomains = &theauth.SSODomainsConfig{}
		mutate(&c)
		if a, err := theauth.New(c); err == nil {
			a.Close()
			t.Fatalf("%s: New accepted the config", name)
		}
	}
}
