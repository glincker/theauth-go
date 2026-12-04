package as

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// Anonymous callers can reach introspection through the AuthZEN access token auth, so unknown
// tokens must not take cache entries.
func TestIntrospectDoesNotCacheInactive(t *testing.T) {
	s, _ := newOpaqueStub(t)
	for i := range 20 {
		for _, tok := range []string{fmt.Sprintf("opaque-%d", i), fmt.Sprintf("not.a.jwt%d", i)} {
			if resp, _ := s.introspectFresh(context.Background(), tok, "https://other.example"); resp.Active {
				t.Fatal("token active for another audience")
			}
			if _, ok := s.introspectCacheGet(tok, "https://other.example"); ok {
				t.Fatalf("inactive answer cached for %s", tok)
			}
		}
	}
}

func TestIntrospectCacheIsBounded(t *testing.T) {
	s, _ := newOpaqueStub(t)
	s.Cfg.IntrospectionCacheMaxEntries = 3
	ctx := context.Background()
	for i := range 10 {
		s.introspectFresh(ctx, fmt.Sprintf("tok-%d", i), "")
	}
	var cached []int
	for i := range 10 {
		if _, ok := s.introspectCacheGet(fmt.Sprintf("tok-%d", i), ""); ok {
			cached = append(cached, i)
		}
	}
	if len(cached) != 3 || cached[0] != 7 {
		t.Fatalf("cached = %v, want the three newest", cached)
	}
	s.Cfg.IntrospectionCacheMaxEntries = -1
	s.purgeIntrospectCache()
	s.introspectFresh(ctx, "tok-off", "")
	if _, ok := s.introspectCacheGet("tok-off", ""); ok {
		t.Fatal("a negative size must disable the cache")
	}
}

type publicClientStub struct{ *opaqueStub }

func (publicClientStub) OAuthClientByClientID(context.Context, string) (*models.OAuthClient, error) {
	return &models.OAuthClient{ClientID: "rs", TokenEndpointAuthMethod: models.ClientAuthNone}, nil
}

type movedClock struct{ offset time.Duration }

func (c *movedClock) Now() time.Time { return time.Now().Add(c.offset) }

// A cached active answer must not outlive the token's exp, however long the cache TTL is.
func TestIntrospectCacheHitChecksExp(t *testing.T) {
	s, st := newOpaqueStub(t)
	clock := &movedClock{}
	s.Cfg.Clock, s.Cfg.IntrospectionCacheTTL = clock, 24*time.Hour
	s.Storage = publicClientStub{st}
	ctx := context.Background()
	for _, want := range []bool{true, true} {
		resp, _, err := s.IntrospectToken(ctx, "opaque-token-value", "rs", "", "")
		if err != nil || resp.Active != want {
			t.Fatalf("live token: %+v, %v", resp, err)
		}
	}
	clock.offset = 2 * time.Hour
	resp, body, err := s.IntrospectToken(ctx, "opaque-token-value", "rs", "", "")
	if err != nil || resp.Active || string(body) != `{"active":false}` {
		t.Fatalf("expired token served from the cache: %s, %v", body, err)
	}
}
