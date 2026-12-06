package dpop_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/dpop"
)

type ttlReplay struct{ ttl time.Duration }

func (r *ttlReplay) Seen(_ context.Context, _ string, ttl time.Duration) (bool, error) {
	r.ttl = ttl
	return false, nil
}

// The jti lifetime must be measured on the same clock as the iat check, which is VerifyParams.Now.
func TestVerifyReplayExpiryUsesVerifyClock(t *testing.T) {
	past := time.Date(2019, 1, 1, 12, 0, 0, 0, time.UTC)
	window := func(c *dpop.Config) {
		c.ProofMaxAge = 60 * time.Second
		c.ClockSkew = 5 * time.Second
	}
	params := dpop.VerifyParams{Method: "POST", URL: "https://as.example.com/oauth/token", Now: past}

	t.Run("in-process cache", func(t *testing.T) {
		svc := newService(t, window)
		proof, _, _ := signedProofES256(t, baseClaims(past), nil)
		if _, err := svc.Verify(proof, params); err != nil {
			t.Fatalf("first verify: %v", err)
		}
		// The last instant the iat check still accepts must still be covered.
		for _, offset := range []time.Duration{0, 30 * time.Second, 65 * time.Second} {
			later := params
			later.Now = past.Add(offset)
			if _, err := svc.Verify(proof, later); !errors.Is(err, dpop.ErrReplay) {
				t.Errorf("verify at +%s = %v, want ErrReplay", offset, err)
			}
		}
	})

	t.Run("shared cache ttl", func(t *testing.T) {
		rc := &ttlReplay{}
		svc := newService(t, window, func(c *dpop.Config) { c.ReplayCache = rc })
		proof, _, _ := signedProofES256(t, baseClaims(past), nil)
		if _, err := svc.Verify(proof, params); err != nil {
			t.Fatalf("verify: %v", err)
		}
		// The remaining window (65s) plus one more ClockSkew for drift between store and replica.
		if want := 70 * time.Second; rc.ttl != want {
			t.Fatalf("ttl = %s, want %s", rc.ttl, want)
		}
	})
}
