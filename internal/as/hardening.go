package as

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
)

// hardening.go holds shared helpers for the AS security pass: code hashing at rest, replay
// revocation, the opt-in access-token denylist and DPoP key-binding comparisons.

// codeStorageKey maps a presented authorization code to the value storage keeps. Codes are 256-bit
// random, so plain SHA-256 suffices.
func codeStorageKey(code string) string {
	return hex.EncodeToString(crypto.HashToken(code))
}

// handleCodeReplay runs when a code cannot be consumed. If tokens were already issued from it, the
// family is revoked (RFC 6749 section 4.1.2), and matching access tokens too when the denylist is
// on.
func (s *Service) handleCodeReplay(ctx context.Context, codeKey string) {
	rs, ok := s.Storage.(AuthCodeReplayStorage)
	if !ok {
		return
	}
	jtis, err := rs.RevokeRefreshTokensByAuthCode(ctx, codeKey, "authorization code replay")
	if err != nil || len(jtis) == 0 {
		return
	}
	exp := time.Now().Add(s.Cfg.AccessTokenTTL)
	for _, j := range jtis {
		_ = s.denyAccessJTI(ctx, j, exp)
	}
	s.Audit.EmitAudit(ctx, "oauth.code_replay_revoked", models.TargetRef{Type: "oauth_code", ID: codeKey[:12]},
		map[string]any{"tokens_revoked": len(jtis)})
}

func (s *Service) denylist() AccessTokenDenylistStorage {
	if s == nil || !s.Cfg.AccessTokenRevocation {
		return nil
	}
	d, _ := s.Storage.(AccessTokenDenylistStorage)
	return d
}

func (s *Service) denyAccessJTI(ctx context.Context, jti string, exp time.Time) error {
	d := s.denylist()
	if d == nil || jti == "" {
		return nil
	}
	err := d.DenyAccessToken(ctx, jti, exp)
	if err == nil {
		s.purgeIntrospectCache()
	}
	return err
}

// accessJTIRevoked reports whether jti is denied. Storage errors fail closed, so an outage cannot
// resurrect a revoked token.
func (s *Service) accessJTIRevoked(ctx context.Context, jti string) bool {
	d := s.denylist()
	if d == nil || jti == "" {
		return false
	}
	denied, err := d.IsAccessTokenDenied(ctx, jti)
	return err != nil || denied
}

// jktEqual compares two JWK thumbprints in constant time.
func jktEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// cnfJKT extracts cnf.jkt from decoded JWT extra claims.
func cnfJKT(extra map[string]any) string {
	m, ok := extra["cnf"].(map[string]any)
	if !ok {
		return ""
	}
	j, _ := m["jkt"].(string)
	return j
}

// confirmationOf reads the cnf claim. ok is false when cnf is present but names no method this
// server knows, so a bound token is never treated as a bearer token.
func confirmationOf(extra map[string]any) (c *ConfirmationClaim, ok bool) {
	raw, present := extra["cnf"]
	if !present {
		return nil, true
	}
	m, _ := raw.(map[string]any)
	jkt, _ := m["jkt"].(string)
	x5t, _ := m["x5t#S256"].(string)
	if jkt == "" && x5t == "" {
		return nil, false
	}
	return &ConfirmationClaim{JKT: jkt, X5tS256: x5t}, true
}
