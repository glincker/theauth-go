package persist

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"

	"github.com/oklog/ulid/v2"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// Token format: "<family id>.<verifier>". The family id is the selector; only sha256(verifier) is
// stored.
const derivePrefix = "theauth.persist.v1"

func formatToken(id models.ULID, verifier string) string { return id.String() + "." + verifier }

func parseToken(tok string) (models.ULID, string, bool) {
	sel, ver, ok := strings.Cut(tok, ".")
	if !ok || len(ver) < 32 || len(ver) > 128 {
		return models.ULID{}, "", false
	}
	id, err := ulid.ParseStrict(sel)
	if err != nil {
		return models.ULID{}, "", false
	}
	return id, ver, true
}

func hashVerifier(v string) []byte {
	h := sha256.Sum256([]byte(v))
	return h[:]
}

func randomVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// derive returns the successor verifier and the successor session token for generation gen,
// computed from the token that was presented. Every instance holding the secret gets the same
// values, so parallel refreshes hand out identical cookies without storing plaintext.
func derive(secret []byte, fam models.ULID, gen int64, presented string) (verifier, sessionToken string) {
	mac := func(kind string) string {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(derivePrefix + "|" + kind + "|" + fam.String() + "|" + strconv.FormatInt(gen, 10) + "|" + presented))
		return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	}
	return mac("remember"), mac("session")
}

func equalHash(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
