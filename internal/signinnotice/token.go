package signinnotice

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
)

// Key picks the report signing key: secret when set, otherwise one derived from the encryption key
// so the two uses never share key material.
func Key(secret, encryptionKey []byte) []byte {
	if len(secret) > 0 {
		return append([]byte(nil), secret...)
	}
	m := hmac.New(sha256.New, encryptionKey)
	_, _ = m.Write([]byte("theauth/signin-notices/key/v1"))
	return m.Sum(nil)
}

func sign(key []byte, random string, noticeID, userID models.ULID) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte("theauth/signin-report/v1|" + random + "|" + noticeID.String() + "|" + userID.String()))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// NewReportToken mints a link token bound to one notice and user. It carries no identifiers.
func NewReportToken(key []byte, noticeID, userID models.ULID) (string, error) {
	random, err := crypto.NewToken()
	if err != nil {
		return "", err
	}
	return random + "." + sign(key, random, noticeID, userID), nil
}

// PlausibleToken rejects values that cannot be a report token before any storage read.
func PlausibleToken(token string) bool {
	random, mac, ok := strings.Cut(token, ".")
	return ok && wellFormed(random) && wellFormed(mac)
}

// VerifyReportToken checks the signature against the notice and user of the stored row.
func VerifyReportToken(key []byte, token string, noticeID, userID models.ULID) bool {
	random, mac, ok := strings.Cut(token, ".")
	return ok && hmac.Equal([]byte(mac), []byte(sign(key, random, noticeID, userID)))
}
