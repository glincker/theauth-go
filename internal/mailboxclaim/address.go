package mailboxclaim

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// AddressTag is appended to a reset token to record which address it was mailed to. The stored
// token hash covers it, so it cannot be altered.
func AddressTag(email string) string {
	sum := sha256.Sum256([]byte("reset-address|" + strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:8])
}
