package persist

import (
	"strings"

	"github.com/glincker/theauth-go/v2/internal/httpsec"
)

// IntentCookieName derives the intent cookie, which is scoped to the auth path and so cannot carry
// the __Host- prefix of a remember cookie.
func IntentCookieName(remember string) string {
	if rest, ok := strings.CutPrefix(remember, httpsec.HostPrefix); ok {
		return httpsec.SecurePrefix + rest + "_intent"
	}
	return remember + "_intent"
}
