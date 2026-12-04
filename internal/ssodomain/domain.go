// Package ssodomain owns SSO domain ownership proof by DNS TXT and home realm discovery.
package ssodomain

import (
	"errors"
	"strings"
)

// DefaultTXTPrefix is the label put in front of a domain to form the TXT record name.
const DefaultTXTPrefix = "_theauth-challenge"

const (
	maxNameLen  = 253
	maxLabelLen = 63
)

// ErrInvalidDomain refuses a name that cannot be claimed.
var ErrInvalidDomain = errors.New("theauth: invalid domain")

// secondLevelSuffixes catches the common country registries such as co.uk. It is not the public
// suffix list; DNS proof is what stops a claim on a suffix from ever being verified.
var secondLevelSuffixes = map[string]bool{
	"ac": true, "co": true, "com": true, "edu": true, "gov": true, "ne": true, "net": true, "or": true, "org": true,
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func validLabel(l string, underscore bool) bool {
	if l == "" || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', underscore && c == '_':
		default:
			return false
		}
	}
	return true
}

// NormalizeDomain lowercases a domain and strips one trailing dot. Non ASCII input is refused, so
// internationalised names must be given in their xn-- form.
func NormalizeDomain(domain string) (string, error) {
	d := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	// Checked before lowercasing: some non ASCII letters lowercase into ASCII.
	if d == "" || len(d) > maxNameLen || !isASCII(d) {
		return "", ErrInvalidDomain
	}
	d = strings.ToLower(d)
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", ErrInvalidDomain
	}
	for _, l := range labels {
		if !validLabel(l, false) {
			return "", ErrInvalidDomain
		}
	}
	tld := labels[len(labels)-1]
	if strings.Trim(tld, "0123456789") == "" {
		return "", ErrInvalidDomain
	}
	if len(labels) == 2 && len(tld) == 2 && secondLevelSuffixes[labels[0]] {
		return "", ErrInvalidDomain
	}
	return d, nil
}

// EmailDomain returns the normalised domain of an address with exactly one "@". A trailing dot or
// space is refused rather than repaired, so two spellings of an address never route alike.
func EmailDomain(email string) (string, bool) {
	local, domain, found := strings.Cut(strings.TrimSpace(email), "@")
	if !found || local == "" || strings.Contains(domain, "@") ||
		domain != strings.TrimSpace(domain) || strings.HasSuffix(domain, ".") {
		return "", false
	}
	d, err := NormalizeDomain(domain)
	return d, err == nil
}

// NormalizePrefix validates the TXT record prefix, which may use underscores. Empty means the default.
func NormalizePrefix(prefix string) (string, error) {
	if prefix == "" {
		return DefaultTXTPrefix, nil
	}
	p := strings.TrimSuffix(prefix, ".")
	if p == "" || !isASCII(p) {
		return "", errors.New("theauth: invalid TXT prefix")
	}
	p = strings.ToLower(p)
	for _, l := range strings.Split(p, ".") {
		if !validLabel(l, true) {
			return "", errors.New("theauth: invalid TXT prefix")
		}
	}
	return p, nil
}
