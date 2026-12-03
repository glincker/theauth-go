// Package emailchange holds the address rules, mail text and confirm pages of self serve email change.
package emailchange

import (
	"errors"
	"net/mail"
	"strings"
	"unicode"
)

// maxAddressLength is the longest address SMTP can carry (RFC 5321 section 4.5.3.1.3).
const maxAddressLength = 254

var errAddress = errors.New("emailchange: invalid address")

// Validate accepts a bare addr-spec that is already canonical. Display names, quoting, comments and
// control characters are refused so what is stored is exactly what mail is sent to.
func Validate(canonical string) error {
	if canonical == "" || len(canonical) > maxAddressLength {
		return errAddress
	}
	if strings.IndexFunc(canonical, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return errAddress
	}
	addr, err := mail.ParseAddress(canonical)
	if err != nil || addr.Name != "" || addr.Address != canonical {
		return errAddress
	}
	return nil
}

// Mask shows enough of an address to recognize it without disclosing it.
func Mask(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return "***"
	}
	local := []rune(addr[:at])
	return string(local[:1]) + "***" + addr[at:]
}
