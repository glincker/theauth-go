package signinnotice

import (
	"strings"
	"time"
	"unicode"
)

// Message is what the default mail says. Device is a derived label, never the raw user agent,
// which a caller controls and could fill with a misleading link.
type Message struct {
	Kind      string
	At        time.Time
	Device    string
	IPPrefix  string
	Location  string
	ReportURL string
	LinkTTL   time.Duration
}

var subjects = map[string]string{
	"new_device_signin": "New sign-in to your account",
	"password_changed":  "Your password was changed",
	"mfa_enabled":       "Two factor authentication was turned on",
	"mfa_disabled":      "Two factor authentication was turned off",
	"passkey_added":     "A passkey was added to your account",
	"passkey_removed":   "A passkey was removed from your account",
	"email_changed":     "Your email address was changed",
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
}

// Mail renders the plain text subject and body.
func Mail(m Message) (subject, body string) {
	subject, ok := subjects[m.Kind]
	if !ok {
		subject = "Security notice for your account"
	}
	var b strings.Builder
	b.WriteString(subject + ".\n\n")
	b.WriteString("Time: " + m.At.UTC().Format(time.RFC1123) + "\n")
	for _, line := range [][2]string{{"Device", m.Device}, {"Network", m.IPPrefix}, {"Location", m.Location}} {
		if line[1] != "" {
			b.WriteString(line[0] + ": " + oneLine(line[1]) + "\n")
		}
	}
	if m.ReportURL != "" {
		b.WriteString("\nIf this was not you, open this link to sign out everywhere:\n" + m.ReportURL + "\n")
		b.WriteString("\nThe link works once and expires in " + m.LinkTTL.String() + ".\n")
	} else {
		b.WriteString("\nIf this was not you, change your password and contact support.\n")
	}
	return subject, b.String()
}
