package ssodomain

import (
	"strings"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	long := strings.Repeat("a", 63)
	for in, want := range map[string]string{
		"example.com":           "example.com",
		"  Example.COM. ":       "example.com",
		"mail.corp.example.com": "mail.corp.example.com",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		"a-b.example":           "a-b.example",
		"acme.co.uk":            "acme.co.uk",
		"co.example":            "co.example",
		long + ".example":       long + ".example",
	} {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", ".", "com", "localhost", "example.com..", ".example.com", "exa mple.com", "ex_ample.com",
		"*.example.com", "-a.example", "a-.example", "user@example.com", "http://example.com",
		"example.com/path", "example.com:443", "127.0.0.1", "10.1", "bücher.example",
		// U+212A KELVIN SIGN lowercases to ASCII k, so the check must run before lowercasing.
		"banK.com",
		"co.uk", "com.au", "org.nz", "ac.jp",
		long + "a.example", strings.Repeat(long+".", 4) + "example",
	} {
		if got, err := NormalizeDomain(in); err == nil {
			t.Errorf("NormalizeDomain(%q) = %q, want error", in, got)
		}
	}
}

func TestEmailDomain(t *testing.T) {
	for in, want := range map[string]string{
		"a@example.com":    "example.com",
		" A@Example.COM ":  "example.com",
		"a+b@sub.corp.com": "sub.corp.com",
	} {
		if got, ok := EmailDomain(in); !ok || got != want {
			t.Errorf("EmailDomain(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "a", "@example.com", "a@", "a@com", "a@b@example.com", "a@example.com.", "a@ example.com", "a@bücher.example"} {
		if got, ok := EmailDomain(in); ok {
			t.Errorf("EmailDomain(%q) = %q, want refused", in, got)
		}
	}
}

func TestNormalizePrefix(t *testing.T) {
	for in, want := range map[string]string{"": DefaultTXTPrefix, "_Acme-Check.": "_acme-check", "_a._b": "_a._b"} {
		if got, err := NormalizePrefix(in); err != nil || got != want {
			t.Errorf("NormalizePrefix(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{".", "a b", "a..b", "ü", strings.Repeat("a", 64)} {
		if got, err := NormalizePrefix(in); err == nil {
			t.Errorf("NormalizePrefix(%q) = %q, want error", in, got)
		}
	}
}
