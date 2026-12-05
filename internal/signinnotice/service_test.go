package signinnotice

import (
	"net/http/httptest"
	"testing"
	"time"
)

// samlHost is the part of Host that OnlyCarryCookie reads.
type samlHost struct{ Host }

func (samlHost) SAML() (time.Duration, bool) { return 0, true }
func (samlHost) PathPrefix() string          { return "/auth" }

func TestOnlyCarryCookieMatchesTheACSRouteExactly(t *testing.T) {
	x := &Service{cfg: Settings{DeviceCookieName: defaultDeviceCookie}, host: samlHost{}}
	name, _ := x.carryCookie()
	const id = "01HZZZZZZZZZZZZZZZZZZZZZZZ"
	cases := []struct {
		method, target string
		want           bool
	}{
		{"POST", "/auth/saml/" + id + "/acs", true},
		{"GET", "/auth/saml/" + id + "/acs", false},
		{"POST", "/auth/saml/" + id + "/acs/", false},
		{"POST", "/auth/saml/" + id + "%2Facs", false},
		{"POST", "/auth/saml/" + id + "/x/acs", false},
		{"POST", "/auth/saml/not-an-id/acs", false},
		{"POST", "/auth/saml//acs", false},
		{"POST", "/auth/saml/acs", false},
		{"POST", "/auth%2Fsaml/" + id + "/acs", false},
		{"POST", "/other/auth/saml/" + id + "/acs", false},
		{"POST", "/auth/sessions/acs", false},
		{"DELETE", "/auth/passkeys/acs", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.target, nil)
		r.Header.Set("Cookie", name+"=x")
		if got := x.OnlyCarryCookie(r); got != c.want {
			t.Errorf("%s %s = %v, want %v", c.method, c.target, got, c.want)
		}
	}
}
