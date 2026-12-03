package theauth

import (
	"net/http/httptest"
	"testing"
)

func TestOnlyCarryCookieMatchesTheACSRouteExactly(t *testing.T) {
	a := &TheAuth{pathPrefix: "/auth", samlCfg: &SAMLConfig{},
		notices: &noticeExt{cfg: SigninNoticesConfig{DeviceCookieName: defaultDeviceCookie}}}
	name, _ := a.carryCookie()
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
		if got := a.onlyCarryCookie(r); got != c.want {
			t.Errorf("%s %s = %v, want %v", c.method, c.target, got, c.want)
		}
	}
}
