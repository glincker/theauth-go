package integration

import (
	"testing"

	"github.com/glincker/theauth-go/v2"
)

func TestCaptchaDoctorMissingHostname(t *testing.T) {
	for _, host := range []string{"", "app.example.test"} {
		f := newCaptchaFixture(t, &theauth.CaptchaConfig{Verifier: &captchaSpy{}, Hostname: host})
		if got := hasFinding(f.a, theauth.DoctorCaptchaNoHostname); got != (host == "") {
			t.Errorf("hostname %q: finding = %v", host, got)
		}
	}
	if off := newCaptchaFixture(t, nil); hasFinding(off.a, theauth.DoctorCaptchaNoHostname) {
		t.Error("reported with captcha off")
	}
}
