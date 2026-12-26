package integration

import (
	"testing"

	"github.com/glincker/theauth-go/v2"
)

func TestKeepCredentialsOnEmailVerificationOptOut(t *testing.T) {
	f := newMBFixture(t, func(c *theauth.Config) { c.KeepCredentialsOnEmailVerification = true })
	f.magicLink()
	f.want(mbAll)
}

func TestSkipTOTPForFederatedSigninOptOut(t *testing.T) {
	f := enrolledFixture(t, func(c *theauth.Config) { c.SkipTOTPForFederatedSignin = true })
	state, _, binding := startFlow(t, f.srv, "")
	wantPending(t, f, callback(t, f.srv, state, binding), false)
}
