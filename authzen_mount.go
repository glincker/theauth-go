package theauth

import "github.com/glincker/theauth-go/v2/internal/doctor"

// DoctorAuthZENNoRateLimit reports an AuthZEN decision point mounted without a rate limit.
const DoctorAuthZENNoRateLimit = doctor.DoctorAuthZENNoRateLimit

// DoctorAuthZENNoAuthorize reports an AuthZEN decision point mounted without an Authorize hook.
const DoctorAuthZENNoAuthorize = doctor.DoctorAuthZENNoAuthorize

// RecordAuthZENMount is called by authzen.Mount so Doctor can report a decision point mounted on
// this instance without a rate limit. Hosts do not need to call it.
func (a *TheAuth) RecordAuthZENMount(rateLimited bool) {
	if !rateLimited {
		a.authzenUnlimited.Store(true)
	}
}

// RecordAuthZENNoAuthorize is called by authzen.Mount when it mounts without Config.Authorize, so
// Doctor can report it. Hosts do not need to call it.
func (a *TheAuth) RecordAuthZENNoAuthorize() { a.authzenNoAuthorize.Store(true) }
