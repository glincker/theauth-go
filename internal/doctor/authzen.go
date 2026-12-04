package doctor

// AuthZEN finding IDs. Stable; listed in docs/SECURITY-DOCTOR.md.
const (
	DoctorAuthZENNoRateLimit = "authzen.no_rate_limit"
	DoctorAuthZENNoAuthorize = "authzen.no_authorize"
)

func authzenFindingIDs() []string {
	return []string{DoctorAuthZENNoRateLimit, DoctorAuthZENNoAuthorize}
}

func checkAuthZEN(in Input) []Finding {
	var out []Finding
	if in.AuthZENUnlimited {
		out = append(out, fnd(DoctorAuthZENNoRateLimit, SeverityMedium,
			"AuthZEN decision point has no rate limit",
			"An authenticated caller can probe decisions for any subject and resource as fast as the server answers.",
			"Leave MountConfig.RateLimitPerIP or EntryBudgetPerCaller at zero or above, or set Config.RateLimit."))
	}
	if in.AuthZENNoAuthorize {
		out = append(out, fnd(DoctorAuthZENNoAuthorize, SeverityLow,
			"AuthZEN decision point has no Authorize hook",
			"Every caller that authenticates may ask about any subject and resource.",
			"Set Config.Authorize to limit which subjects each caller may name."))
	}
	return out
}
