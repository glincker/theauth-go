package doctor

// Connected apps finding IDs. Stable; listed in docs/SECURITY-DOCTOR.md.
const (
	DoctorConnectedNoConsent  = "connected_apps.no_consent_handler"
	DoctorConnectedNoDenylist = "connected_apps.access_tokens_expire"
	DoctorConnectedNoSkew     = "connected_apps.no_clock_skew"
)

func connectedFindingIDs() []string {
	return []string{DoctorConnectedNoConsent, DoctorConnectedNoDenylist, DoctorConnectedNoSkew}
}

func checkConnectedApps(in Input) []Finding {
	if !in.ConnectedAppsEnabled {
		return nil
	}
	var out []Finding
	if !in.ConnectedAppsConsent {
		out = append(out, fnd(DoctorConnectedNoConsent, SeverityMedium,
			"A revoked app can reconnect without asking the user",
			"AuthorizationServer.ConsentHandler is nil, so authorization is auto approved and a revoked client with a signed-in user gets new tokens silently.",
			"Set AuthorizationServer.ConsentHandler and drop any stored consent in ConnectedApps.OnRevoked."))
	}
	if !in.ConnectedAppsDenylist {
		out = append(out, fnd(DoctorConnectedNoDenylist, SeverityLow,
			"Access tokens of a revoked app live until they expire",
			"The access token denylist is off or the storage lacks AccessTokenDenylistStorage, so revoking an app cannot recall issued JWTs.",
			"Set AuthorizationServer.AccessTokenRevocation on a storage with the denylist and have resource servers introspect, or keep AccessTokenTTL short."))
	}
	if in.ConnectedAppsNoSkew {
		out = append(out, fnd(DoctorConnectedNoSkew, SeverityLow,
			"A revocation allows for no clock difference",
			"ConnectedApps.ClockSkew is negative, so evidence stamped by an instance whose clock runs ahead can survive a revocation.",
			"Leave ConnectedApps.ClockSkew at zero for the 2s default, or set it to the clock difference you expect between instances."))
	}
	return out
}
