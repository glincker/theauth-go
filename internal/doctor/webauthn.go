package doctor

import (
	"fmt"
	"strings"
)

// DoctorWebAuthnUnknownSignalShared is stable and listed in docs/SECURITY-DOCTOR.md.
const DoctorWebAuthnUnknownSignalShared = "webauthn.unknown_signal_shared_rpid"

func webauthnFindingIDs() []string { return []string{DoctorWebAuthnUnknownSignalShared} }

func checkWebAuthnUnknownSignal(in Input) []Finding {
	if !in.WebAuthnConfigured || !in.WebAuthnSignalUnknown {
		return nil
	}
	host, _ := baseHost(in.BaseURL)
	rp := strings.ToLower(in.WebAuthnRPID)
	if !strings.HasSuffix(host, "."+rp) {
		return nil
	}
	return []Finding{fnd(DoctorWebAuthnUnknownSignalShared, SeverityMedium,
		"Unknown passkeys are signalled on an RP ID that other hosts can share",
		fmt.Sprintf("RPID %q is a parent of the host %q. A passkey another deployment under it relies on can be removed from the user's provider.", rp, host),
		"Leave WebAuthnConfig.SignalUnknownCredentials false unless this server stores every passkey of the RP ID.")}
}
