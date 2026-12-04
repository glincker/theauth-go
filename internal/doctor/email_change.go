package doctor

// Email change finding IDs. Stable; listed in docs/SECURITY-DOCTOR.md.
const (
	DoctorEmailChangeNoDelivery    = "email_change.no_delivery"
	DoctorEmailChangeNoForcedReset = "email_change.no_forced_reset"
)

func emailChangeFindingIDs() []string {
	return []string{DoctorEmailChangeNoDelivery, DoctorEmailChangeNoForcedReset}
}

func checkEmailChange(in Input) []Finding {
	if !in.EmailChangeEnabled {
		return nil
	}
	var out []Finding
	if in.EmailChangeUndeliverable {
		out = append(out, fnd(DoctorEmailChangeNoDelivery, SeverityHigh,
			"Email change links reach nobody",
			"Config.EmailChange is set with no EmailSender, so confirm and undo links only go to the development log.",
			"Set Config.EmailSender to a real sender."))
	}
	if in.EmailChangeNoForcedReset {
		out = append(out, fnd(DoctorEmailChangeNoForcedReset, SeverityLow,
			"An undone email change keeps the old password",
			"Config.EmailChange offers undo links but Config.AccountState is off, so undo cannot force a password reset.",
			"Set Config.AccountState."))
	}
	return out
}
