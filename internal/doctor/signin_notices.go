package doctor

// Sign-in notice finding IDs. Stable; listed in docs/SECURITY-DOCTOR.md.
const DoctorSigninNoticesNoDelivery = "signin_notices.no_delivery"

func signinNoticeFindingIDs() []string { return []string{DoctorSigninNoticesNoDelivery} }

func checkSigninNotices(in Input) []Finding {
	if !in.SigninNoticesUndeliverable {
		return nil
	}
	return []Finding{fnd(DoctorSigninNoticesNoDelivery, SeverityMedium,
		"Sign-in notices reach nobody",
		"Config.SigninNotices is set with no Notify function and no EmailSender, so notices only go to the development log, report links included.",
		"Set Config.EmailSender to a real sender, or set SigninNotices.Notify.")}
}
