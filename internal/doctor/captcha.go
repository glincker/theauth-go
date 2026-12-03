package doctor

// Captcha finding IDs are stable and listed in docs/SECURITY-DOCTOR.md.
const (
	DoctorCaptchaFailOpen   = "captcha.fail_open"
	DoctorCaptchaNoHostname = "captcha.no_hostname"
)

func captchaFindingIDs() []string { return []string{DoctorCaptchaFailOpen, DoctorCaptchaNoHostname} }

func checkCaptcha(in Input) []Finding {
	var out []Finding
	if in.CaptchaFailOpen {
		out = append(out, fnd(DoctorCaptchaFailOpen, SeverityMedium,
			"Captcha fails open",
			"While the captcha provider cannot be reached, any request carrying some token passes.",
			"Leave CaptchaConfig.FailOpen false."))
	}
	if in.CaptchaNoHostname {
		out = append(out, fnd(DoctorCaptchaNoHostname, SeverityLow,
			"Captcha hostname is not checked",
			"A token solved on another site is accepted if the provider allows that domain for the site key.",
			"Set CaptchaConfig.Hostname to the hostname that serves the widget."))
	}
	return out
}
