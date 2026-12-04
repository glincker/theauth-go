package emailchange

import "time"

// VerifyMail asks the new address to confirm. It names the account only in masked form, so the
// reader can tell a change they did not ask for.
func VerifyMail(oldAddr, link string, ttl time.Duration) (subject, body string) {
	return "Confirm your new email address",
		"Someone asked to make this the sign-in address of the account " + Mask(oldAddr) + ".\n\n" +
			"If that was you, open this link to confirm:\n" + link + "\n\n" +
			"The link works once and expires in " + ttl.String() + ".\n" +
			"If you did not ask for this, ignore this mail. Do not confirm an account that is not yours.\n"
}

// RequestedMail tells the current address that a change was asked for. It carries no link and does
// not name the new address.
func RequestedMail() (subject, body string) {
	return "Email change requested",
		"A change of the sign-in address of your account was requested.\n\n" +
			"If this was not you, sign in, change your password and contact support.\n"
}

// UndoCancelledMail tells the holder of an undo link that it no longer works. It carries no link.
func UndoCancelledMail() (subject, body string) {
	return "Your email change undo link was cancelled",
		"A signed in session of the account cancelled the link sent to this address to undo an email change. " +
			"The link no longer works, and this address is no longer held for the account.\n\n" +
			"If this was not you, contact support now: someone else may control the account.\n"
}

// UndoMail tells the previous address that the change happened and how to reverse it.
func UndoMail(newAddr, link string, ttl time.Duration) (subject, body string) {
	return "Your email address was changed",
		"The sign-in address of your account was changed to " + Mask(newAddr) + ".\n\n" +
			"If this was not you, open this link to restore this address and sign out everywhere:\n" + link + "\n\n" +
			"The link works once and expires in " + ttl.String() + ".\n"
}
