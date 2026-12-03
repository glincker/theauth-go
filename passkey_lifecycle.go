package theauth

import (
	"context"
	"io"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-webauthn/webauthn/protocol"
)

// PasskeySignals is what a page passes to PublicKeyCredential.signalAllAcceptedCredentials and
// signalCurrentUserDetails. Byte values are unpadded base64url. See docs/passkey-signals.md.
type PasskeySignals = models.PasskeySignals

// Error codes of the passkey lifecycle responses.
const (
	CodePasskeyUnknown              = models.CodePasskeyUnknown
	CodeConditionalCreateDisabled   = models.CodeConditionalCreateDisabled
	CodeConditionalCreateNotAllowed = models.CodeConditionalCreateNotAllowed
)

// Passkey lifecycle errors. Match them with errors.Is.
var (
	// ErrPasskeyUnknown is wrapped by a login whose credential id is not stored.
	ErrPasskeyUnknown              = models.ErrPasskeyUnknown
	ErrConditionalCreateDisabled   = models.ErrConditionalCreateDisabled
	ErrConditionalCreateNotAllowed = models.ErrConditionalCreateNotAllowed
)

// PasskeySignals returns the signal data of a user. Send it only to that user, signed in. It
// fails rather than return a partial list, which would make a provider hide valid passkeys.
func (a *TheAuth) PasskeySignals(ctx context.Context, userID ULID) (PasskeySignals, error) {
	return a.webauthnSvc.PasskeySignals(ctx, userID)
}

// BeginConditionalPasskeyRegistration starts a conditional create (automatic passkey upgrade) for
// a session the caller has already validated. It needs WebAuthnConfig.AllowConditionalCreate and a
// password sign-in in that session within ConditionalCreateWindow.
func (a *TheAuth) BeginConditionalPasskeyRegistration(ctx context.Context, sess *Session) (*protocol.CredentialCreation, string, error) {
	if sess == nil {
		return nil, "", ErrConditionalCreateNotAllowed
	}
	return a.webauthnSvc.BeginConditionalRegistration(ctx, *sess)
}

// FinishConditionalPasskeyRegistration completes a ceremony begun with
// BeginConditionalPasskeyRegistration, from the same session. FinishPasskeyRegistration does too
// when ctx carries the session, as it does behind RequireAuth.
func (a *TheAuth) FinishConditionalPasskeyRegistration(ctx context.Context, sess *Session, challengeToken, name string, body io.Reader) (WebAuthnCredential, error) {
	if sess == nil {
		return WebAuthnCredential{}, ErrConditionalCreateNotAllowed
	}
	return a.finishPasskeyRegistration(ctx, sess.UserID, sess, challengeToken, name, body)
}
