package models

import "errors"

// PasskeySignals is what the WebAuthn Signal API methods signalAllAcceptedCredentials and
// signalCurrentUserDetails need for one user. Byte values are unpadded base64url.
type PasskeySignals struct {
	RPID                     string   `json:"rpId"`
	UserID                   string   `json:"userId"`
	AllAcceptedCredentialIDs []string `json:"allAcceptedCredentialIds"`
	Name                     string   `json:"name"`
	DisplayName              string   `json:"displayName"`
}

// Passkey lifecycle error codes.
const (
	CodePasskeyUnknown              = "passkey_unknown"
	CodeConditionalCreateDisabled   = "conditional_create_disabled"
	CodeConditionalCreateNotAllowed = "conditional_create_not_allowed"
)

// Passkey lifecycle errors.
var (
	ErrPasskeyUnknown              = errors.New("theauth: passkey is not known to this server")
	ErrConditionalCreateDisabled   = errors.New("theauth: conditional passkey creation is not enabled")
	ErrConditionalCreateNotAllowed = errors.New("theauth: conditional passkey creation is not allowed for this session")
)
