package models

import (
	"errors"
	"time"
)

// SSO domain errors shared by the stores, the SAML service provider and the root package.
var (
	// ErrSSODomainExists is returned by storage when the connection already lists the domain.
	ErrSSODomainExists = errors.New("theauth: domain is already listed on this connection")
	// ErrSSODomainTaken means another connection holds the verified claim on the domain.
	ErrSSODomainTaken = errors.New("theauth: domain is verified by another connection")
	// ErrSSODomainUnverified refuses a SAML sign-in outside the connection's verified domains.
	ErrSSODomainUnverified = errors.New("theauth: email domain is not verified for this connection")
)

// SSODomain is one email domain claimed by a SAML connection.
type SSODomain struct {
	ID           ULID   `json:"id"`
	ConnectionID ULID   `json:"connectionId"`
	Domain       string `json:"domain"`
	// Token goes into the published TXT value. It is public by design, so it is stored as is.
	Token     string    `json:"token"`
	CreatedAt time.Time `json:"createdAt"`
	// VerifiedAt is nil until DNS ownership is proven, and again after the proof lapses.
	VerifiedAt    *time.Time `json:"verifiedAt,omitempty"`
	LastCheckedAt *time.Time `json:"lastCheckedAt,omitempty"`
	// FailedChecks counts consecutive failed rechecks of a verified domain.
	FailedChecks int `json:"failedChecks"`
	// RecordName and RecordValue are the TXT record to publish. They are derived, never stored.
	RecordName  string `json:"recordName,omitempty"`
	RecordValue string `json:"recordValue,omitempty"`
}
