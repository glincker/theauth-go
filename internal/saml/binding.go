package saml

import (
	"context"
	"time"
)

// Binding ties an SP-initiated login to the browser that started it. The HTTP handlers attach one;
// callers that drive the flow without a browser attach none.
type Binding struct {
	// Issued receives the new AuthnRequest ID and how long it stays valid.
	Issued func(requestID string, ttl time.Duration)
	// Holds reports whether this browser started requestID.
	Holds func(requestID string) bool
}

// BindingCookiePrefix starts the name of each per request browser binding cookie. __Host- keeps a
// sibling subdomain from planting one.
const BindingCookiePrefix = "__Host-theauth_saml_"

type bindingKey struct{}

// WithBinding returns ctx carrying b.
func WithBinding(ctx context.Context, b Binding) context.Context {
	return context.WithValue(ctx, bindingKey{}, b)
}

func bindingFrom(ctx context.Context) Binding {
	b, _ := ctx.Value(bindingKey{}).(Binding)
	return b
}
