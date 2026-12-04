// Package authzen is a policy decision point for the OpenID Authorization API
// 1.0 (https://openid.net/specs/authorization-api-1_0.html). It serves the
// Access Evaluation API (section 6), the Access Evaluations API (section 7)
// and the metadata document (section 9). The search APIs (section 8) are not
// served, and the metadata omits them.
//
// The decision endpoint answers "may subject do action on resource", so every
// caller must authenticate: New fails without Config.Authenticate.
//
// Plug any engine in through Decider, or use PolicyDecider over the policy
// package. Mount attaches the endpoint to a theauth instance with audit events
// and a per IP rate limit; APITokenAuth and AccessTokenAuth check callers
// against that instance. See docs/authzen.md.
package authzen
