# shellcheck shell=bash disable=SC2034
# Paths that never auto-merge: non-test Go in the auth surface, plus storage migrations.
AUTH_RE='^[^/]+\.go$|^(internal|crypto|clientauth|tokenvault|otp|policy|mcpresource)/.*\.go$|^storage/(.*/)?migrations/'
AUTH_SKIP_RE='_test\.go$|^internal/(bench|testhooks|theauthtest|samltest|ulid)/'
MANIFEST_RE='(^|/)go\.(mod|sum)$'
# Paths whose PRs need these checks to have succeeded (not skipped) before auto-merge is armed.
CODE_RE='\.go$|(^|/)go\.(mod|sum)$|^scripts/'
REQUIRE_SUCCESS='test lint'
# Dependabot bumps of these are held for review, by name and by any added or removed line.
SENSITIVE_LINE_RE='golang\.org/x/crypto|golang-jwt|go-jose|crewjam/saml|goxmldsig|go-webauthn/|pquerna/otp|beevik/etree|filippo\.io/|fxamacker/cbor|xml-roundtrip-validator|google/go-tpm'
SENSITIVE_RE="$SENSITIVE_LINE_RE"
TOOLING_RE='^$'
ZERO_MINOR_IS_MAJOR=false
