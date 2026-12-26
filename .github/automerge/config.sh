# shellcheck shell=bash disable=SC2034
# Paths that never auto-merge: non-test Go in the auth surface, and everything under storage/.
AUTH_RE='^[^/]+\.go$|^(internal|crypto|clientauth|tokenvault|otp|policy|mcpresource|provider|authzen|admin|agentpolicy|approvals|adapters|iot/attest)/.*\.go$|^storage/'
AUTH_SKIP_RE='_test\.go$|^internal/(bench|testhooks|theauthtest|samltest|ulid)/'
MANIFEST_RE='(^|/)go\.(mod|sum)$'
# Paths whose PRs need these checks to have succeeded (not skipped) before auto-merge is armed.
CODE_RE='\.go$|(^|/)go\.(mod|sum)$|^scripts/'
# Check run names, one per line. The nested modules have jobs of their own.
REQUIRE_SUCCESS='test
lint
sqlite
mcpresource
adapter (echo)
adapter (fiber)
adapter (gin)
examples'
# Dependabot bumps of these are held for review, by name and by any added or removed line.
SENSITIVE_LINE_RE='golang\.org/x/crypto|golang-jwt|go-jose|crewjam/saml|goxmldsig|go-webauthn/|pquerna/otp|beevik/etree|filippo\.io/|fxamacker/cbor|xml-roundtrip-validator|google/go-tpm'
SENSITIVE_RE="$SENSITIVE_LINE_RE"
TOOLING_RE='^$'
TOOLING_LINE_RE='^$'
ZERO_MINOR_IS_MAJOR=false
