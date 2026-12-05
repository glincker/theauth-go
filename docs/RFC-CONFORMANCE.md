# RFC conformance

Which parts of each RFC a named test in this repository checks, and which parts none does. A row means that test asserts that behavior. It does not mean the whole RFC is implemented, and nothing here is a certification or an external audit. Paths are from the repository root. `integration/rfc_conformance_doc_test.go` fails when a row names a test that does not exist.

Several of these features are experimental ([stability](STABILITY.md)): OpenID Provider features, device grant, DPoP, PAR, JAR, RAR and `mcpresource`.

For OpenID Connect there is a self-run OpenID Foundation conformance suite, with its results and warnings, in [`conformance/oidf`](../conformance/oidf/README.md).

## Known-answer vectors from RFC text

| RFC | Vector | Test |
|---|---|---|
| 4226 HOTP | Appendix D, counters 0 to 9 | `internal/totp/rfc_vectors_test.go` `TestRFC4226AppendixDVectors` |
| 6238 TOTP | Appendix B, SHA-1 rows, last six digits | `internal/totp/rfc_vectors_test.go` `TestRFC6238AppendixBSHA1Vectors` |
| 7515 JWS | A.2 (RS256) and A.3 (ES256) signatures verify | `internal/dpop/rfc_vectors_test.go` `TestRFCSignatureVectors` |
| 7515 JWS | A.1 (HS256) header and A.5 (unsecured) are refused | `internal/jwt/rfc_vectors_test.go` `TestRFC7515UnsupportedAlgorithmsRejected` |
| 7636 PKCE | Appendix B code challenge | `crypto/pkce_test.go` `TestCodeChallengeRFC7636Vector` |
| 7638 JWK thumbprint | Section 3.1 | `internal/dpop/service_test.go` `TestThumbprintRFC7638Vector`, `mcpresource/stepup_cnf_test.go` `TestRFC7638ThumbprintVector` |
| 8037 EdDSA in JOSE | A.4 signature | `internal/dpop/rfc_vectors_test.go` `TestRFCSignatureVectors` |
| 8037 EdDSA in JOSE | A.3 thumbprint | `internal/dpop/rfc_vectors_test.go` `TestRFC8037ThumbprintVector` |
| 9449 DPoP | Figures 2 and 13 example proofs | `internal/dpop/rfc_vectors_test.go` `TestRFC9449ExampleProofs` |
| 9449 DPoP | Figure 13 proof on the resource server | `mcpresource/stepup_cnf_test.go` `TestRFC9449ResourceRequestVector` |
| 6962 Merkle trees | Empty leaf hash and empty tree root | `audit/checkpoint/checkpoint_test.go` `TestRFC6962KnownRoots` |

## OAuth 2.x and extensions

| RFC | Behavior checked | Test |
|---|---|---|
| 6749 | Authorization code grant end to end | `internal/as/service_token_test.go` `TestAuthCodeFlowHappyPath` |
| 6749 4.1.2 | Expired code is `invalid_grant` | `internal/as/service_token_test.go` `TestExpiredAuthorizationCodeRejected` |
| 6749 4.1.2 | Replayed code is refused and its tokens revoked | `internal/as/hardening_test.go` `TestAuthorizationCodeReplayRevokesIssuedTokens` |
| 6749 4.1.2.1 | No error redirect to an unregistered redirect URI or unknown client | `internal/as/authorize_redirect_test.go` `TestAuthorizeErrorRedirectOnlyToRegisteredURI` |
| 7009 | Unknown token revocation succeeds | `internal/as/service_token_test.go` `TestRevokeTokenSilentlySucceeds` |
| 7009 | Only the owning client revokes; access token revocation needs the denylist | `internal/as/hardening_test.go` `TestRevokeOwnershipAndAccessTokens` |
| 7009 | Revoking one refresh token revokes its family | `internal/as/service_token_test.go` `TestRevokeTokenWalksFamily` |
| 7523 2.2 | `private_key_jwt`: replayed `jti`, expired assertion, wrong audience and HS256 refused | `internal/as/jwtbearer_test.go` `TestPrivateKeyJWTReplayRejected`, `TestPrivateKeyJWTExpiredAssertion`, `TestPrivateKeyJWTWrongAudience`, `TestPrivateKeyJWTAlgorithmDowngradeRejected` |
| 7523 2.1 | JWT bearer grant: trusted issuer accepted, untrusted refused | `internal/as/jwtbearer_test.go` `TestJWTBearerGrantHappyPath`, `TestJWTBearerGrantUntrustedIssuer` |
| 7591 | Registration is closed to anonymous callers by default and opens with a configured token | `internal/as/handlers_oauth_server_test.go` `TestDCRBearerGatedDenialAndAnonymousFlag` |
| 7591 3 | Initial access tokens: single use, scope and grant caps | `internal/as/e2e_regtoken_test.go` `TestRegisterWithInitialAccessToken` |
| 7636 | Missing challenge refused | `internal/as/handlers_oauth_server_test.go` `TestAuthorizeRejectsMissingPKCE` |
| 7636 4.6 | Wrong verifier refused | `internal/as/service_token_test.go` `TestPKCEVerifierMismatchRejects` |
| 7662 | Introspection over HTTP, with cache headers and error cases | `internal/as/handlers_oauth_server_dispatch_test.go` `TestHandleIntrospectAndRevokeHTTP` |
| 8252 | Redirect URI rules: loopback http and private-use schemes accepted, other http refused | `internal/as/dcr_redirect_test.go` `TestValidateRedirectURI` |
| 8414 3.1 | Metadata path with an issuer path component | `internal/as/metadata_paths_test.go` `TestWellKnownPathComponents` |
| 8414, 7636 | Metadata names the endpoints and advertises S256 only | `integration/mcp-interop/interop_test.go` `TestDiscoveryDocuments` |
| 8628 3.5 | `authorization_pending`, `slow_down`, `access_denied`, `expired_token` | `internal/as/e2e_device_test.go` `TestDeviceGrantPollingErrors` |
| 8628 | Device and user codes are not stored as plain hashes | `internal/as/e2e_device_test.go` `TestDeviceCodesAreHashedAtRest` |
| 8693 | Delegation chain with narrowing | `internal/as/service_delegation_test.go` `TestTokenExchangeChainAndNarrowing` |
| 8693 | Depth limit and audience allow list | `internal/as/jwtbearer_test.go` `TestTokenExchangeMaxChainDepth`, `TestTokenExchangeAudienceWhitelist` |
| 8693 | A revoked subject token cannot be exchanged | `internal/as/hardening_test.go` `TestTokenExchangeRejectsRevokedSubject` |
| 8705 3 | Certificate bound token needs the matching certificate (resource server) | `mcpresource/stepup_cnf_test.go` `TestMTLSBoundToken`, `TestOpaqueMTLS` |
| 8707 | Introspection for another resource is inactive | `internal/as/service_token_test.go` `TestIntrospectAudienceMismatchRejects` |
| 8707 | Resource server refuses another audience | `mcpresource/mcpresource_test.go` `TestMiddleware_AudienceMismatch` |
| 9068 2.1 | Resource server requires `typ` `at+jwt` | `mcpresource/hardening_test.go` `TestVerifyJWTTypRequirement` |
| 9101 | Signed request object accepted; bad signature, HS256 and expired refused; outer parameters ignored | `internal/as/par_jar_test.go` `TestJARHappyPath`, `TestJARSignatureFailure`, `TestJARRejectedAlgorithm`, `TestJARExpiredJWT`, `TestJAROuterParamsIgnored` |
| 9126 | `request_uri` works once and expires | `internal/as/par_jar_test.go` `TestPARHappyPath`, `TestPARRequestURIOneShot`, `TestPARRequestURIExpired` |
| 9126 2 | Client authentication and authorize-time validation at the push endpoint | `internal/as/par_conformance_test.go` `TestPARAuthenticatesTheClient`, `TestPARValidatesLikeAuthorize`, `TestPARRefusesRequestURI` |
| 9207 | `iss` on the authorization response and advertised in metadata | `internal/as/hardening_test.go` `TestAuthorizeResponseCarriesIssuer`, `TestMetadataAdvertisesIssAndLegacyDCR` |
| 9396 | `authorization_details` reach the token and introspection; refresh only narrows | `internal/as/rar_test.go` `TestRARFlowCarriesDetails`, `TestRARRefreshNarrowing`, `TestRARAuthorizeRejections` |
| 9449 | Token endpoint binding end to end | `internal/as/e2e_dpop_test.go` `TestDPoPEndToEnd` |
| 9449 11.1 | Replayed proof refused | `internal/dpop/service_test.go` `TestVerifyRejectsReplayedJTI`, `mcpresource/dpop_test.go` `TestDPoPRejectsReplayedProof` |
| 9449 7.1 | Resource server error codes | `mcpresource/stepup_cnf_test.go` `TestDPoPErrorCodes` |
| 9470 | `acr_values` and `max_age` step-up challenge | `mcpresource/stepup_cnf_test.go` `TestStepUpOrderedACROverHTTP` |
| 9728 | Metadata document and its path forms | `internal/as/service_metadata_resource_test.go` `TestProtectedResourceMetadata_Default`, `internal/as/metadata_paths_test.go` `TestWellKnownPathComponents` |

## Security RFCs

RFC 9700 (OAuth security) and RFC 8725 (JWT). Selected points only.

| Point | Behavior checked | Test |
|---|---|---|
| 9700 2.1, exact redirect matching | A longer path is not a match | `internal/as/authorize_redirect_test.go` `TestAuthorizeErrorRedirectOnlyToRegisteredURI` |
| 9700 2.1.1, PKCE | Authorization without a challenge refused | `internal/as/handlers_oauth_server_test.go` `TestAuthorizeRejectsMissingPKCE` |
| 9700 4.14, refresh rotation | Reuse of a rotated token revokes the family | `internal/as/service_token_test.go` `TestRefreshRotationAndReuseDetection` |
| 9700 4.5, code replay | Second redemption refused | `internal/as/hardening_test.go` `TestAuthorizationCodeReplayRevokesIssuedTokens` |
| 8725 3.1, algorithm verification | Unsigned token refused | `internal/jwt/jwt_test.go` `TestVerifyRejectsAlgConfusion`, `internal/dpop/service_test.go` `TestVerifyRejectsAlgNone` |
| 8725 3.11, explicit typing | Wrong `typ` refused | `internal/jwt/jwt_test.go` `TestVerifyTypRequirement`, `internal/dpop/service_test.go` `TestVerifyRejectsWrongTyp` |

## Provisioning

| RFC | Behavior checked | Test |
|---|---|---|
| 7644 3.4.2 | Listing, pagination and a `userName eq` filter | `internal/scim/handlers_scim_test.go` `TestSCIM_ListAndPaginate`, `TestSCIM_FilterByUserName` |
| 7644 3.5.2 | PATCH on users and groups | `internal/scim/scim_patch_test.go` `TestApplySCIMUserPatchAllAttributePaths`, `TestApplySCIMGroupPatchAllBranches` |
| 7644 4 | Discovery endpoints | `internal/scim/handlers_scim_test.go` `TestSCIM_Discovery` |
| 7644 3.5.1 | PUT is not supported and answers 405 | `internal/scim/handlers_scim_test.go` `TestSCIM_PutReturns405` |

## Gaps

No test listed above covers these.

| RFC | Gap |
|---|---|
| All | No requirement-by-requirement audit of any RFC. Unlisted MUST rules are unchecked here. |
| 6238 | Codes are SHA-1 with six digits, so the SHA-256, SHA-512 and eight digit forms do not apply. |
| 7515, 7518 | The token verifiers require a `kid`, which the RFC examples lack, so the A.2 and A.3 vectors exercise the DPoP signature check only. No vector for ES384 or PS256, and none for the verifiers in `internal/jwt` or `mcpresource`. |
| 7592 | Client configuration management is not implemented. |
| 7644 | Bulk operations and filters beyond `eq` are not covered. |
| 8705 | No mutual TLS client authentication at the authorization server. Only certificate bound tokens on the resource server are listed. |
| 8725, 9700 | The rows above are a selection, not a checklist run. |
| 9106 | No Argon2id known-answer test. The section 5 vectors use a secret and associated data, which the password hashing path does not take. |
| 9207 | No test listed for `iss` on error responses. |
| 9101 | No test listed for encrypted request objects. |
| 6962 | Inclusion and consistency proofs are not checked against vectors from the RFC. |
