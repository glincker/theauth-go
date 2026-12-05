# Stability and security overview

The labels, the stable and experimental lists, deprecation rules and graduation criteria are in the [stability and versioning policy](STABILITY.md). In short: v2 is the only major version, stable APIs only grow, and experimental APIs may change in a minor release.

## Security

- Passwords are hashed with Argon2id, sessions are opaque and stored server side, and agent secrets are shown once and stored only as hashes.
- Releases v2.8.0 and v2.9.0 ship cosign signatures, an SBOM and a GitHub build provenance attestation. v2.10.0 to v2.13.0 have no signed assets. See [Verify releases](./INSTALL.md#verify-releases).
- CI runs CodeQL, `govulncheck`, dependency review and OpenSSF Scorecard.
- The [threat model](https://docs.theauth.dev/go/security/threat-model) and the `theauth-doctor` [security doctor](https://docs.theauth.dev/go/guides/security-doctor) describe what is covered and how to check a deployment.
- Report vulnerabilities privately through [GitHub advisories](https://github.com/glincker/theauth-go/security/advisories/new) or support@glinr.com, as described in the [security policy](../.github/SECURITY.md). Do not open a public issue.
