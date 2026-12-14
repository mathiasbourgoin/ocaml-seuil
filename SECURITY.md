# Security policy

## Supported versions

Security fixes are made on `main` and, when needed, on the latest `0.1.x`
release. Older tags and untagged snapshots are not maintained. A Git pin to a
specific commit stays at that commit until its consumer updates the pin.

## Report a vulnerability

Use GitHub's [private vulnerability reporting form](https://github.com/mathiasbourgoin/ocaml-seuil/security/advisories/new).
Please do not put vulnerability details, credentials, or reproduction data in
a public issue or pull request. If the private form is unavailable, open a
public issue asking for a private contact, without disclosing the issue itself.

Include the affected package and Git commit or release tag, the expected and
observed behavior, and a minimal reproduction that contains no real secrets.
Maintainers will triage the report privately and coordinate a fix and
disclosure with the reporter.

The core `seuil` library, `seuil-id`, the test fixtures and the optional
`seuil-channel-crypto` package are all in scope. The loopback service is not a
public internet service; its operator is responsible for ingress controls and
deployment testing. The [security rules](docs/security-rules.md) state the
library's guarantees and current limits.
