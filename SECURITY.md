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

## Loopback browser issuance and availability

Anonymous browser login, enrolment and onboarding page views, and assertion
begins, issue sealed, short-lived tokens without a durable write. Schema
version 19 removes the former durable anonymous-context table and shared quota.

A completed assertion inserts a unique context digest in the same transaction as the credential counter and session; a
second challenge for that context cannot complete. Pending tokens become
invalid after a service restart and are not portable across independently
started instances. Five assertion-verification failures for one registered credential in a
60-second monotonic window block that credential temporarily; this counter
is in memory and resets on restart. A caller who knows a credential ID may
delay that credential's login. These checks do not bound request-processing
cost or ensure availability under anonymous traffic.

A valid locally audited grant or invitation is required before registration
state is created. Registration consumes the browser context digest in the same
transaction as the grant or invitation. Onboarding permits at most three
attempts per invitation; passkey addition permits 20 attempts per minute and
256 retained attempts per authenticated session. Browser runner issuance permits
at most 60 credentials per authenticated session in a rolling minute. These
limits do not bound anonymous request-processing cost. Apply an ingress admission policy before
forwarding requests, and isolate the loopback service from untrusted local
clients that can bypass such an ingress. Exposure beyond the isolated
loopback profile is unsupported. See the
[loopback service guide](id_http/README.md) for the deployment boundary.
