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

## Loopback service availability limit

The optional `seuil-id` loopback service shares one pre-login quota across all
anonymous callers: 20 context creations per rolling minute and at most 256
live contexts. This is a hard ceiling of 20 login starts per minute in total,
including under ordinary load. One anonymous caller sustaining about 20
creations per minute can keep every other caller's login start refused for as
long as it continues. The store does not know an external client's origin and
does not apply a per-client quota. An operator placing an ingress in front of
the service must apply its own admission policy before forwarding requests.
Per-client limits only raise the cost of exhausting the shared quota; they
cannot ensure availability against distributed callers. Exposure beyond the
isolated loopback profile is unsupported. Do not publish the raw loopback port
or forward it to another host; a same-host proxy used for isolated integration
needs its own admission policy. On a shared host, local processes can reach the
loopback HTTP surface directly, bypass the ingress and exhaust the quota;
isolate the service from untrusted local clients. The shared quota bounds
context inserts and live contexts. A quota already at its limit is refused by
read-only queries, without expired-row cleanup or SQLite's writer lock. An
admitted request rechecks under the writer lock; if another request filled the
quota first, this contender rolls back without cleanup or insertion. The
quota does not bound request-processing cost or guarantee login
availability. See the
[loopback service guide](id_http/README.md) for the deployment boundary.
