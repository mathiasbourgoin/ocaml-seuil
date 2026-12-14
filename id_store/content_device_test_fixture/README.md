# Approved-recipient fixture for installed consumers

`seuil-id-test-fixtures` lets a downstream integration test prepare a local
approved-recipient row without importing Seuil's private store modules into its
production code. Add this package only as an opam `{with-test}` dependency. It
provides the typed OCaml module `Recipient_grant_fixture` and the executable
`seuil-id-test-recipient-fixture`; neither these helpers nor the underlying
store library is in the `seuil-id` install manifest.

The OCaml module has `create`, `add` and `revoke` functions using the genuine
`Seuil_content_device.Grant.binding` type. Its test-only Dune library name is
`seuil-id-test-fixtures.recipient-grant`. `revoke` is monotonic; a consumer
cannot re-enable a grant through this public fixture interface. It raises on
fixture setup failure and does not construct a runner authority.

The caller supplies one JSON object on stdin, terminated by a newline or EOF. This
example creates a consumed grant for the exact binding and public-key bytes
that the downstream test will use:

```json
{"version":1,"action":"create","path":"/home/tester/private/grants.db","id":"approved_1","public_key_base64":"cHVibGlj","binding":{"subject":"owner_1","device":"device_1","runner":"runner_1","resource":"resource_1","incarnation":"incarnation_1","suite":"suite_1","scopes":["read","input"],"generation":"1"}}
```

The parent directory must already exist, be owned by the nonroot test user and
have mode `0700`. The database path must be absolute and canonical. The command
creates the database file with mode `0600` and refuses an existing file. It
derives the binding's SHA-256 commitment from `public_key_base64`; a successful
command prints `ok`. The input is capped at 8191 bytes.

For a replacement grant in the same fixture store, use the same request with
`"action":"add"`, a new `id` and the replacement binding. `add` refuses a missing
or invalid store and a duplicate ID; it does not reactivate the old grant.

To revoke a grant in the same fixture database, send:

```json
{"version":1,"action":"revoke","path":"/home/tester/private/grants.db","id":"approved_1","revoked":true}
```

Malformed input (including `"revoked":false`) exits `2`; a failed store
operation (including a missing grant on revoke) exits `1`. A failed `ok`
write also exits `1` after the store may have changed; inspect it before
retrying. Neither case prints fixture data. The tool creates test
data only: it does **not** establish a fresh runner authority, attest a human
approval or perform cryptographic key validation. A consumer must still call
the installed `seuil-id.content-device-recipient` API with a genuine online
authority and check its refusal cases. Never deploy this package with a runner
or use it to grant production access.

## Genuine online membership fixture

`seuil-id-test-fixtures.membership-online` consumes one sensitive JSON metadata
frame provided by its caller through an `Eio.Flow.source`. It provisions an
empty membership store and hands a downstream callback an opaque `Lanes.t`
plus a genuine activated PTY authority. The fixture owns and closes the lane
context. Its only adversarial control activates the same PTY lane again so a
downstream test can prove that an authority retained before replacement is
stale. It exposes no production constructor, raw identity, membership
approval, binding fabrication or store mutation.

The frame is one JSON object on one line, capped at 65,538 bytes. For slot `A`,
`profiles` must contain an object with `alias: "a"`, and `onlineProfiles` must
contain one with `runnerId: "runner-a"`; slot `B` uses `b` and `runner-b`.
Required fields and their placement are:

| Location | Fields |
| --- | --- |
| Top level | `issuer`, `audience`, `idPort`, `trustedIdCaPem`, `idDnsName`, `idCertificateSha256`, `session`, `csrf`, `profiles`, `onlineProfiles` |
| Selected `profiles` entry | `alias`, `idPort` |
| Selected `onlineProfiles` entry | `runnerId`, `clientCertificatePem`, `clientPrivateKeyPem`, `activationDatabase`, `registrationId`, `checkpointSocket`, `maxLanes` |

Ports and `maxLanes` are positive JSON integers; the other scalar fields are
nonempty strings. Certificates and the client key are PEM strings encoded as
JSON strings. The caller must supply a synthetic identity endpoint, checkpoint
socket, activation database and credentials in its own isolated test
environment. This repository does not ship a frame producer or an end-to-end
test for this fixture. Keep the key and session values out of arguments, logs
and checked-in fixtures.

The selected `profiles` entry supplies the loopback HTTP port for
`POST /runner/issue`. That endpoint must return status `200`,
`Cache-Control: no-store`, and a JSON object with a nonempty `token` string.

The callback returns only `unit` or a typed fixture error. The original
deadline bounds setup and callback authority work. On success, typed error or
exception, the fixture closes its lane under one fixed 250 ms cleanup grace
and removes only the exact captured store and SQLite-sidecar inodes. Cleanup
cannot extend the callback's authority or convert an
elapsed operation into success.

Each store object is identity-captured before the callback. Missing objects are
accepted as already removed; a new object at an uncaptured or replaced name is
left untouched and makes a typed return `Unavailable`. A matching object is
atomically renamed to an unguessable same-directory quarantine name and
rechecked before unlink, closing the pathname check/unlink substitution window.
Cleanup failure never
replaces a callback exception or its backtrace.

### Observed owner-passkey bootstrap

`with_observed_passkey_commissioning` is the closed bootstrap seam for a
consumer test which must join its complete public observation with a fresh
owner-passkey assertion. Its callback receives generative opaque pending,
observation-approval, passkey-approval and durable-intent types. The fixture
uses the production Membership passkey ceremony, which requires both user
presence and user verification, and activates the membership only after both
opaque approvals belong to the same pending operation and the observation has
been derived again in full.

The result retains Membership's `Indeterminate` outcome. The pending mutation
capability is consumed before activation is attempted, so it cannot be retried
after a possible commit. `status` is the only reconciliation operation: it
takes a fresh deadline, rechecks the exact lane identity and epoch, derives the
complete observation again and queries the original intent without mutating.
These values cannot cross callback invocations or be encoded by the installed
interface.

The API exposes fresh `Pending` and `Active` status and stale-lane refusal.
Consumers must test these paths in their own integration environment.
`Missing` and payload-`Conflict` status need separate integration tests: this
interface creates a durable intent only after successful prepare and exposes
no raw-store mutation seam.

Tests may select the closed `Lose_response_after_commit` delivery mode. It
invokes the genuine passkey activation exactly as `Deliver` does and converts
only a successful return into `Indeterminate`, modelling a response dropped
after commit. It is not a Membership fault-injection hook and does not claim to
force the production operation's internal postcheck failure.

The separate closed `Membership_indeterminate` mode feeds a dependency
`Indeterminate` through the same commissioning error mapper. It performs no
membership commit and exists only to prove preservation of that dependency
result.

This seam commissions a first membership only. An active membership remains a
conflict. It is not a rotation or recovery API, and it deliberately adds no
such operation to the production membership interface.
