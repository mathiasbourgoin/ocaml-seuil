# Approved recipient lookup

This `seuil-id` library lets the current runner-lane owner discover a complete,
bounded set of approved Read devices and recheck each exact public key before
sealing. It joins live, opaque Seuil authority to unrevoked local grants. It
does not approve a device, expose the grant mutation store, encrypt data or
establish an E2EE channel.

The installed library is `seuil-id.content-device-recipient`, with the public
module `Seuil_content_device_recipient.Recipient`. The companion installed
libraries `seuil-id.content-device` and `seuil-id.content-device-online` expose
the binding and opaque online-authority types. The mutable grant store is
shipped only in the `seuil-id-test-fixtures` package for tests. Pin the source
checkout when using these libraries.

## Use at a runner-local sealing boundary

For output to every currently approved Read device, the caller retains the
existing `context` and `authority` from its runner lane and supplies the local
private grant-store path. No subject, resource or device list comes from PTY
output or caller-provided comparison data:

```ocaml
let* handles = Recipient.inventory_before ~now ~deadline ~path
    ~capacity:16 ~context ~authority in
(* Recheck every handle with recipient_before just before sealing. Publish
   nothing if any check or seal fails; Seuil does not perform that commit. *)
```

`inventory_before` takes one consistent SQLite `SELECT` snapshot, observes up
to `capacity + 1` potentially relevant rows, and refuses the *whole* result on
overflow, duplicate devices or malformed/ambiguous relevant rows. Its capacity
must be 1–256. A healthy, fresh authority with no matching grant returns `[]`;
unavailable or stale authority never becomes an empty success. A device approved
after the snapshot is eligible only for a later inventory. The result is not a
durable authorization: each returned handle retains its original deadline and
requires `recipient_before` immediately before use. A later revocation or key
change makes that exact recheck fail. Seuil cannot retract a key returned before
a revocation and does not make the ID check, SQLite snapshot, sealing and
publication one atomic transaction. The consumer must withhold its entire
fan-out if any recipient fails; the API does not promise that any particular
consumer can publish 256 recipients.

For a *known* grant ID, the exact lookup remains available. The caller already
holds its independently approved `Grant.binding`. The private grant file has
been provisioned by the operator. `id` is the exact
approval/grant ID; it is not a device name or a lookup by title.

```ocaml
let* handle = Recipient.bind_before ~now ~deadline ~path ~id
    ~context ~authority ~binding in
let* approved = Recipient.recipient_before ~now ~deadline handle in
let key = Recipient.public_key approved in
(* Validate key for the approved suite, then seal for this device only. *)
```

`bind_before` refuses unless both online authority and the exact current grant
pass. The handle retains the original monotonic deadline and authority epoch.
`recipient_before` checks the authority, reads the exact row and committed key,
then checks the authority again, all within that original deadline. A caller
must repeat it immediately before **each** sealing operation; a previous
recipient value is only a snapshot and cannot retract a key already returned
after a later revocation. Unavailable authority or storage refuses rather than
falling back to an old observation.

The lookup checks subject, device, runner, resource, incarnation, suite,
commitment, scopes and generation, as well as grant consumption and both
revocation flags. A recipient is intrinsically a content-read target: the
exact binding must include `Read`. `Input` and `Restore` remain independent
permissions and neither one alone implies read access; `Read + Input` remains
valid. Every refusal has the same typed `Refused` result. The selected crypto
adapter must still validate the returned public-key bytes for the approved
suite. Distribution to an independently authenticated client, runner/client
pairing, replay protection and operational E2EE are outside this API.

## Verification

The package builds with `dune build @install` and is checked by the repository
CI. The public API requires a fresh authority check immediately before each
use. Applications must test their own all-or-nothing sealing and publication
boundary before deployment.
