# Command-line reference

This reference is for people installing Seuil from a Git pin and running its
installed commands. It lists every public executable in the repository. The
core `seuil` library has no service process; the `seuil-id` commands belong to
the separately pinned local identity package. Run the commands in a disposable
environment first. The examples below use placeholder paths and identities.

For installation, start with the [repository README](../README.md#pin-from-a-clone).
The commands in this page are available after the corresponding `opam pin add`
has finished. None of the commands takes a token, password, private key or
challenge as a command-line argument.

| Package | Command | Purpose |
| --- | --- | --- |
| `seuil-id` | `seuil-id-admin` | Migrate an identity database, revoke a subject's sessions, or issue a local invitation or recovery grant |
| `seuil-id` | `seuil-id-loopback` | Run an isolated HTTP loopback identity proof edge |
| `seuil-id` | `seuil-runner-register` | Register one runner from a private JSON profile |
| `seuil-id` | `seuil-id-online` | Run the TLS identity edge from a private JSON profile |
| `seuil-id` | `seuil-checkpoint-service` | Provision or run a local checkpoint service |
| `seuil-id` | `seuil-runner-store` | Provision an empty runner store |
| `seuil-id-test-fixtures` | `seuil-id-test-recipient-fixture` | Prepare a recipient grant for a downstream test |
| `seuil` | `seuil-mutation` | Run the mutation harness from a built source tree |

The operator profiles are JSON files passed by path. The loaders require an
existing canonical private file with mode `0600`; keep it in a private directory
and do not put key material in the profile itself. The profile reader imposes a
five-second startup deadline. An invalid profile is refused before a service
reports ready. These commands do not implement a common `--help` option; the
grammars below are the supported interface.

## Initialize a disposable local identity database

```text
seuil-id-admin migrate DATABASE
seuil-id-admin revoke-all DATABASE SUBJECT
seuil-id-admin issue-recovery-grant DATABASE SUBJECT
seuil-id-admin issue-onboarding-invitation DATABASE SUBJECT RP_ID ORIGIN
```

`migrate` creates or upgrades the supported schema and prints the resulting
version; `revoke-all` reports counts. Both exit `1` on refusal or output
failure, reporting the reason or `Output indeterminate` on stderr when it is
available. An unknown command exits `2` with the usage line. The issue
commands print a **one-time plaintext secret to stdout** on success. Direct
that output only to the intended secure recipient: do not capture it in CI,
terminal recording, shared logs or a shell variable. The secret is never a
command-line argument, and neither command can print the same secret again.
Both issue commands exit `1` on refusal or indeterminate delivery. A failed
or partial stdout write can follow a durable issue; onboarding can also report
an indeterminate outcome after its deadline. Exit `1` does not establish
whether the recipient received a usable secret or whether a grant was issued.
Inspect the intended database state through the operator's recovery procedure
before deciding any next action; never retry issuance automatically to repair a
delivery failure.

For an isolated database under a private directory:

```sh
umask 077
install -d -m 700 /home/OPERATOR/id-proof
seuil-id-admin migrate /home/OPERATOR/id-proof/id.sqlite3
```

Replace `OPERATOR` with a local account and use a new path. Successful
`migrate` exits `0`; check its printed schema version before starting the
loopback service. The [loopback proof guide](../id_http/README.md) shows the
next command and the service's fixed journal categories.

## Run the loopback proof edge

```text
seuil-id-loopback DATABASE HTTPS_ISSUER RP_ID 127.0.0.1|::1 PORT [MODE]
```

`MODE` is one of the following exact suffixes; omit it for ordinary login:

| Suffix | Effect |
| --- | --- |
| `--enrolment` | Enable the isolated enrolment profile |
| `--onboarding` | Enable the onboarding profile |
| `--passkey-add SUBJECT` | Enable passkey addition for the configured subject |
| `--owner-bootstrap SUBJECT SOCKET PEER_UID` | Enable a private owner bootstrap socket |
| `--enrolment --owner-bootstrap SUBJECT SOCKET PEER_UID` | Combine enrolment and owner bootstrap |
| `--replacement-socket SUBJECT SOCKET OPERATOR_UID BROWSER_UID` | Enable a private replacement socket |
| `--runner-profile PATH` | Load an existing runner-host profile and serve the runner issuance edge |

The base arguments require an existing supported database, a slash-free HTTPS
issuer origin whose DNS name matches `RP_ID`, a literal loopback address, and a
port written in decimal digits from `1` to `65535`. Suffix order is fixed.
Other combinations refuse startup. The process logs `seuil-id-loopback: ready`
only after all enabled listeners bind. Refusal before readiness exits `2` and
logs `startup-refused`;
an expected failure after readiness exits `2` and logs `stop` instead. SIGINT
or SIGTERM stops a ready proof process. It supplies **no TLS listener**:
isolate the bind and supply the external HTTPS environment yourself. The detailed
[loopback guide](../id_http/README.md) gives the socket requirements and
rollback procedure. `--runner-profile` requires a private JSON object with
exactly `registry`, `signing_key`, `client_secret`, `client_id`, `audience`,
`owner_subject`, and `targets`. Its target list has one or two objects, each
with `alias`, `registration_id`, `runner_id`, and `lifetime_seconds` (`1` to
`300`). The three file fields point to existing private files; the signing key
is a 32-byte Ed25519 seed and the client secret file contains a 43-character
unpadded URL-safe base64 secret. The profile grants no authority by itself:
the referenced registry, key and existing database must agree.

## Register a runner

```text
seuil-runner-register --profile PATH
```

The profile is one JSON object with exactly these fields:

```json
{
  "v": 1,
  "kind": "runner-registration-v1",
  "database": "/home/OPERATOR/id-proof/id.sqlite3",
  "registration_id": "registration_1",
  "issuer": "https://id.proof.example",
  "client_id": "client_1",
  "delegator": "owner_1",
  "runner_id": "runner_1",
  "audience": "runner_1",
  "scopes": ["pty:read", "pty:write"]
}
```

The strings must be nonempty printable ASCII without spaces. `scopes` is a
nonempty, strictly sorted list without duplicates. The profile is at most
32 KiB. Registration prints `seuil-runner-register: registered` and exits `0`;
refusal exits `78`, and an indeterminate outcome or failed status write exits
`75`. Preserve an
indeterminate outcome for reconciliation; do not blindly retry it.

## Run the online identity and checkpoint services

```text
seuil-id-online --profile PATH
seuil-checkpoint-service --profile PATH
seuil-checkpoint-service --provision-store --profile PATH
seuil-runner-store --provision --profile PATH
```

Each profile is a private JSON object with a `v` value of `1` and the exact
field set for its `kind`. Extra fields, missing fields and wrong types are
refused during profile loading. `seuil-id-online` and
`seuil-checkpoint-service --profile` stay running until stopped. Their `ready`
line means startup completed; it does not prove client compatibility or a
production deployment. Provisioning commands exit after creating an empty
store and print `seuil-online-operator: provisioned` on success. Invalid
arguments or profiles exit `78`. A recognized service failure after profile
loading, including an expired startup budget or service-configuration refusal,
exits `75`. A failed `ready` or `provisioned` status write also exits `75`.
Store provisioning exits `78` for a refused operation and `75` for an
uncertain one. A `75` is not a safe instruction to retry automatically.

| Command and `kind` | Required fields besides `v` and `kind` |
| --- | --- |
| `seuil-id-online`, `live-id` | `database`, `issuer`, `listen_address`, `listen_port`, `certificate_chain`, `private_key`, `trusted_runner_ca`, `token_public_keys`, `runner_mappings`, `max_pending_observations` |
| `seuil-checkpoint-service`, `checkpoint-v3` | `database`, `issuer`, `audience`, `runner_id`, `checkpoint_uid`, `service_uid`, `channel_gid`, `socket`, `anchor`, `conversion` |
| `seuil-checkpoint-service --provision-store`, `checkpoint-store-v3` | `database`, `anchor`, `issuer`, `audience`, `runner_id`, `max_lanes`, `conversion` |
| `seuil-runner-store --provision`, `runner-store-v3` | `database`, `anchor`, `issuer`, `audience`, `runner_id`, `max_lanes`, `conversion` |

For `live-id`, `listen_address` is canonical IPv4 text in one of `127.0.0.0/8`,
`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or the shared
`100.64.0.0/10` range. `listen_port` is `1` to `65535`;
`max_pending_observations` is `1` to `16`. The certificate chain, private key
and trusted runner CA fields are paths to PEM files, not inline PEM. Each
`token_public_keys` entry has exactly `issuer` and `public_key`; the latter is
a path to 32 raw bytes. Each `runner_mappings` entry has exactly
`certificate_sha256`, `audience`, `runner_id`, and a nonempty `registrations`
string list of at most 64 entries. The trusted key and mapping lists must be
nonempty and contain at most 16 and 64 entries respectively. The issuer in
each key must match the profile issuer; key IDs must be unique, as must runner
certificate pins. Each PEM file is limited to 64 KiB, and the total profile
and referenced-file read budget is 512 KiB.

For `checkpoint-v3`, the three UID/GID values are nonnegative JSON integers.
`checkpoint_uid` must equal the process effective UID and differ from
`service_uid`. `conversion` is exactly 64 lowercase hexadecimal characters.
For both store-provisioning profiles, `max_lanes` is `1` to `256` and
`conversion` has the same 64-character form. The `anchor` must pass private
location validation before an empty store is created. `database` and `anchor`
are at most 4096 characters each; `issuer` and `audience` at most 2048;
`runner_id` at most 128. These profiles require
preexisting certificates, keys, registry and custody files appropriate to the
chosen service; this repository does not generate or deploy that environment.

## Prepare a downstream recipient test fixture

```text
seuil-id-test-recipient-fixture
```

This command is installed only with `seuil-id-test-fixtures`. It reads one JSON
object from **stdin**, not argv, and prints `ok` after a successful `create`,
`add` or `revoke`. The [recipient fixture reference](../id_store/content_device_test_fixture/README.md)
contains complete JSON examples, required path permissions and the exact
failure codes. It creates test data; it does not grant production runner
authority. Keep this package out of a production installation.

## Run the mutation harness

```text
seuil-mutation --self-check
seuil-mutation --tier per-change|full [--project DIR] [--test-alias ALIAS]
seuil-mutation --tier full [--project DIR] [--test-alias ALIAS] [--minimum-score PERCENT]
seuil-mutation --audit [--project DIR] [--test-alias ALIAS]
```

Run this command from a **built source checkout**, with Dune and `mutaml`
available in its resolved opam switch. It starts nested Dune builds and tests;
invoke the installed binary or the built `_build/default/mutation/check_mutation.exe`
directly, never through `dune exec`. `--self-check` checks the mutation tool on
a throwaway project. `per-change` gates invariant coverage within 600 seconds;
`full` reports the whole library without a time ceiling; `--audit` performs the
manual prerelease coverage and survivor check. A score threshold applies only
to `full`. The [security rules](security-rules.md) state which invariant is
still outstanding and what the mutation gate proves. The command exits `0`
when its selected check passes and `1` on a handled invalid invocation, a
failed check, an unavailable tool, or a failed report write. An unexpected
runtime exception can exit `2`.
