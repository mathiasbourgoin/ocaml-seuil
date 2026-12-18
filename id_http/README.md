# Isolated loopback service profile

This executable is a local proof edge, not an activated production identity
daemon. It provides no TLS, proxy trust, discovery, consumer installation or owner
allowlist. Use an isolated browser integration environment for HTTPS and consumer proof;
do not expose the HTTP port publicly.

## Browser pre-login and authorized limits

Anonymous browser page views and assertion begins seal tokens in memory and do
not write to SQLite. Schema version 19 removes the former shared anonymous
context quota and its durable table. Completion requires a valid registered
credential signature and commits a unique context digest, counter update and session together.
Several challenges may be issued for one browser context, but only one can
complete. Pending tokens are invalid after restart and cannot cross
independent service instances. Invalid assertions for known credentials are
counted in bounded instance memory, which resets on restart. Earlier failures
cannot block a valid assertion; signature verification cost per request remains
unbounded by the store.

On Linux, this login boundary holds exclusive advisory custody of its SQLite
file until the login instance closes. A second current-version instance on
the same file refuses startup before any consumed digest is removed. Stop
older binaries that do not take this custody before upgrading. Startup clears
prior-instance digests in batches after creating a fresh keyring; completed
logins purge expired digests while keeping live replay records. Login startup
refuses on platforms without this custody boundary.

Enrolment and onboarding page views issue sealed contexts without a database
write. Valid grants and invitations authorize registration state. An
onboarding invitation permits at most three attempts; passkey addition is
bounded per authenticated session, and browser runner issuance permits at most
60 credentials per authenticated session in a rolling minute. The service has
no trustworthy external client identity from proxy-forwarded requests. Apply ingress admission before
forwarding, and keep untrusted local clients away from the loopback surface.
These bounds do not limit anonymous request-processing cost. Exposure beyond
this isolated profile is unsupported. See the [security policy](../SECURITY.md).

Supported positional grammar:

```text
seuil-id-loopback DATABASE HTTPS_ISSUER RP_ID 127.0.0.1|::1 PORT [MODE]
```

`MODE` is omitted for ordinary login, or is one of these exact suffixes:

| Suffix | Profile |
| --- | --- |
| `--enrolment` | Isolated enrolment |
| `--onboarding` | Onboarding |
| `--passkey-add SUBJECT` | Add a passkey for the configured subject |
| `--owner-bootstrap SUBJECT SOCKET PEER_UID` | Private owner bootstrap socket |
| `--enrolment --owner-bootstrap SUBJECT SOCKET PEER_UID` | Enrolment with owner bootstrap |
| `--replacement-socket SUBJECT SOCKET OPERATOR_UID BROWSER_UID` | Private replacement socket |
| `--runner-profile PATH` | Runner issuance using an existing private profile |

Only the shown order and combinations are accepted. The
[command-line reference](../docs/cli.md#run-the-loopback-proof-edge) gives the
runner profile's exact fields and identifies the separately installed operator
commands. The issuer, RP and bind constraints below apply to every mode.

The issuer must be a slash-free HTTPS origin (for example
`https://id.proof.example`, not `https://id.proof.example/`), with no path, query,
fragment or explicit port; its DNS name must match RP_ID. It is not normalized:
browser Origin comparisons remain exact. Only literal IPv4
or IPv6 loopback binds are accepted. PORT is decimal digits denoting 1–65535.
The database must already
have the supported schema; opt-in enrolment also requires the existing private
database-location gate. The executable applies umask 077; it does not migrate
or issue recovery grants during startup. Unknown flags and unsafe configuration
refuse startup. Exact Host/Origin, cookie and CSRF guards remain active.

The optional bootstrap suffix is disabled by default and follows `--enrolment`
if both options are used; repeated/reordered/partial options refuse. SUBJECT is
the bounded trusted operator-selected owner identifier, never browser input or
a grant. PEER_UID is decimal digits, 0–4294967295 (leading zeroes accepted).
SOCKET is a new canonical absolute path in an existing service-owned 0700
directory under non-writable root/service-owned ancestors. The resulting socket
is 0600; only the configured connected kernel peer UID can request approval.
The private profile uses the configured Unix peer UID for approval. This option
does not create directories, migrate, enable TLS, install consumer routes or grant
authority to Bearer headers. The consumer must independently require its
cookie-only legacy browser approval, exact Host/Origin and single-use CSRF.

Both listeners run in one Domain/switch with the same preexisting private
database and fixed RP/origin. `ready` follows both successful binds. Any bind
failure unwinds both listeners and removes only the newly-created socket;
no surviving partial listener or ready record is accepted. Graceful SIGINT
or SIGTERM stops both. On restart the lost plaintext pending custody is
invalidated upstream; unknown commit gives no reply and no automatic retry.
Any credential history permanently seals first-owner bootstrap. Restart with
the explicit bootstrap option then refuses; remove that option to continue
ordinary login, preserving the database and closure facts. This is not a
recovery bypass. Client compatibility requires a separate integration test
with the intended authenticator.

An operator's isolated proof, with fake values and a new directory only:

```sh
umask 077
install -d -m 700 /home/OPERATOR/id-proof
seuil-id-admin migrate /home/OPERATOR/id-proof/id.sqlite3
seuil-id-loopback /home/OPERATOR/id-proof/id.sqlite3 \
  https://id.proof.example id.proof.example 127.0.0.1 8787 --enrolment
```

Replace the fake operator path; do not point these commands at an existing owner
database. Recovery grants go only through the admin issuance flow and bounded
same-origin POST, never argv. Admin stdout containing a grant must not enter
terminal capture, CI logs, a journal or shared shell history. Subject identifiers
are admin arguments, not grants. The subject allowlist belongs to the consumer.

## Journal contract

Every record is one fixed line prefixed `seuil-id-loopback: `. Categories:

- `startup-refused`: invalid arguments/config/schema or exception before binding;
  exit 2, and no `ready` record.
- `ready`: emitted only after all enabled listeners actually bind.
- `stop`: one record when an opened, ready instance unwinds normally or through
  a handled exception, including SIGINT/SIGTERM; database closure is attempted.
- `session-issuance-attempted`, `session-issuance-failed`, `audit-outcome`: bounded
  callback categories; no callback text is printed.

No RP/origin, bind address/port, path, subject, raw exception, request body, grant,
cookie, CSRF, credential or challenge is logged. Abrupt SIGKILL
does not guarantee a final `stop`; this is not a supervisor or crash-durability
journal. Refusal exits 2; an isolated terminal interrupt after readiness exits 0.
The durable database audit/redemption records retain their existing semantics.
Fatal and unexpected exceptions, including cancellation and mixed failures,
propagate after protected cleanup rather than becoming ordinary denials.

## Restart and rollback proof

Stop only the owned proof process, retain its database, and restart with the same
validated arguments. Check replay denial after redemption, discoverable login,
revocation denying `whoami`, and storage failures refusing without session
creation using a disposable test instance. For rollback return to
the prior executable with the same supported database; preserve redemption and
revocation facts, and do not attempt a destructive schema downgrade. This
profile does not prove a live service rollout or production TLS configuration.
