# Stateless browser pre-login: design and migration contract

Status: implemented browser boundary. Browser login, enrolment and onboarding
issue sealed contexts. Passkey addition and browser runner issuance check their
authenticated session before any committed write. The legacy anonymous-context
table and quota were removed by schema version 19. Line references in the
inventory below describe the historical starting state, not current code.

## Boundary and authority

The target boundary is the optional browser login, enrolment and onboarding
routes, their `Local_login` in-process equivalents, the passkey-add routes,
and the browser runner-issuance route. An anonymous request includes one
carrying only a browser context cookie and
CSRF value: both can be obtained without proving an identity. A successful
login assertion has a valid signature from an active registered credential. A
valid, live invitation or enrolment grant is authority for registration; an
already authenticated browser session with its CSRF and Origin checks is
authority for passkey addition and runner issuance. A registration operation
is authority only while its server-side binding to a validated invitation
remains live. An arbitrary operation or credential identifier alone is not
authority. Operator-only issuance, non-browser runner actions and private
peer-credential sockets have separate authority
checks; this design does not change them.

The implementable safety property for this boundary is: **a browser request
with none of those authorities makes no durable write**. The brief's shorter
wording, “signature or invitation”, is insufficient: enrolment uses a recovery
grant and passkey addition uses a live session. It must not be copied into a
security rule without these cases and tests. The property says nothing about
CPU use, memory use, or availability under unbounded anonymous requests.

## Baseline write inventory before the sealed login path

The paths below are transactionally reachable before a credential signature.
“Rolled back” means the SQL can execute on a rejected request but does not
survive that request's transaction. The new property must be checked at the
database boundary, including the clock marker, not just against application
rows.

| Request or entry point | Baseline durable write and location | Baseline authority and planned disposition |
| --- | --- | --- |
| `GET /login`, `GET /enrolment`; `Local_login.create_browser_context` | An admitted `Prelogin.create` deletes expired contexts and inserts a new one (`id_store/prelogin.ml:53-74`; `id_store/browser_routes.ml:1048,1081`; `id_store/local_login.ml:156`). At the historical baseline, saturated quotas refused by read-only checks; a racing refusal could acquire the writer lock but rolled back without cleanup. | Anonymous. Seal the context; issuance must eventually avoid a writer too. |
| `GET /onboarding` | `Recovery_clock.preflight_with` commits a clock update, then `Prelogin.create` deletes and inserts (`id_store/browser_routes.ml:566,571`). | Anonymous. Do not advance the durable clock or create a row for a page view. |
| `POST /assertion/begin`; `Local_login.begin_browser_context` | `Webauthn.issue` inserts a challenge (`id_store/webauthn.ml:15`), then `Prelogin.bind_challenge` updates its context (`id_store/local_login.ml:184,187`). | A live cookie and CSRF pair are still anonymous. Issue a sealed challenge, with no row or writer transaction. |
| `Local_login.begin_assertion` | `Webauthn.issue` inserts a challenge (`id_store/local_login.ml:137,144`). | Public in-process entry point without authentication. Include the context-free mode in the sealed challenge design. |
| `POST /onboarding/status` | `Onboarding_core.with_owned` commits `Recovery_clock.observe_with` before and after the lookup (`id_store/onboarding_core.ml:144-175,660`). An unknown operation returns `Unknown`, so the marker can commit without an invitation. | Anonymous cookie and CSRF are insufficient. Make status a read-only clock check and lookup; an unknown operation must cause no write. |
| `POST /onboarding/begin` | The first probe commits a clock update after a live invitation lookup; the second transaction prunes rows, inserts a challenge and operation, and binds the browser row (`id_store/onboarding_core.ml:338-447`). | A rejected invitation rolls back the probe. A validated invitation permits bounded writes. After sealing the browser context, replace `bind_once` with a binding to the verified context digest in the authorized operation row. |
| `POST /onboarding/finish` and `/cancel` | Ceremony, operation and invitation updates, plus clock observation (`id_store/onboarding_core.ml:576-658`). | A matching operation and binding derive from a validated invitation; a registration response must pass WebAuthn verification before credential creation. Failed or unknown requests must roll back. Remove dependence on a durable pre-login row. |
| `POST /enrolment/begin`, `/finish`; `Local_enrolment.begin_`, `finish` | `Recovery_clock.preflight` commits **before** checking the grant (`id_store/enrolment_transaction.ml:154-160,313-319`). A valid grant then permits challenge/context and redemption writes (`:123-151,257-309`); the browser wrapper binds and consumes the pre-login row (`id_store/browser_routes.ml:451,518`). The browser's finish currently consumes that row in a separate transaction after registration. | Invalid grants currently leave a durable clock update. Move the preflight into the transaction after grant validation, or use a read-only preflight and commit the high-water mark with an authorized operation. Bind the verified sealed browser context digest to the grant operation; consume it atomically with registration rather than in a later browser transaction. |
| `POST /session/context`, `/passkeys/add/*` | `Local_passkey_add.with_owned` observes the clock; session authentication touches `sessions.last_seen_at`; successful begin prunes operations and inserts a challenge and operation (`id_store/local_passkey_add.ml:138-190,195-305`). | Invalid sessions roll back. A live session, CSRF and Origin authorize the writes. Scope the attempt bounds to that session. A missing operation on status may commit a clock update, but only after session authentication. |
| `GET /whoami`, `POST /session/logout` | A live session is touched or revoked (`id_store/session.ml:48-86`; `id_store/browser_routes.ml:913-929,1176-1183`). Logout also observes the recovery clock inside its transaction (`id_store/local_session_logout.ml:47-79`). | Invalid sessions cause no durable write because the transaction rolls back or no update is attempted. A live session is the authority for these writes; preserve that check. |
| `POST /runner/issue` | `Runner_issuance.issue_with_deadline` commits a recovery-clock preflight before checking the browser session (`id_store/runner_issuance.ml:81-130`; `id_store/browser_routes.ml:929-955`). | An invalid session can currently leave a clock update. For the browser form, perform a read-only preflight and validate session, CSRF and Origin before the first committed clock observation. Keep the existing runner registry and binding checks. |
| `POST /assertion/finish`; `Local_login.finish_*` | After WebAuthn verification, the credential counter, session, CSRF binding and pre-login consumption commit together (`id_store/local_login.ml:195-300`). | A valid signature authorizes these writes. Replace context consumption with a unique digest insert in the same transaction. The context-free API needs a challenge-scoped digest. |

The public `Webauthn.issue` helper is a storage primitive: an in-process caller
that already owns a `Connection.t` can call it directly. The request property
is about the listed request entry points, not arbitrary calls to a public
storage adapter. The private bootstrap and replacement sockets, non-browser
runner issuance and administrative grant issuance require separate audit of
their own authority boundaries; their writes must not be used as evidence for
this browser property.

## Current disposition of the browser request inventory

| Request group | Authority for any committed write | Executable check |
| --- | --- | --- |
| Login, enrolment and onboarding page views; browser assertion begin; context-free assertion begin | None: issuance is sealed and read only | `test/id_http_loopback.ml`, `id_store/test/sealed_login.ml` |
| Unknown onboarding status, invalid enrolment grant and invalid browser runner session | None: clock preflight is read only and rejected transactions roll back | HTTP refusal and clock checks; runner branch source routing contract in `check_authority_mutations.py` |
| Onboarding begin, finish and cancel | Valid invitation, or a live operation bound to one; three operations per invitation | HTTP registration, other-browser refusal, replay and attempt-bound checks |
| Enrolment begin and finish | Live locally audited grant; one active context per grant; exact browser scope consumed with redemption | HTTP grant, other-browser refusal, replay and expired-scope checks |
| Passkey add and session context | Authenticated session and synchronizer; 20 recent and 256 retained attempts per session | HTTP invalid-session, cancel, saturation and second-session checks |
| Session lookup and logout | Authenticated session | Existing session checks and refused transaction rollback |
| Browser runner issuance | Authenticated session plus fixed runner binding; at most 60 issuances per session in a rolling minute | Read-only preflight and budget-call source contracts, SQLite migration and budget tests, and compiled budget mutants in `check_authority_mutations.py`; full runner profile integration is a separate deployment test |
| Login finish | Registered credential signature | `id_store/test/sealed_login.ml` |

## Exact sealed representation

All integer fields below are unsigned, big-endian. A token is the exact byte
sequence shown, encoded as unpadded canonical base64url for a cookie or form
field. Decoders reject padding, noncanonical encodings, wrong lengths, extra
bytes, unsupported versions and unknown modes. `H` means SHA-256 and `MAC`
means HMAC-SHA256 from established dependencies. `random32` is 32 bytes from
the existing cryptographic entropy source. No plaintext token or key is
stored in SQLite or logged.

| Token | Fields, in byte order | Raw length |
| --- | --- | ---: |
| Context | `version:1 = 0x01`, `key_id:16`, `issued_mono_ns:8`, `handle:32 = random32`, `csrf_hash:32 = H(raw CSRF)`, `tag:32` | 121 |
| Challenge | `version:1 = 0x01`, `key_id:16`, `issued_mono_ns:8`, `mode:1`, `scope_hash:32`, `nonce:32 = random32`, `tag:32` | 122 |

The context's 32-byte handle is inside the authenticated token. For challenge
mode `0x01` (browser), `scope_hash = H(raw context token)`; for mode `0x00`
(legacy in-process assertion), `scope_hash` is 32 zero bytes. Other modes
refuse. The challenge itself is the raw token delivered to WebAuthn; the
browser's `clientDataJSON.challenge` carries its base64url encoding.

For either token, the MAC input is, exactly, its ASCII domain prefix with a
trailing zero byte (`seuil-id/context/v1\0` or
`seuil-id/challenge/v1\0`), followed by `u16be(length(rp_id))`, the exact
RP ID bytes, `u16be(length(origin))`, the exact Origin bytes, one byte
`require_user_verification` (`0x01` here), and all token fields before `tag`.
An RP ID or Origin exceeding 65535 bytes refuses configuration. The two
prefixes prevent cross-type use; the RP, Origin and UV fields bind the
result to one relying-party policy. The 16-byte key ID is drawn randomly on
key creation and identifies one key in the service instance's keyring; it is
not secret. A collision with an active or previous ID refuses rotation.

Opening a context checks a full MAC with a constant-time library comparison,
the exact CSRF digest, the version and the age. Opening a challenge checks its
full MAC, its mode and its scope hash. Use a dummy key and a full comparison
for a syntactically valid token with an unknown key ID; do not make a MAC
prefix or early-equality check. Check the monotonic issue time is not in the
future and age is strictly less than 300 seconds for a context and 60 seconds
for a challenge. A browser challenge must also be no newer than its context's
expiry. The context and challenge are checked again after acquiring the
SQLite writer lock for completion, using a fresh monotonic sample; this
preserves the write-lock expiry decision in `verification/challenge/`.

`Seuil.assertion_ceremony_read` extracts and hashes the challenge from
`clientDataJSON`, then calls the challenge storage adapter. The new adapter
must validate a candidate sealed challenge and return a synthetic challenge
record only when the digest requested by core Seuil matches the digest of
that exact candidate. Core Seuil still checks RP, Origin, user verification,
signature and counter. The adapter's `expiry` value for core is the sampled
wall time plus the smaller remaining monotonic lifetime of the context and
challenge; nonfinite or unrepresentable values refuse. The monotonic check
under the writer lock is authoritative for age, so wall-clock rollback cannot
extend the token. An independent JSON parser must not be treated as
authority: a parser disagreement may refuse, never substitute a different
challenge. Tests must cover duplicate fields and noncanonical base64url. If
the adapter cannot meet this condition, stop before changing the core storage
signature.

## Key, clock and single use

The MAC key is 32 cryptographically random bytes held in service-instance
memory. It is created when that instance starts and is never written to a
file, SQLite, argv or the journal. This corrects the brief's proposed key-file
test: its rule also forbids persisting the MAC key in clear, and no existing
encrypted key store is available at this boundary. A restart invalidates all
outstanding contexts and challenges; a finished login remains durable in
SQLite. This must be reflected in the browser behavior and tested. Failure to
obtain strong entropy refuses startup.

Rotation creates a new active key ID and retains the previous key in memory
for at most 300 monotonic seconds, with each token's own shorter expiry still
enforced. Only one previous key is accepted. A further rotation before the
overlap ends explicitly invalidates the older key's remaining tokens. A
rejected previous key and a forged current key get the same response. Closing
the service makes the keyring inaccessible through its API; OCaml does not
guarantee immediate zeroization of immutable strings. Process termination
invalidates all pending tokens.
Rotation and restart do not reopen a consumed context. On Linux, login startup
first takes nonblocking exclusive flock custody of the existing SQLite inode
and holds it until the SQLite connection closes. A second cooperating instance
refuses before deleting any row. With a stable database path, a process-local
reservation refuses a second start before it opens another descriptor of that
inode, so closing a refused attempt cannot release SQLite's process-wide file
locks. Startup then creates a
fresh keyring, refuses
an active key-ID collision with retained rows, and clears prior-instance
digests in committed batches before returning. A deadline failure can leave
some batches removed but cannot deliver a login instance; a later startup can
continue. Binaries that do not take this custody must be stopped before an
upgrade. Other platforms refuse startup at this boundary. A completed login
removes expired digests in its existing write transaction while keeping live
digests. Cleanup adds no write to anonymous issuance or rejected completion.

Two current-version login instances cannot share one SQLite store while one
is live. An independently started instance with another store has a different
memory key and refuses the first instance's token. No shared plaintext key
file or cross-process key discovery is implied. If multi-instance completion
is required, it needs a separately reviewed design before that deployment.

The current `Clock_rewound` check uses the newest durable pre-login row. Once
anonymous rows disappear, there is no such row. Use the OS monotonic clock
for token age and issue time within this process; restart invalidation means
no token crosses a monotonic-clock epoch. Continue using the durable recovery
clock for grant and invitation transactions after their authority check.
The anonymous onboarding page and status must use read-only validation
instead of advancing that marker. A wall-clock rollback must not extend a
sealed token; the existing durable recovery-clock protections for authorized
recovery operations remain a separate check.

At completion, insert only `H(raw context token)` into a table with a unique
`scope_hash`; for context-free assertions insert `H(raw challenge token)`.
The row also carries the public key ID and token expiry, not a plaintext
secret. The insert
follows read-only sealed-token authentication. It happens inside the same
immediate transaction as core ceremony consumption,
the counter update, session insertion and CSRF binding. Onboarding and
enrolment completion must use the same unique insert in the transaction that
registers the credential or redeems the grant. A uniqueness failure refuses
the whole transaction. Cleanup of expired digest rows is allowed only
within an authorized completion or bounded maintenance, never on an anonymous
request. SQLite's unique constraint resolves concurrent completions across
connections, including two live challenges of one context. A digest row from
an older instance is removed only after exclusive login custody establishes
that no cooperating issuer remains. A clock value from another boot alone is
not safe evidence for deletion. This growth is caused by completed
authenticated operations, never by anonymous starts.

## Contract changes and limits

- A newer browser begin no longer replaces the one outstanding challenge.
  Several challenges from one context may be live until expiry; at most one
  can complete. The context-free API remains single-use per challenge.
- `Local_login.DEPENDENCIES` must supply an injectable monotonic clock in
  addition to its wall clock. `Browser_routes.Make` uses the same dependency;
  tests must drive both clocks independently. The core `seuil` API stays as is.
- Context and challenge tokens from before a process restart refuse. A second
  current-version login instance on the same store refuses startup while the
  first is live.
- `Rate_limited` and `Capacity_exhausted` no longer describe anonymous browser
  context issuance. Schema version 19 removes the legacy quota table and its constructor;
  no browser route uses a durable anonymous context.
- Failed assertions cannot increment a durable per-credential counter without
  violating the no-write property. The login path records invalid signatures
  only after a registered credential lookup, in an in-memory table bounded by
  the registered credentials encountered, not unknown identifiers. Entries are
  pruned during later failures and all counters reset on restart. Earlier
  failures cannot block a valid assertion, but signature verification cost per
  request remains unbounded by the store. A separate ingress admission policy
  remains necessary. Onboarding now
  permits three attempts per invitation. Passkey addition retains 20 recent
  and 256 retained attempts, counted per authenticated session.
- Unknown, expired, malformed, forged and consumed contexts return the same
  externally visible refusal. The MAC check is never skipped for an otherwise
  well-formed token. The code and tests must not promise equal total request
  timing, which the signature and database paths cannot provide.

## Adversary and final checks

Assume an anonymous local client can make repeated browser requests, choose
cookie, CSRF and assertion bytes, restart its own client, and race its own
requests. It cannot read service process memory, forge HMAC or a registered
credential's signature, guess a live invitation or grant, or control the
service clock. Separately test a clock that moves backward and a service
restart; neither may extend a token's usable lifetime.

The executable checks cover: anonymous starts, begins, unknown status, invalid
grants and refused browser requests write no durable row or clock marker; a valid
signature or authority still completes; replay of a consumed scope refuses
even with another live challenge; cross-context challenge reuse refuses;
truncated, extended, wrong-key, wrong-version and altered-field tokens
refuse; previous keys stop working when overlap ends; and a clock change
between request entry and writer-lock acquisition cannot accept an expired
token. Each security guarantee needs a compiling, killed removal mutation.
The model and SQLite trace replay state their assumptions and
scope; they do not certify the whole library or service.

The finite [Quint browser-authority model](../verification/prelogin/authority_replay.qnt)
and [login-adversary model](../verification/prelogin/login_adversaries.qnt)
are checked by `verification/prelogin/check_models.py` and
`verification/prelogin/check_login_adversaries.py` in CI. Their generated
paths replay anonymous issuance, invalid known-credential assertions,
forged browser contexts, valid signatures and replay through the SQLite
login adapter in `id_store/test/prelogin_authority_replay.ml`. Invitation,
grant and session authority are exercised separately by the HTTP and
mutation suites. These finite paths are not a certification of the service
or the core library.
