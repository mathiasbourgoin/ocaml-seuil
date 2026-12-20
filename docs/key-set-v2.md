# Key-set v2 — proposed trusted signer file

A verifier's operator installs one unsigned, root-owned file per issuer. Its
signers determine every token-v2 algorithm, key and signature length; a token
only names a signer by `sid`. This is a specification, not a shipped loader.
The existing [v1 file](key-set-v1.md) and its loader remain unchanged.
The format-aware loader is configured with an expected issuer before it
opens the path; a file cannot switch that issuer by changing its `iss` field.

## Authority and persisted state

The v1 file and directory trust rules apply verbatim: no symbolic links,
regular file and root-owned non-writable path, same inode checked and read.
The file is unsigned because its authority is the operator-controlled path.
A v2 loader does not parse or use bytes from a file that fails those checks.
It bounds bytes before parsing and computes SHA-256 over the *exact file
bytes* after validation.

For each issuer, the verifier must durably retain the highest successfully
loaded generation, the 32-byte digest at that generation, **and the format
marker** (`v1` or `v2`). The logical persisted record is
`(issuer, format, generation, raw_sha256_digest)`. On a successful new load,
the new set becomes visible only after the new state is durable; a
restart must restore this state before reading a key set. This repository's
v1 API currently exposes triples through `persisted_entries` and
`restore_persisted`, but provides no on-disk serializer or consumer-owned
state file; the v2 implementation must add a versioned state codec and a
restricted, atomic state-file writer without changing either v1 function.
The production consumer must use that codec and writer, not invent its own
serialization or keep only a memory record. One service process owns one
state path for an issuer and holds an exclusive lock on a stable, service-owned
mode-0600 lock file in the same private directory for its entire lifetime;
another process cannot start with that state path. Reloads within that
process are serialized. Unlike the root-owned **signer
file**, the state file and its parent directory are owned by the verifier's
service account: the service must update them. The file has mode 0600 and
the parent directory mode 0700; all ancestors are root- or service-owned,
contain no symlink and are not writable by group or others. The
writer creates a mode-0600 temporary file in that directory, writes and
fsyncs it, atomically renames it over the previous state, then fsyncs the
directory before publishing the new set in memory. Loading verifies owner,
mode and path before decoding. The `none` row is an explicit, one-time
operator bootstrap record for the configured issuer, never inferred from
an absent file. The
bootstrap operation must refuse to overwrite an existing state file; an
absent or unreadable state file is a startup error even on first run. A
memory-only record cannot establish downgrade protection across a restart.
This guards against an accidental rollback of the signer file alone and
against another unprivileged account replacing the state. It cannot stop
the service account or a privileged administrator from rolling back both
files. Recovery from that event requires an explicit offline procedure;
this format makes no stronger anti-rollback claim.

State failures are separate from key-set denials: missing or unreadable state
is `Unreadable_state`, failed owner, mode or path validation is
`Untrusted_state`, malformed or wrong-issuer state is `Invalid_state`, and a
failed durable write is `State_write_failed`. The first three are checked
before opening the signer file. A write failure occurs only after all file
and policy checks pass; it never publishes the new in-memory set and always
marks the verifier context unavailable, even if rename had not yet run.
All subsequent verification under that context returns
`Unavailable_state` before any token check, until the service is restarted
and reconciles the file with the durable state. The durable state may have
changed if failure occurred after rename; no rollback of the write is
assumed. The operator bootstrap uses the same codec, but creates the `none`
record with `O_CREAT | O_EXCL | O_NOFOLLOW` at mode 0600, fsyncs the file and
directory, and refuses an existing path; it does not rename over an
existing file. The bootstrap process must run as the service account, not
root, so the resulting file has the required owner. The implementation
stage 2b includes that bootstrap operation so initial
provisioning does not require hand-encoded bytes. Negative tests must
inject write failures before and after rename, then check that all further
verification returns `Unavailable_state`; a mutant that omits context
invalidation must be killed.

Loading is split into **prepare** and **commit** under the process-held lock.
Preparation checks the durable state, opens and validates the candidate
signer file, and returns a candidate set plus proposed state without writing
or publishing either. The caller then checks its policy on that candidate.
Only after policy succeeds may commit write the state and publish the set.
A prepared `Key_set_v2.candidate` and a committed `Key_set_v2.t` are distinct
abstract types. Only the durable commit path constructs `t` through the
public API; the production `Token_v2.configure` accepts `t`, never a
candidate. Stage 2a exercises token verification through a non-installed
internal test fixture until stage 2b
implements commit. A compile-fail fixture in 2b rejects a candidate passed
to the production verifier constructor.
A rejected policy leaves both the previous state and set unchanged. This
order also applies on reload; an implementation must not call a committing
loader and validate strict policy afterward. The format-aware reloader
exposes a typed policy failure separately from `load_error` (see
[token v2](token-v2.md#verification-order-and-denials)).

A v2 file following a v1 file must have a *strictly greater* generation. Once
v2 has loaded for an issuer, a v1 file for that issuer is refused with
`Format_downgrade`, regardless of its generation, before the v1 loader is
called. This rule belongs to the format-aware loader and reloader; direct
calls to the unchanged v1 loader are outside it. Returning to v1 requires an
explicit offline operator action to change that issuer's persisted format and
replace the file, with service stopped and old credentials invalidated. The
operator changes only the format marker: the generation floor and digest
remain. The replacement v1 file must have a generation strictly above the
retained v2 generation. Resetting that floor or digest is forbidden. After
this action, the `v1`/`v1` dispatch row applies. No automatic fallback or
version inference from token text is allowed.

The format-aware loader is configured with the issuer and one key-set path.
It checks file and path authority first, then applies this dispatch; `other`
means a malformed or unknown prefix. An absent or unreadable key-set file
returns a typed `open_error` before the loader denial table is entered. The
v2 reader needs the same file/path trust checks and error type as
`Key_set_v1.open_file`, with the larger v2 read bound; calling the unchanged
v1 reader on a v2 file would stop at 690 bytes. For a v1 candidate it
delegates to the unchanged v1 loader, then compares the loaded `iss` with
the configured issuer before committing state. Any v1 loader denial,
including expiry, takes precedence and is wrapped as `V1_key_set_denial`;
only a successfully loaded v1 set with a mismatched issuer returns
`Wrong_issuer`. For v2, the decoded `iss` is checked at step 14 below,
before later fields or records.

| Persisted format for configured issuer | Candidate prefix | Action |
|---|---|---|
| none | v1 | delegate to v1 loader; persist `v1` with its generation and digest |
| none | v2 | load v2; persist `v2` with its generation and digest |
| v1 | v1 | delegate to v1 loader with the v1 generation/digest rules |
| v1 | v2 | load v2 only at a higher generation; equal is `Generation_reused`, lower is `Generation_rollback` |
| v2 | v1 | refuse `Format_downgrade`, whatever the candidate generation |
| v2 | v2 | load v2 with the v2 generation/digest rules |
| any | other | refuse `Unsupported_version` |

The successful format-aware result is tagged `V1 of Key_set_v1.t` or
`V2 of Key_set_v2.t`. Only `V2` can construct a v2 token verifier;
attempting that construction with `V1` is the typed configuration error
`V2_key_set_required`, before a token is processed. Existing v1-only
consumers keep using `Key_set_v1.verify_token` under their own policy.

No v1 file is reloaded to verify a v1 token during the explicit token
migration window: that window uses single-component Ed25519 keys already in
the v2 file. A consumer that continues to call `Key_set_v1.load` or the
current v1 `Reloader` directly is outside this new format-aware guard.

## Production integration decision

The v2 signer file, not raw public keys in a JSON profile, is the sole
authority for v2 token verification. The online production path is
`id_operator/online_operator.ml` → `id_http/runner_online_id.ml` →
`id_store/runner_activation_ledger.ml`; the online ID context calls the
ledger's `configure_verifier_before` and `verify_live_before` directly.
The ledger currently passes `Token_v1.trusted_key list` to
`Token_v1.verify`. Stage 2a implements the client loader and verifier;
stage 2b adds durable state; stage 2c connects that online path to both.
The opt-in
`live-id` operator profile uses `v: 2` with
`token_signer_set_path` and `token_signer_state_path` instead of
`token_public_keys`; it also has nullable
`migration_accept_v1_until` (integer deadline) and
`strict_required_algorithms` (an ordered pair of algorithm names).
Stage 2c requires the strict field to be null; stage 3 permits only the
explicit pair `["ed25519", "ed25519"]`. Both fields are in the closed v2
profile schema, with null meaning off. A v2 profile containing raw token
keys is a configuration error. The existing `v: 1` schema is unchanged.
The ledger
must keep its live database checks after v2 cryptographic verification.
A production-path test must exercise a two-Ed25519 v2 token through the
online observation entry point and the live-state check. Stage 2c also
needs a version-2 online request wire: the existing version-1 request
stays v1-only, while version 2 accepts an 8,192-byte request body and a
token-text bound derived from the loaded signer set. That bound is 2,021
characters for a dual-Ed25519 set and 6,347 for an enabled Ed25519 +
ML-DSA-65 signer. The latter token's modeled 7,078-byte request fits the
v2 body cap; the reserved algorithm remains unimplemented. The online
response body and header limits stay at 4,096 bytes. A standalone
`id_client` loader test is insufficient. The ledger gains distinct tagged
v1-raw-key and v2-signer-set verification contexts; v2 configuration may
only construct the latter. In stage 3, the ledger retains `two_verified`
in a strict verified principal while deriving claims for live database
checks, so a downstream consumer cannot mistake bare claims for the typed
two-signature evidence. The separately exported
`id_http/runner_authority.ml` / `activation_service.ml` entry is not called
by `runner_online_id`; its raw-key API stays explicitly v1-only in stage
2c and must refuse v2 tokens. It would need a separate explicit v2
variant before a consumer could use it for v2.

Stage 2c refuses v2 profile startup with the typed configuration error
`Signer_set_not_transportable` if the committed set's
`MAX_TOKEN_CHARS_FOR_SET + 731` exceeds 8,192 bytes: 731 is the modeled
maximum non-token JSON overhead under the field grammar. The wire decoder
checks the version, body cap, JSON grammar and nonempty printable token
field, then the v2 verifier checks the set-derived token limit. A token
over that limit returns `Token_too_large` and an ordinary online refusal,
not an unknown transport outcome. The sender has no trusted set and applies
only its explicitly configured wire version and whole-body cap.

The runner sender must explicitly configure online request version 2 in
`runner_online_authority.ml`; stage 2c updates its `runner_online_client.ml`
and `runner_online_wire.ml` path to encode it. A version-1 request carries
only `v1.` tokens to a v1 service. A v2 service accepts only version-2
requests; those carry `v2.` tokens, or `v1.` tokens only while its explicit
migration setting permits them. The token prefix never selects the sender's
wire version or the server's verification policy. The wire request value
must retain its configured version through decode, encode and request-digest
calculation; the current request record has no such field, and re-encoding
a version-2 request as version 1 would break the observation binding. The
response schema has no token text and remains version 1 for both request
versions.

Production refresh uses a controlled restart of each online verifier after
a signer-file update, rather than a token-triggered reload. Stage 2c must
emit the loaded issuer, generation and digest as a fixed startup status
event, with no token text, and expose them through a read-only in-process
accessor for its tests. The operator confirms the status event from each
running instance before switching issuance; an unknown `sid` does not
trigger reload on this path.

The existing v1 operator profile and its raw keys remain v1-only. The v2
profile is explicit and off by default; neither its path nor the token can
activate v2 by inference. `Format_downgrade` protects the format-aware
key-set loader, not a deliberate operator profile change back to the
independent v1 raw-key path. Such a profile change is outside that claim
and requires an explicit deployment decision; v2 mode never falls back to
it on load failure. The service-account owner can also point a v2 profile
at a freshly bootstrapped state path, resetting the floor; this is within
the stated service-account compromise limit. An offline return to v1 uses
a typed operator operation run as the service account from the same state
codec to change only the format marker while preserving generation and
digest, not a hand-edited
file. The issuer integration stage adds v2 issuance:
`id_store/runner_host_profile.ml` accepts a separate profile variant with
`token_format: "v2"`, an installed copy of the same signer-set generation,
its own durable state path, and one or two
protected private-key **paths** for the selected `current` signer. No
private seed is embedded in the JSON profile. The issuer must
derive public keys from its private seeds and match the configured `current`
signer's ordered components before issuing; any mismatch refuses startup.
No private seed belongs in the signer file. The browser issue route keeps
the v1 profile as default until the operator explicitly selects v2.

## Algorithm registry

| ID | Algorithm | Public key bytes | Signature bytes | Loader status |
|---|---|---:|---:|---|
| `0x01` | Ed25519 (RFC 8032) | 32 | 64 | implemented by the existing provider |
| `0x02` | ML-DSA-65 (FIPS 204, Table 2) | 1,952 | 3,309 | reserved; refuse entire file |
| `0x03` | SLH-DSA-SHA2-192s (FIPS 205, Table 2) | 48 | 16,224 | reserved; refuse entire file |

The reserved sizes come from [FIPS 204](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf)
and [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf).
Each ID fixes exactly one public-key length and one signature length. An
unknown ID has no derivable length. A reserved or unknown ID returns
`Unsupported_algorithm` for the *whole file*, never a set with that
component silently skipped. The registry does not select a provider or
license one. A future implementation of a reserved ID needs separate review.

## Constants

| Name | Value | Derivation or meaning |
|---|---:|---|
| `KEY_SET_PREFIX` | `73 75 69 74 65 2d 6b 65 79 73 65 74 2d 76 32 00` | ASCII `suite-keyset-v2` and zero; 16 bytes |
| `SID_DOMAIN_PREFIX` | `73 75 69 74 65 2d 73 69 64 2d 76 32 00` | ASCII `suite-sid-v2` and zero; 13 bytes |
| `SID_BYTES` | 16 | SHA-256 prefix length, shared with token v2 |
| `MAX_SIGNERS` | 8 | number of records in one file |
| `MAX_COMPONENTS` | 2 | ordered components in a signer |
| `MAX_PUBLIC_KEY_BYTES` | 1,952 | largest registry key, ML-DSA-65 |
| `MAX_RECORD_BYTES` | 3,924 | `16 sid + 1 count + 2 * (1 algorithm + 1952 key) + 1 status` |
| `MAX_KEYS_FIELD_BYTES` | 31,392 | `8 * MAX_RECORD_BYTES` |
| `MAX_FIELDS_BYTES` | 31,674 | max issuer TLV 258 + generation TLV 10 + deadline TLV 10 + keys TLV `(1 tag + 3 length + 31392)` |
| `MAX_KEY_SET_BYTES` | 31,690 | `16 KEY_SET_PREFIX + MAX_FIELDS_BYTES` |
| `MAX_GENERATION` | 4611686018427387903 | `2^62 - 1`, as v1 |
| `MAX_TIME` | 253402300799 | v1 time bound |

The 3-byte key-list length is necessary for the *eight dual ML-DSA-65*
case: `8 * 3924 = 31392 > 16383`. Eight **single** ML-DSA-65 signers
would fit the old two-byte length, so that distinction matters. Reserved
algorithms remain refused by the current loader, but the format bound does
not need changing when one is later implemented.

## File grammar and canonical encoding

```text
file       = KEY_SET_PREFIX || iss_tlv || generation_tlv || not_after_tlv || signers_tlv
iss_tlv    = 0x01 || canonical_length(1..255) || printable_iss
counter    = 8-byte unsigned big-endian integer
generation_tlv = 0x02 || 0x08 || counter
not_after_tlv  = 0x03 || 0x08 || counter
signers_tlv    = 0x04 || canonical_length(51..31392) || record{1..8}
record     = sid[16] || component_count[1] || component{1..2} || status[1]
component  = algorithm_id[1] || public_key[registry_length(algorithm_id)]
```

All four fields are mandatory, once each, in the order shown. Unknown,
duplicate or reordered top-level tags are refused. `iss` is bytes `0x21` to
`0x7e`, length 1–255. `generation` is 1–`MAX_GENERATION`;
`not_after` is 0–`MAX_TIME`. Signers are in strictly ascending `sid` order.
Exactly one has status `0x01` (`current`), at most one has `0x02` (`next`),
and any remaining may have `0x03` (`retiring`). A verifier accepts tokens
under any of these statuses until `not_after`; status does not select a
signature algorithm.

| Tag | Field | Value bytes | Value bound |
|---|---|---:|---|
| `0x01` | `iss` | 1–255 | printable `0x21`–`0x7e`; equals configured issuer |
| `0x02` | `generation` | 8 | unsigned big-endian, 1–`MAX_GENERATION` |
| `0x03` | `not_after` | 8 | unsigned big-endian, 0–`MAX_TIME` |
| `0x04` | `signers` | 51–31,392 | one to eight complete records |

| Status byte | Meaning | Maximum count |
|---|---|---:|
| `0x01` | current | exactly one |
| `0x02` | next | one |
| `0x03` | retiring | no further restriction |

TLV lengths use unsigned LEB128. Values 0–127 use one byte, 128–16383 use
two, and 16384–31392 use three. The final byte of a two- or three-byte
length must be nonzero; zero would encode the same value with fewer bytes.
A continuation bit on the third byte (which would require a fourth byte) is
refused.
Tags `0x01`–`0x03` use the unchanged v1 one-or-two-byte length reader:
a continuation bit on their second length byte returns
`Claim_length_out_of_bounds` immediately, without reading a third byte,
even if a later byte would be zero or the file ends there. Only `signers`
(`0x04`) uses the new three-byte reader and its non-minimal-length check.
Token payload claims continue to use the unchanged v1 one-or-two-byte TLV rule. This extension must not
change v1 decoding or its denials.

Each record is self-delimiting under the trusted registry: the count fixes
how many components follow, each algorithm ID fixes its key length, and the
next byte is status. There is no length, algorithm, policy or component count
in the **token**. A record with an unsupported algorithm is refused as soon
as its ID is read, without guessing a key length.

The two components may use the same algorithm in production, including two
Ed25519 keys, but their `(algorithm_id, public_key)` byte pairs must differ.
This permits a real two-signature path with today's provider; it does not
make two Ed25519 signatures resistant to quantum attacks. A repeated pair
within one signer is `Duplicate_component`. A pair may appear in **only one
signer record in the entire file**; reuse across records is
`Key_reused_across_signers`. This includes current, next and retiring
records. A rotation from one to two signatures therefore installs new keys
for both components of the new signer before switching issuance, rather than
reusing the old single-signature key. Reversed component order changes `sid`
and the required signature order.

The `sid` stored at the front of a record is recomputed as the first 16 bytes
of:

```text
SHA-256(SID_DOMAIN_PREFIX || iss_length[1] || iss || component_count[1] ||
       component_1 || [component_2])
```

`iss_length` is one unsigned byte because the issuer is at most 255 bytes;
components are exactly the encoded algorithm byte and fixed-size key bytes,
in record order. The status and file generation are not in `sid`: they are
bound by the trusted file and its persisted digest. An incorrect `sid` is
`Sid_mismatch`; the loader does not repair it.

Ed25519 public keys undergo v1's canonical encoding, small-order and curve
checks in that order. Future algorithms need their own key validation before
being marked implemented. The count, algorithms and key lengths are read
only from the trusted file, after file authority and size checks.

## Loading order and denials

The format-aware loader receives the configured issuer, the candidate opened file, issuer's
persisted state and `now`. It stops at the first failure. Within `signers`,
it processes records and components in wire order. A successful load updates
persisted state only after every check passes.

The v2 decoder expects fields `iss`, `generation`, `not_after`, `signers` in
that order. At each field boundary, it examines only the next tag byte:
an unknown tag is step 6, a repeat of the previous tag step 7, a lower tag
step 8, and end of file or a *later known tag* in place of the expected one
step 9 (`Missing_claim`). It never decodes that later field or a signer
record first. For the expected tag, it runs steps 10–13 on length and value.
Immediately after decoding `iss`, it runs step 14, before reading
`generation`. Inside `signers`, it runs R1–R16 in wire order, checking R17
before attempting any ninth record. After that field, any further bytes
are step 15 (`Trailing_bytes`) without decoding another tag. Steps 16–19
follow. This specifies the first denial even when multiple faults coexist.
A v1-prefix file follows the dispatch table above instead.

| Step | Failure | Denial |
|---:|---|---|
| 1 | `now` outside `[0, MAX_TIME]` | `Clock_out_of_range` |
| 2 | file or a directory fails the v1 root-owned, no-symlink, same-inode trust check | `Untrusted_key_set_file` |
| 3 | file exceeds the absolute `MAX_KEY_SET_BYTES` read bound | `Key_set_too_large` |
| 4 | persisted format is v2 but candidate has the v1 prefix | `Format_downgrade` |
| 5 | prefix is neither v1 nor `KEY_SET_PREFIX` | `Unsupported_version` |
| 6 | v2 top-level tag unknown | `Unknown_tag` |
| 7 | top-level tag repeats | `Duplicate_tag` |
| 8 | top-level tag is below previous | `Out_of_order_tag` |
| 9 | end of file or a later known tag appears before the next required field | `Missing_claim` |
| 10 | TLV length uses more bytes than necessary | `Non_minimal_length` |
| 11 | TLV length is outside its field's lower or upper bound, or needs four bytes | `Claim_length_out_of_bounds` |
| 12 | length or value runs beyond file | `Truncated_element` |
| 13 | scalar value breaks issuer, generation or deadline bounds | `Invalid_claim_value` |
| 14 | decoded `iss` differs from the configured issuer | `Wrong_issuer` |

For each v2 signer record, read in wire order, apply these checks. Component
steps R4–R10 run for each component in order. After the record's `sid` and
order checks, R16 compares each component pair, in record order, against
all earlier complete records. A truncated part is refused
when that part is reached; no substring operation may raise.

| Step | Failure | Denial |
|---:|---|---|
| R1 | fewer than 16 bytes remain for signer `sid` | `Truncated_signer_id` |
| R2 | no byte remains for component count | `Truncated_component_count` |
| R3 | count is not 1 or 2 | `Invalid_component_count` |
| R4 | no byte remains for a required algorithm ID | `Truncated_algorithm` |
| R5 | algorithm ID is reserved or unknown | `Unsupported_algorithm` |
| R6 | fewer than the registry's fixed public-key bytes remain | `Truncated_public_key` |
| R7 | Ed25519 public key is noncanonical | `Noncanonical_public_key` |
| R8 | Ed25519 public key is small-order | `Small_order_public_key` |
| R9 | Ed25519 public key does not decode to a curve point | `Invalid_public_key` |
| R10 | this component repeats the first component | `Duplicate_component` |
| R11 | no byte remains for signer status | `Missing_signer_status` |
| R12 | status byte is unknown | `Unknown_signer_status` |
| R13 | recomputed `sid` differs from the record | `Sid_mismatch` |
| R14 | `sid` equals the previous record's `sid` | `Duplicate_signer` |
| R15 | `sid` is below the previous record's `sid` | `Out_of_order_signer` |
| R16 | a component pair occurs in any earlier signer record | `Key_reused_across_signers` |
| R17 | bytes remain inside `signers` after eight records | `Too_many_signers` |

The loader does not parse a ninth record. After the
last record it applies:

| Step | Failure | Denial |
|---:|---|---|
| 15 | bytes follow the signers field | `Trailing_bytes` |
| 16 | not exactly one `current`, or more than one `next` | `Invalid_signer_statuses` |
| 17 | generation below persisted generation | `Generation_rollback` |
| 18 | generation equal with different digest, or v1-to-v2 transition without a generation increase | `Generation_reused` |
| 19 | `now` at or after `not_after` | `Key_set_expired` |

The proposed format-aware loader has a typed denial for each failure. A v1
candidate preserves the unchanged v1 loader's typed denial inside
`V1_key_set_denial`; it does not pretend a v1 parse failed a v2 record check.

```ocaml
type denial =
  | Clock_out_of_range | Untrusted_key_set_file | Key_set_too_large
  | Format_downgrade | Unsupported_version | Unknown_tag
  | Duplicate_tag | Out_of_order_tag | Non_minimal_length
  | Claim_length_out_of_bounds | Truncated_element | Invalid_claim_value
  | Wrong_issuer | Truncated_signer_id | Truncated_component_count
  | Invalid_component_count | Truncated_algorithm | Unsupported_algorithm
  | Truncated_public_key | Noncanonical_public_key | Small_order_public_key
  | Invalid_public_key | Duplicate_component | Missing_signer_status
  | Unknown_signer_status | Sid_mismatch | Duplicate_signer
  | Out_of_order_signer | Key_reused_across_signers | Too_many_signers
  | Trailing_bytes | Missing_claim
  | Invalid_signer_statuses | Generation_rollback | Generation_reused
  | Key_set_expired | V1_key_set_denial of Key_set_v1.denial
```

State and file-opening failures live outside this table, in the loader's
typed outer result:

```ocaml
type state_error =
  | Unreadable_state | Untrusted_state | Invalid_state
  | State_write_failed
type load_error =
  | State of state_error
  | Open of Key_set_v1.open_error
  | Denied of denial
```

A file naming a reserved algorithm is refused as a whole; an earlier
malformed record can of course determine the first denial instead. The
explicit, time-bounded v1-token migration policy is defined in
[token v2](token-v2.md#verification-order-and-denials).
