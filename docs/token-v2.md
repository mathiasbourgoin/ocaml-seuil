# Token v2 — proposed wire format

This is a specification for a second access-token format. No v2 issuer or verifier
is shipped yet. Token v1, its prefix, denials, vectors and interfaces remain
unchanged. The only algorithm this repository can currently use is Ed25519;
algorithm IDs for larger signatures are reserved and refused by the proposed
v2 key-set loader until a separately reviewed provider exists.

## Constants

| Name | Value | Derivation or meaning |
|---|---:|---|
| `DOMAIN_PREFIX_V2` | `73 75 69 74 65 2d 74 6f 6b 65 6e 2d 76 32 00` | ASCII `suite-token-v2` followed by zero, 15 bytes; distinct from v1 |
| `TEXT_PREFIX` | `v2.` | three ASCII characters |
| `SID_BYTES` | 16 | first 16 bytes of the SHA-256 signer identifier in [key-set v2](key-set-v2.md) |
| `MAX_COMPONENTS` | 2 | one or two signatures, fixed by the trusted signer |
| `MAX_SIGNATURE_BYTES` | 16,224 | largest registry entry, reserved SLH-DSA-SHA2-192s |
| `MAX_PAYLOAD_BYTES` | 1,369 | unchanged v1 claim table and TLV encoding |
| `MAX_ENVELOPE_BYTES` | 33,833 | `SID_BYTES + MAX_PAYLOAD_BYTES + MAX_COMPONENTS * MAX_SIGNATURE_BYTES` |
| `MAX_TOKEN_CHARS` | 45,114 | `3 + ceil(4 * MAX_ENVELOPE_BYTES / 3)` with unpadded base64url's exact remainder rule; see [sizes](token-v2-sizes.md) |
| `MAX_TOKEN_CHARS_FOR_SET` | derived at load | `3 + b64len(SID_BYTES + MAX_PAYLOAD_BYTES + max(sum(signature lengths) for each loaded signer))` |
| `MAX_LIFETIME_SECONDS`, `CLOCK_SKEW_SECONDS`, `MAX_TIME` | 300, 30, 253402300799 | unchanged v1 claim rules |

`MAX_ENVELOPE_BYTES` and `MAX_TOKEN_CHARS` are format ceilings that include
reserved algorithms. The verifier **must** enforce the tighter
`MAX_TOKEN_CHARS_FOR_SET` before decoding: a loaded set of only
single-Ed25519 signers gives 1,935 characters; a set containing a dual-Ed25519
signer gives 2,021. This is derived only from the trusted set, never from
token content. An operator cannot infer transport support from either bound.

## Text, envelope and signing input

The text is `TEXT_PREFIX || base64url(envelope)` (RFC 4648 §5, no padding,
canonical unused bits). The envelope has no algorithm, signature length or
component count field:

```text
envelope = sid[16] || payload || signature_1 || [signature_2]
```

The `sid` is looked up in the operator-installed v2 key set. That record fixes
one or two *ordered* components and each component's algorithm, public-key
length and signature length. After lookup, exactly that many fixed-length
signatures are taken from the end of the envelope in component order. The
remaining bytes after the first 16 are the payload. Unknown `sid` is denied
before the payload or any signature is interpreted. An empty or malformed
payload cannot become valid by changing a length: the signed bytes are those
received, and parsing follows verification.

All components sign the *same* exact byte string:

```text
DOMAIN_PREFIX_V2 || sid || payload
```

The verifier never re-encodes decoded claims for signature verification. The
payload uses exactly the eleven mandatory v1 claims, the same tag order,
length encoding, value bounds and time relations described in
[token v1](token-v1.md#claims). The payload claim tagged `0x0b`, also called
`sid` in v1, is a 16-byte session identifier; it is **not** the envelope's
signer identifier.

The v1 and v2 domain prefixes differ. The v2 `sid` commits to the issuer,
component algorithms, public keys, order and count. Consequently, a v1
signature is not a v2 signature, and a signature for a one-component signer
cannot authenticate the same payload under a two-component signer containing
that key. The inverse also fails. Conformance vectors must exercise both
cross-version and one-versus-two-component substitutions. The latter uses
separate trusted files for the single and dual signer: the loader refuses
putting a reused component in both records of one file.

## Canonical encoding

The v1 base64url rules `C1` and `C2` apply with v2's size bound and prefix.
The v1 payload rules `C3`–`C8` apply without change. A second signature
appended to a one-component envelope is not a selectable second component:
the one-component record fixes a single signature suffix, and verification
fails. A very short two-component envelope is truncated at step 13. If bytes
of a missing signature are instead interpreted as payload or the first
signature, the envelope may be long enough to reach verification and fail
with `Bad_signature`. Removing one 64-byte signature from an otherwise valid
dual-Ed25519 token takes this latter path: a valid payload has at least 91
bytes.

## Verification order and denials

A verifier receives a token, a trusted v2 key set, its own audience and
current time. The format-aware loader's result is a tagged choice:
`V1 of Key_set_v1.t | V2 of Key_set_v2.t`. Constructing this verifier
requires the `V2` arm; the `V1` arm returns the typed configuration error
`V2_key_set_required` before any token or clock is examined. It does not
create a verifier with a v1 set and there is no token dispatch for one.
`Key_set_v2.t` is a committed-set handle; an uncommitted
`Key_set_v2.candidate` cannot be passed to this constructor. Stage 2a's
conformance tests use a non-installed internal fixture until stage 2b
implements the durable constructor.
Existing v1-only consumers continue to use unchanged
`Key_set_v1.verify_token`; they do not opt into the new policy settings.
Explicit migration, when configured, uses v1 token text under a loaded
*v2* set as specified below. With a v2 set, the verifier first checks that
its context remains available, then checks clock and loaded-set deadline,
then the three-byte
text prefix without decoding a body. This fixed-size prefix classification
precedes size checks so policy denials are deterministic. It stops at the
first failing step. A context invalidated by a failed durable-state write
returns `Unavailable_state` at preliminary step 0, before any token or
clock check. For a two-component signer
it **always attempts both signature verifications**, even when the first
fails, then combines their results without short-circuiting. It returns one
`Bad_signature` denial for either or both failures. This avoids revealing
which component failed through a different denial or skipped call. It does
not promise identical timing across different signer records or algorithms.
No claim is decoded until every required signature has passed.

| Step | Check or failure | Denial |
|---:|---|---|
| 0 | verifier context was invalidated by a durable-state write failure | `Unavailable_state` |
| 1 | `now` outside `[0, MAX_TIME]` | `Clock_out_of_range` |
| 2 | `now` is at or after the loaded set's `not_after` | `Key_set_expired` |
| 3 | prefix is neither `v1.` nor `v2.` | `Unsupported_version` |
| 4 | prefix is `v1.` and a strict algorithm pair is configured | `Legacy_token_refused` |
| 5 | prefix is `v1.` and migration is off, or `now` has reached its cutoff | `Legacy_token_refused` |
| 6 | eligible `v1.` token fails unchanged v1 verification with keys mapped from single-component Ed25519 signers | `V1_denial` wrapping the exact `Token_v1.denial` |
| 7 | `v2.` text longer than `MAX_TOKEN_CHARS_FOR_SET` | `Token_too_large` |
| 8 | `v2.` body is not canonical unpadded base64url | `Noncanonical_base64url` |
| 9 | decoded envelope has fewer than `SID_BYTES` bytes | `Missing_sid` |
| 10 | `sid` absent from the trusted set | `Unknown_sid` |
| 11 | signer has one component and a strict algorithm pair is configured | `Single_signature_refused` |
| 12 | a two-component signer's ordered algorithm IDs differ from the configured strict pair | `Algorithm_policy_refused` |
| 13 | envelope shorter than `SID_BYTES + sum(signature lengths)` for that signer | `Truncated_signature` |
| 14 | envelope longer than `SID_BYTES + sum(signature lengths) + MAX_PAYLOAD_BYTES` | `Payload_too_large` |
| 15 | one or more required signatures fail over the exact signing input | `Bad_signature` |
| 16 | a payload tag is unknown | `Unknown_tag` |
| 17 | a tag repeats the previous tag | `Duplicate_tag` |
| 18 | a tag is below the previous tag | `Out_of_order_tag` |
| 19 | a two-byte TLV length has zero as its second byte | `Non_minimal_length` |
| 20 | a claim length is outside its table bound or needs a third byte | `Claim_length_out_of_bounds` |
| 21 | a length or value runs beyond the payload | `Truncated_element` |
| 22 | a claim value breaks its own value bound | `Invalid_claim_value` |
| 23 | bytes follow the highest claim tag | `Trailing_bytes` |
| 24 | payload ends without every claim | `Missing_claim` |
| 25 | `iss` differs from the signer's trusted issuer | `Wrong_issuer` |
| 26 | `aud` differs from the verifier audience | `Wrong_audience` |
| 27 | `exp` is not after `iat` | `Expiry_not_after_issuance` |
| 28 | `exp - iat` exceeds 300 seconds | `Lifetime_exceeds_maximum` |
| 29 | `nbf` is before `iat` or not before `exp` | `Not_before_out_of_range` |
| 30 | `auth_time` is after `iat` | `Auth_time_after_issuance` |
| 31 | `iat` exceeds `now + 30` | `Issued_in_future` |
| 32 | `nbf` exceeds `now + 30` | `Not_yet_valid` |
| 33 | `now` is at or after `exp` | `Expired` |

Steps 16–33 are v1's payload and claim checks, renumbered only because the
v2 envelope has different prechecks. Steps 16–24 run element by element:
an earlier element's bad length is returned before a later element's bad tag.
Each numbered failure has a named typed denial; policy steps 4 and 5 share
`Legacy_token_refused`, and step 6 wraps the unchanged v1 denial:

```ocaml
type denial =
  | Clock_out_of_range | Key_set_expired | Token_too_large
  | Unsupported_version | Noncanonical_base64url | Missing_sid
  | Unknown_sid | Truncated_signature | Payload_too_large
  | Bad_signature | Unknown_tag | Duplicate_tag | Out_of_order_tag
  | Non_minimal_length | Claim_length_out_of_bounds | Truncated_element
  | Invalid_claim_value | Trailing_bytes | Missing_claim | Wrong_issuer
  | Wrong_audience | Expiry_not_after_issuance | Lifetime_exceeds_maximum
  | Not_before_out_of_range | Auth_time_after_issuance | Issued_in_future
  | Not_yet_valid | Expired | Legacy_token_refused
  | Single_signature_refused | Algorithm_policy_refused
  | Unavailable_state
  | V1_denial of Token_v1.denial
```

A token never selects its policy. A strict verifier requires an *ordered,
operator-configured pair of algorithm IDs* as well as two signatures. The
normative matrix for today's only implemented pair is:

| Token | Default v2 | Explicit migration | Strict `(Ed25519, Ed25519)` |
|---|---|---|---|
| v1 | `Legacy_token_refused` | accepted only before the configured cutoff and under a mapped single-component Ed25519 key | `Legacy_token_refused` |
| v2, one component | accepted | accepted | `Single_signature_refused` |
| v2, two components | accepted only if both signatures verify | accepted only if both verify | accepted only if both verify **and** the ordered algorithm IDs equal `(Ed25519, Ed25519)`; otherwise `Algorithm_policy_refused` |

Existing v1-only consumers continue to call the unchanged v1 API. The new
verifier's `migration_accept_v1_until : int option` is `None` by default.
A configured cutoff must be an integer in `[0, MAX_TIME]`; an out-of-range
value returns the typed configuration error `Invalid_migration_cutoff` at
verifier construction, after the `V2_key_set_required` check and before any
token is processed. `Some cutoff`
accepts v1 text only while `now < cutoff` and only under a
*single-component* Ed25519 signer in the loaded v2 set. For each such signer,
the verifier recomputes v1's `kid = first16(SHA-256(KID_DOMAIN_PREFIX ||
public_key))`, constructs a v1 trusted key pinned to the same issuer, and
delegates to unchanged `Token_v1.verify`. No dual-component signer is mapped
to a v1 key. An unmapped kid returns the wrapped v1 `Unknown_kid`; at or
after the cutoff the denial is `Legacy_token_refused`. The cutoff must be
chosen after v1 issuance stops and after the last v1 token's maximum
300-second lifetime plus 30-second clock skew. The setting then disables
itself by time and must be removed from configuration. It never loads a v1
key-set file after v2. A strict verifier refuses v1 before any v1 signature
work, regardless of migration configuration.

`strict_required_algorithms : (algorithm_id * algorithm_id) option` is
`None` by default. `Some (first, second)` overrides migration and is
validated when the strict verifier is constructed against the implemented
registry and the loaded set. The base v2 verifier checks
`V2_key_set_required` and `Invalid_migration_cutoff` first. An unsupported
ID is the typed configuration error
`Unsupported_required_algorithms`; a set with no matching two-component
signer is `No_matching_signer`. Both checks follow
`V2_key_set_required` and `Invalid_migration_cutoff`, before any token is
processed. Only `(Ed25519, Ed25519)` can be configured today. A future
`(Ed25519, ML-DSA-65)` policy requires a separately reviewed provider and
production integration; reserving the ID does not make it available.
After `sid` lookup, step 11 refuses a one-component signer and step 12
refuses a two-component signer whose **trusted** ordered IDs differ from
the configured pair, both before signature work. With today's sole loadable
algorithm, step 12 is unreachable from an actual signer file. Its internal,
pure algorithm-pair predicate still needs a negative metadata vector with a
synthetic second algorithm ID and a killed mutant. The test injection point
is that predicate, not a public constructor of a trusted set or signer;
that vector does not claim that a reserved
algorithm is loadable or that an end-to-end wire denial was exercised.
When a second provider is added, a real signed-token vector must replace
that provisional evidence before release. Default and migration
policies accept valid single-component signers; the key-set loader forbids
the same `(algorithm_id, public_key)` pair appearing in a second signer
record. Strict mode
therefore means both the required signature count and the required
algorithm pair, and two Ed25519 signatures make no post-quantum claim.

The public result type must preserve a *structural* proof of two successful
checks, rather than a constructible runtime label:

```ocaml
type two_verified  (* abstract in the public .mli *)
type verifier  (* abstract; created only from a v2 loaded set *)
type strict_verifier  (* abstract; contains a validated algorithm pair *)
type loaded_set = V1 of Key_set_v1.t | V2 of Key_set_v2.t
type config_error =
  | V2_key_set_required | Invalid_migration_cutoff
  | Unsupported_required_algorithms | No_matching_signer
type reload_error =
  | Loader of Key_set_v2.load_error
  | Policy of config_error
type verification =
  | Verified_legacy of Token_v1.claims
  | Verified_one of Token_v1.claims
  | Verified_two of two_verified
val configure : loaded_set -> migration_accept_v1_until:int option ->
  (verifier, config_error) result
val verify : verifier -> audience:string -> now:int -> token:string ->
  (verification, denial) result
val reload : verifier -> (unit, Key_set_v2.load_error) result
val make_strict : verifier ->
  required_algorithms:(algorithm_id * algorithm_id) ->
  (strict_verifier, config_error) result
val reload_strict : strict_verifier -> (unit, reload_error) result
val claims_of_two : two_verified -> Token_v1.claims
val verify_strict : strict_verifier -> audience:string -> now:int ->
  token:string -> (two_verified, denial) result
```

The operator's `strict_required_algorithms = Some pair` calls `make_strict`
after `configure`; `None` uses the ordinary verifier. `strict_verifier` is
abstract and constructible only through `make_strict` after a strict
algorithm pair is validated. `reload_strict` uses the loader's prepare
phase, checks the configured pair against the candidate before commit, and
returns `Policy No_matching_signer` without changing set or state if none
remains. A failed state write returns `Loader (State State_write_failed)`
and invalidates the context as specified above. Only successful verification
of both required signatures
constructs `two_verified`; strict verification additionally requires the
configured algorithm pair. The type `two_verified` attests the signature
**count**, not a particular algorithm pair. A caller requiring a particular
pair must use a strict verifier configured for that pair; a later
algorithm-specific assurance would need a stronger pair-specific witness.
No public constructor or `of_claims` conversion exists. A consumer
requiring two signatures takes
`two_verified`, not the general `verification` or bare claims. Stage 3
([implementation stages](token-v2-sizes.md#implementation-stages)) must
include a compile-fail fixture that tries to pass a single-signature or
legacy result, or fabricate `two_verified`, to such a consumer, alongside
a control case using a real two-signature verification.

The policy-specific denials are `Legacy_token_refused`,
`Single_signature_refused` and `Algorithm_policy_refused`. A migration result
wraps v1's typed denials; the v2 verifier never collapses them into an
apparent v2 success.

A verifier must load a replacement key set before its issuer uses a new
signer with a larger signature total. An old Ed25519-only set can reject
that token at step 7, before `Unknown_sid` could trigger the v1-style
reload-on-unknown behavior. Rotation therefore requires a sequence of
higher generations. Publish generation N with the old signer `current` and
the new signer `next`, using **new keys for every component**. Confirm N and
its digest at every verifier. Publish N+1 with the new signer `current` and
the old one `retiring`; confirm N+1 and its digest at every verifier before
switching issuer signing to the new signer under its N+1 copy. Status does
not gate verification, so both signers can verify during this cutover. A
reload only on `Unknown_sid` is not a substitute. The old single signer may
remain for an explicitly bounded
migration window because it shares no key with the new dual signer. After
issuance under the old signer stops and its last token's 300-second maximum
lifetime plus 30-second skew have elapsed, the operator publishes a
higher-generation N+2 set without that signer. Until then, a default verifier
can still accept its valid single-signature tokens; strict verification
refuses them throughout.
Neither the token nor its size can request a larger accepted bound.

## Implementation boundary

This document adds no provider or implementation. The v2 key-set loader must
reject reserved and unknown algorithm IDs *as a whole* before token
verification is possible. The current online observation transport cannot
carry the anticipated Ed25519 + ML-DSA-65 token. The specified 8,192-byte
version-2 request body can hold its modeled 7,078-byte request once that
provider exists; its server-side token bound comes from the loaded signer
set. The current v1 transport and verifier remain independent and unchanged;
see the [size report](token-v2-sizes.md#transport-conclusion).
