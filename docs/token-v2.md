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
cross-version and one-versus-two-component substitutions.

## Canonical encoding

The v1 base64url rules `C1` and `C2` apply with v2's size bound and prefix.
The v1 payload rules `C3`–`C8` apply without change. A second signature
appended to a one-component envelope is not a selectable second component:
the one-component record fixes a single signature suffix, and verification
fails. A very short two-component envelope is truncated at step 12. If bytes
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
Existing v1-only consumers continue to use unchanged
`Key_set_v1.verify_token`; they do not opt into the new policy settings.
Explicit migration, when configured, uses v1 token text under a loaded
*v2* set as specified below. With a v2 set, the verifier checks clock and
loaded-set deadline first, then the three-byte
text prefix without decoding a body. This fixed-size prefix classification
precedes size checks so policy denials are deterministic. It stops at the
first failing step. For a two-component signer
it **always attempts both signature verifications**, even when the first
fails, then combines their results without short-circuiting. It returns one
`Bad_signature` denial for either or both failures. This avoids revealing
which component failed through a different denial or skipped call. It does
not promise identical timing across different signer records or algorithms.
No claim is decoded until every required signature has passed.

| Step | Check or failure | Denial |
|---:|---|---|
| 1 | `now` outside `[0, MAX_TIME]` | `Clock_out_of_range` |
| 2 | `now` is at or after the loaded set's `not_after` | `Key_set_expired` |
| 3 | prefix is neither `v1.` nor `v2.` | `Unsupported_version` |
| 4 | prefix is `v1.` and strict dual policy is enabled | `Legacy_token_refused` |
| 5 | prefix is `v1.` and migration is off, or `now` has reached its cutoff | `Legacy_token_refused` |
| 6 | eligible `v1.` token fails unchanged v1 verification with keys mapped from single-component Ed25519 signers | `V1_denial` wrapping the exact `Token_v1.denial` |
| 7 | `v2.` text longer than `MAX_TOKEN_CHARS_FOR_SET` | `Token_too_large` |
| 8 | `v2.` body is not canonical unpadded base64url | `Noncanonical_base64url` |
| 9 | decoded envelope has fewer than `SID_BYTES` bytes | `Missing_sid` |
| 10 | `sid` absent from the trusted set | `Unknown_sid` |
| 11 | signer has one component and strict dual policy is enabled | `Single_signature_refused` |
| 12 | envelope shorter than `SID_BYTES + sum(signature lengths)` for that signer | `Truncated_signature` |
| 13 | envelope longer than `SID_BYTES + sum(signature lengths) + MAX_PAYLOAD_BYTES` | `Payload_too_large` |
| 14 | one or more required signatures fail over the exact signing input | `Bad_signature` |
| 15 | a payload tag is unknown | `Unknown_tag` |
| 16 | a tag repeats the previous tag | `Duplicate_tag` |
| 17 | a tag is below the previous tag | `Out_of_order_tag` |
| 18 | a two-byte TLV length has zero as its second byte | `Non_minimal_length` |
| 19 | a claim length is outside its table bound or needs a third byte | `Claim_length_out_of_bounds` |
| 20 | a length or value runs beyond the payload | `Truncated_element` |
| 21 | a claim value breaks its own value bound | `Invalid_claim_value` |
| 22 | bytes follow the highest claim tag | `Trailing_bytes` |
| 23 | payload ends without every claim | `Missing_claim` |
| 24 | `iss` differs from the signer's trusted issuer | `Wrong_issuer` |
| 25 | `aud` differs from the verifier audience | `Wrong_audience` |
| 26 | `exp` is not after `iat` | `Expiry_not_after_issuance` |
| 27 | `exp - iat` exceeds 300 seconds | `Lifetime_exceeds_maximum` |
| 28 | `nbf` is before `iat` or not before `exp` | `Not_before_out_of_range` |
| 29 | `auth_time` is after `iat` | `Auth_time_after_issuance` |
| 30 | `iat` exceeds `now + 30` | `Issued_in_future` |
| 31 | `nbf` exceeds `now + 30` | `Not_yet_valid` |
| 32 | `now` is at or after `exp` | `Expired` |

Steps 15–32 are v1's payload and claim checks, renumbered only because the
v2 envelope has different prechecks. Steps 15–23 run element by element:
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
  | Single_signature_refused | V1_denial of Token_v1.denial
```

A token never selects its policy. The normative operator policy matrix is:

| Token | Default v2 | Explicit migration | Strict dual |
|---|---|---|---|
| v1 | `Legacy_token_refused` | accepted only before the configured cutoff and under a mapped single-component Ed25519 key | `Legacy_token_refused` |
| v2, one component | accepted | accepted | `Single_signature_refused` |
| v2, two components | accepted only if both signatures verify | accepted only if both verify | accepted only if both verify |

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

`strict_dual : bool` is also `false` by default and overrides migration when
true. After `sid` lookup, it refuses a one-component v2 signer with
`Single_signature_refused` at step 11, before signature work. Default and migration
policies accept valid single-component signers, even if a separate
two-component signer contains one of the same keys; only strict policy
enforces two required signatures for every accepted token. A successful
migrated v1 token returns a separate `Verified_legacy` arm; v2 single and
dual signers return `Verified_one` and `Verified_two` respectively. A caller
requiring two signatures can accept only `Verified_two`, never either of the
other arms. No operator
should describe a two-Ed25519 token as providing protection against a
future quantum attacker.

The policy-specific denials are `Legacy_token_refused` and
`Single_signature_refused`. A migration result wraps v1's typed denials;
the v2 verifier never collapses them into an apparent v2 success.

A verifier must load a replacement key set before its issuer uses a new
signer with a larger signature total. An old Ed25519-only set can reject
that token at step 7, before `Unknown_sid` could trigger the v1-style
reload-on-unknown behavior. Rotation therefore requires preloading the
`next` signer and confirming the v2 set is active; a reload only on
`Unknown_sid` is not a substitute. Neither the token nor its size can
request a larger accepted bound.

## Implementation boundary

This document adds no provider or implementation. The v2 key-set loader must
reject reserved and unknown algorithm IDs *as a whole* before token
verification is possible. The online observation transport currently cannot
carry the anticipated Ed25519 + ML-DSA-65 token; see the size report. The
v1 verifier remains independent and unchanged.
