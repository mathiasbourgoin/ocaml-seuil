# Token v1

The access token the identity service issues and every service verifies
locally. It is a fixed, in-house format: one algorithm
(Ed25519, RFC 8032), one canonical byte encoding of a fixed claim set, and one
named denial for each way a token can fail verification. The verifier fixes
the algorithm; nothing in a token selects it.

This document is the specification; the conformance vectors, the
key-set file and the verifier library build on it
and do not restate it.

## Constants

| Name | Value | Meaning |
|---|---|---|
| `DOMAIN_PREFIX` | `73 75 69 74 65 2d 74 6f 6b 65 6e 2d 76 31 00` | the 15 bytes `suite-token-v1` and a zero byte, first in every signing input |
| `KID_DOMAIN_PREFIX` | `73 75 69 74 65 2d 6b 69 64 2d 76 31 00` | the 13 bytes `suite-kid-v1` and a zero byte, first in every kid derivation |
| `TEXT_PREFIX` | `v1.` | the three characters that open every token's text form |
| `KID_BYTES` | `16` | length of a kid |
| `SIGNATURE_BYTES` | `64` | length of an Ed25519 signature |
| `MAX_LIFETIME_SECONDS` | `300` | the largest admissible `exp - iat` |
| `CLOCK_SKEW_SECONDS` | `30` | how far ahead of the verifier's clock `iat` and `nbf` may be |
| `MAX_TIME` | `253402300799` | the largest admissible time, 9999-12-31T23:59:59Z in seconds since the Unix epoch |
| `MAX_PAYLOAD_BYTES` | `1369` | the largest payload: every claim at its largest length, each with its tag and length bytes |
| `MAX_ENVELOPE_BYTES` | `1449` | `KID_BYTES + MAX_PAYLOAD_BYTES + SIGNATURE_BYTES` |
| `MAX_TOKEN_CHARS` | `1935` | `TEXT_PREFIX` followed by the unpadded base64url encoding of the largest envelope |

Times are whole seconds since the Unix epoch. Every time a verifier handles,
its own clock included, lies in `[0, MAX_TIME]`, so `now + CLOCK_SKEW_SECONDS`
and `exp - iat` cannot overflow a 63-bit integer.

## Wire format

A token's text form is `TEXT_PREFIX` followed by the base64url encoding
(RFC 4648 §5) of the **envelope**, without padding. The envelope is three
consecutive byte strings and nothing else:

```
envelope = kid (KID_BYTES) , payload (the bytes in between) , signature (SIGNATURE_BYTES)
```

The kid and the signature have fixed lengths, so the payload is exactly the
bytes between them; a signature of any other length cannot be expressed.

The **payload** is a sequence of TLV elements, one per claim of the table
below and in its order: a one-byte tag, the value's length, the value. A
length below 128 is one byte holding it; a length from 128 to 16383 is two
bytes, the low seven bits with the high bit set, then the remaining bits
(unsigned LEB128). No claim's largest length needs more.

### Signing input

The signature is Ed25519 over

```
DOMAIN_PREFIX || kid || payload
```

where `kid` and `payload` are the bytes exactly as received in the envelope.
Verifiers never re-encode: the signing input is never rebuilt from decoded
claims, and a payload is parsed only after its signature has verified.

### kid

A key's kid is the first `KID_BYTES` bytes of
`SHA-256(KID_DOMAIN_PREFIX || public_key)`, where `public_key` is the key's
32-byte RFC 8032 encoding. The kid only looks a key up in the verifier's
trusted key set, where each key is pinned to one issuer; a token field never
selects a URL or a filesystem path.

## Canonical encoding

Every token has exactly one byte form. A byte string that departs from it is
refused with the denial named here, even when its signature verifies.

| Rule | Statement | Denial |
|---|---|---|
| `C1` | the token is at most `MAX_TOKEN_CHARS` characters | `Token_too_large` |
| `C2` | the body is canonical base64url: its alphabet only, no padding, a length that is not 1 mod 4, and zero unused bits in its last character | `Noncanonical_base64url` |
| `C3` | every tag is one the claim table lists | `Unknown_tag` |
| `C4` | no tag occurs twice | `Duplicate_tag` |
| `C5` | tags occur in strictly ascending order | `Out_of_order_tag` |
| `C6` | a length uses the fewest bytes that hold it | `Non_minimal_length` |
| `C7` | every length lies within its claim's bounds | `Claim_length_out_of_bounds` |
| `C8` | nothing follows the last claim | `Trailing_bytes` |

Together with the tables, `C1`, `C7` and `C8` bound the total size: a payload
is at most `MAX_PAYLOAD_BYTES`, so an envelope at most `MAX_ENVELOPE_BYTES`.

## Claims

All eleven claims are mandatory. Lengths are in bytes, both bounds included.

| Tag | Claim | Type | Length | Value bound |
|---|---|---|---|---|
| `0x01` | `iss` | printable ASCII | `1..255` | bytes 0x21 to 0x7E; equal to the issuer the kid's key is pinned to |
| `0x02` | `sub` | printable ASCII | `1..128` | bytes 0x21 to 0x7E |
| `0x03` | `aud` | printable ASCII | `1..255` | bytes 0x21 to 0x7E; exactly one audience, equal to the verifier's own |
| `0x04` | `exp` | time | `8..8` | big-endian unsigned, at most `MAX_TIME`; after `iat`, by at most `MAX_LIFETIME_SECONDS`; the token is refused once `now` reaches it |
| `0x05` | `iat` | time | `8..8` | big-endian unsigned, at most `MAX_TIME`; at most `now + CLOCK_SKEW_SECONDS` |
| `0x06` | `nbf` | time | `8..8` | big-endian unsigned, at most `MAX_TIME`; at least `iat` and before `exp`; at most `now + CLOCK_SKEW_SECONDS` |
| `0x07` | `jti` | opaque bytes | `16..16` | any 16 bytes |
| `0x08` | `scope` | scope list | `1..512` | tokens of bytes 0x21 to 0x7E separated by single spaces, none empty, in strictly ascending byte order |
| `0x09` | `client_id` | printable ASCII | `1..128` | bytes 0x21 to 0x7E |
| `0x0a` | `auth_time` | time | `8..8` | big-endian unsigned, at most `MAX_TIME`; at most `iat` |
| `0x0b` | `sid` | opaque bytes | `16..16` | any 16 bytes |

## Verification

A verifier is given the token, its trusted key set (each entry a kid, an
Ed25519 public key and the issuer it is pinned to), its own audience and the
current time `now`. It runs the steps of the table below in order and stops
at the first that fails, returning that step's denial; a token that passes
every step yields its claims. Steps 8 to 15 decode the payload one element
at a time, in payload order: for each element, its tag (steps 8 to 10), its
length (11 to 13), its value (13 and 14) and, for the element with the
largest tag, what follows it (15), so an element's failure is returned
before any later element is read. Step 16 applies once the payload is
consumed.

## Denials

| Step | Failure | Denial |
|---|---|---|
| 1 | `now` lies outside `[0, MAX_TIME]` | `Clock_out_of_range` |
| 2 | the token is longer than `MAX_TOKEN_CHARS` | `Token_too_large` |
| 3 | the token does not start with `TEXT_PREFIX` | `Unsupported_version` |
| 4 | the body is not canonical base64url | `Noncanonical_base64url` |
| 5 | the envelope is shorter than `KID_BYTES + SIGNATURE_BYTES` | `Truncated_envelope` |
| 6 | the kid is in no entry of the trusted key set | `Unknown_kid` |
| 7 | the signature does not verify over the signing input under the kid's key | `Bad_signature` |
| 8 | a tag is not in the claim table | `Unknown_tag` |
| 9 | a tag equals the previous element's | `Duplicate_tag` |
| 10 | a tag is below the previous element's | `Out_of_order_tag` |
| 11 | a two-byte length has a zero second byte | `Non_minimal_length` |
| 12 | a length lies outside its claim's bounds, or would need a third byte | `Claim_length_out_of_bounds` |
| 13 | a length or a value runs past the end of the payload | `Truncated_element` |
| 14 | a value breaks its claim's value bound in the table's own terms | `Invalid_claim_value` |
| 15 | bytes follow the element with the largest tag | `Trailing_bytes` |
| 16 | the payload ends before every claim has occurred | `Missing_claim` |
| 17 | `iss` differs from the issuer the kid's key is pinned to | `Wrong_issuer` |
| 18 | `aud` differs from the verifier's audience | `Wrong_audience` |
| 19 | `exp` is not after `iat` | `Expiry_not_after_issuance` |
| 20 | `exp - iat` exceeds `MAX_LIFETIME_SECONDS` | `Lifetime_exceeds_maximum` |
| 21 | `nbf` is before `iat`, or not before `exp` | `Not_before_out_of_range` |
| 22 | `auth_time` is after `iat` | `Auth_time_after_issuance` |
| 23 | `iat` exceeds `now + CLOCK_SKEW_SECONDS` | `Issued_in_future` |
| 24 | `nbf` exceeds `now + CLOCK_SKEW_SECONDS` | `Not_yet_valid` |
| 25 | `now` is at or after `exp` | `Expired` |

Step 14 covers the parts of a value bound a single value can break on its
own: the byte alphabet, the scope list's syntax and order, and a time above
`MAX_TIME`. The comparisons between claims and against `now` are steps 17
to 25.

The denials are one typed variant, one constant constructor per step:

```ocaml
type denial =
  | Clock_out_of_range
  | Token_too_large
  | Unsupported_version
  | Noncanonical_base64url
  | Truncated_envelope
  | Unknown_kid
  | Bad_signature
  | Unknown_tag
  | Duplicate_tag
  | Out_of_order_tag
  | Non_minimal_length
  | Claim_length_out_of_bounds
  | Truncated_element
  | Invalid_claim_value
  | Trailing_bytes
  | Missing_claim
  | Wrong_issuer
  | Wrong_audience
  | Expiry_not_after_issuance
  | Lifetime_exceeds_maximum
  | Not_before_out_of_range
  | Auth_time_after_issuance
  | Issued_in_future
  | Not_yet_valid
  | Expired
```

## Implementation and tests

`Seuil_id_client.Token_v1` verifies this format.
`test/token_vector_test.ml` executes the 87 checked-in vectors in
`conformance/token-v1-vectors.txt`. The independent vector generator is
`conformance/generate_token_v1_vectors.py`; it requires the pinned Python
cryptography dependency in `conformance/requirements.txt`.
The test also checks the SHA-256 manifest for both format documents and the
checked-in vectors. It does not parse the prose or prove every table entry
matches the implementation.
