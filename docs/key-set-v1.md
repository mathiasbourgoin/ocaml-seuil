# Key-set v1

The file a verifier loads its trusted keys from. One
file per issuer: it names the issuer, a generation number, a deadline and the
issuer's Ed25519 public keys, each with a kid and a status.

This document builds on `docs/token-v1.md` and does not restate it: the TLV
encoding, the payload decoder, the kid derivation and the constants
`KID_BYTES`, `KID_DOMAIN_PREFIX` and `MAX_TIME` are token-v1's. The verifier
library implements both documents.

## Authority

The file is not signed: its authority comes from operator installation. An
operator installs the file owned by root and read-only to services, in
directories only root can modify, so that no account but root can write the
file, rename another file over it, or make its path name another file. A
signature would need a root key whose own trust would again rest on the
filesystem.

A verifier checks both the file and its path, and refuses a file that fails
before any of its bytes is decoded (step 2):

- it examines the file without following a symbolic link, opens it only if
  it is a regular file, requires the open descriptor to be the file it
  examined (same device and inode), and takes the file's type, owner and
  mode from that descriptor, the one it then reads the bytes from, so the
  file checked is the file read even if its path is changed in between;
- the file is a regular file owned by uid 0 whose mode grants write to
  neither its group nor others;
- every directory on the file's path, from `/` down to the one holding it,
  examined without following a symbolic link, is a directory owned by uid 0
  whose mode grants write to neither its group nor others.

A file or a path that breaks any of these is refused with
`Untrusted_key_set_file`.

A verifier persists, per issuer, the highest generation it has loaded and
the SHA-256 digest of the file it loaded at that generation. It refuses a
file whose generation is lower than the persisted one (step 22), and a file
whose generation equals the persisted one but whose digest differs from the
persisted digest (step 23). An operator therefore raises the generation on
every change to the file. A file put back in place after a newer one was
loaded carries either a lower generation or the same generation with other
bytes, so it is refused either way and cannot bring back a removed key. A
restart reloads the file it was using: same generation, same digest.

Every file carries a deadline, `not_after`. Loading a file at or after its
deadline is refused (step 24). A verifier that holds a loaded key set
denies every token once `now` reaches the set's `not_after`: token
verification under a key set runs token-v1's step 1, then refuses with
`Key_set_expired` if `now` is at or after `not_after`, then runs token-v1's
steps 2 to 25 with the set's keys, each pinned to the set's `iss`. Its
denials are a typed variant of their own: `Key_set_expired`, which
token-v1's `denial` does not have, or a token-v1 denial carried by `Token`:

```ocaml
type key_set_token_denial =
  | Key_set_expired
  | Token of denial
```

where `denial` is token-v1's variant.

## Constants

| Name | Value | Meaning |
|---|---|---|
| `KEY_SET_PREFIX` | `73 75 69 74 65 2d 6b 65 79 73 65 74 2d 76 31 00` | the 16 bytes `suite-keyset-v1` and a zero byte, first in every key-set file |
| `PUBLIC_KEY_BYTES` | `32` | length of an Ed25519 public key's RFC 8032 encoding |
| `KEY_RECORD_BYTES` | `49` | `KID_BYTES + PUBLIC_KEY_BYTES` and one status byte |
| `MAX_KEYS` | `8` | the most keys one file holds |
| `MAX_GENERATION` | `4611686018427387903` | the largest admissible generation, 2^62 - 1 |
| `MAX_FIELDS_BYTES` | `673` | the largest fields: every field at its largest length, each with its tag and length bytes |
| `MAX_KEY_SET_BYTES` | `689` | `KEY_SET_PREFIX` followed by the largest fields |

## File format

```
file = KEY_SET_PREFIX , fields
```

The fields are a sequence of token-v1 TLV elements, one per field of the
table below and in its order. They are decoded by the token payload's
decoder: token-v1's verification steps 8 to 16, with the field table below
in place of the claim table (steps 5 to 13 here). Token-v1's canonical
encoding rules `C3` to `C8` hold unchanged, with the same denials, so a
key-set file has exactly one byte form. Its size bounds are its own:
`MAX_KEY_SET_BYTES`, checked before anything is decoded (step 3), and the
field lengths of the table.

The value of `keys` is a sequence of records of `KEY_RECORD_BYTES` bytes
each, one per key:

```
record = kid (KID_BYTES) , public_key (PUBLIC_KEY_BYTES) , status (1 byte)
```

`kid` is token-v1's kid of `public_key`. Records occur in strictly ascending
kid order, so no key occurs twice.

## Fields

All four fields are mandatory. Lengths are in bytes, both bounds included.

| Tag | Field | Type | Length | Value bound |
|---|---|---|---|---|
| `0x01` | `iss` | printable ASCII | `1..255` | bytes 0x21 to 0x7E; the issuer every key of the file is pinned to |
| `0x02` | `generation` | counter | `8..8` | big-endian unsigned, from 1 to `MAX_GENERATION`; compared with the generation persisted for `iss` (steps 22 and 23) |
| `0x03` | `not_after` | time | `8..8` | big-endian unsigned, at most `MAX_TIME`; the file is refused, and every token denied, once `now` reaches it |
| `0x04` | `keys` | key list | `49..392` | `KEY_RECORD_BYTES`-byte records, at most `MAX_KEYS` |

## Key statuses

| Byte | Status | Meaning |
|---|---|---|
| `0x01` | `current` | the key the issuer signs new tokens with; exactly one per file |
| `0x02` | `next` | the key a coming rotation makes current, published ahead of it; at most one per file |
| `0x03` | `retiring` | a former current key whose tokens may still be live |

A verifier accepts a token signed under a key of any status.

## Public keys

A public key is its 32-byte RFC 8032 encoding: the little-endian `y`
coordinate in the low 255 bits and the sign of `x` in the top bit. With
`p = 2^255 - 19`, an encoding is **canonical** when its `y` is below `p` and
it does not set the sign bit on an `x` of zero, which is exactly `y = 1` or
`y = p - 1`. A loader refuses, in this order: a noncanonical encoding
(step 16), one of the eight small-order encodings below (step 17), and an
encoding that does not decode to a point of the curve (step 18, RFC 8032
section 5.1.3). The Ed25519 decoder of an established library accepts every
small-order and every noncanonical encoding listed here, so steps 16 and 17
are the loader's own and do not rely on it.

### Small-order encodings

The eight points of order dividing 8, each in its one canonical encoding.

| Encoding | Order |
|---|---|
| `01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00` | 1 |
| `ec ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 7f` | 2 |
| `00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00` | 4 |
| `00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 80` | 4 |
| `26 e8 95 8f c2 b2 27 b0 45 c3 f4 89 f2 ef 98 f0 d5 df ac 05 d3 c6 33 39 b1 38 02 88 6d 53 fc 05` | 8 |
| `26 e8 95 8f c2 b2 27 b0 45 c3 f4 89 f2 ef 98 f0 d5 df ac 05 d3 c6 33 39 b1 38 02 88 6d 53 fc 85` | 8 |
| `c7 17 6a 70 3d 4d d8 4f ba 3c 0b 76 0d 10 67 0f 2a 20 53 fa 2c 39 cc c6 4e c7 fd 77 92 ac 03 7a` | 8 |
| `c7 17 6a 70 3d 4d d8 4f ba 3c 0b 76 0d 10 67 0f 2a 20 53 fa 2c 39 cc c6 4e c7 fd 77 92 ac 03 fa` | 8 |

### Noncanonical encodings

Examples of noncanonical encodings. Step 16 refuses
every noncanonical encoding, not only these.

| Encoding | Reason |
|---|---|
| `ed ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 7f` | `y = p` |
| `ee ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 7f` | `y = p + 1` |
| `ee ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff` | `y = p + 1`, sign bit set |
| `ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 7f` | `y = 2^255 - 1`, the largest |
| `ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff` | `y = 2^255 - 1`, sign bit set |
| `01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 80` | `y = 1`, `x` zero with its sign bit set |
| `ec ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff` | `y = p - 1`, `x` zero with its sign bit set |

## Loading

A loader is given the file as the Authority section opens it (its bytes, its
type, owner and mode, and the type, owner and mode of every directory on its
path), the generation and digest persisted for each issuer, and the current
time `now`. It runs the steps of the table below in order and stops at the
first that fails, returning that step's denial; a file that passes every
step yields its issuer, generation, deadline and keys. When no generation
was persisted for its issuer, or the file's generation is above the
persisted one, the file's generation and digest become the persisted ones;
otherwise they are left as they were. Steps 5 to 13 decode the fields as
token-v1's steps 8 to 16 decode a payload. Steps 15 to 20 apply to each
record in turn, in file order, so a record's failure is returned before any
later record is read. Steps 21 to 24 apply once every record has passed.

No step reads a signature: the file is not signed, and a key is refused on
its encoding alone, whether or not any signature primitive would accept a
signature under it.

## Denials

| Step | Failure | Denial |
|---|---|---|
| 1 | `now` lies outside `[0, MAX_TIME]` | `Clock_out_of_range` |
| 2 | the file is a symbolic link or not a regular file, the file opened is not the file examined, or the file is not owned by uid 0, or its mode grants write to its group or to others; or a directory on its path is a symbolic link or not a directory, is not owned by uid 0, or its mode grants write to its group or to others | `Untrusted_key_set_file` |
| 3 | the file is longer than `MAX_KEY_SET_BYTES` | `Key_set_too_large` |
| 4 | the file does not start with `KEY_SET_PREFIX` | `Unsupported_version` |
| 5 | a tag is not in the field table | `Unknown_tag` |
| 6 | a tag equals the previous element's | `Duplicate_tag` |
| 7 | a tag is below the previous element's | `Out_of_order_tag` |
| 8 | a two-byte length has a zero second byte | `Non_minimal_length` |
| 9 | a length lies outside its field's bounds, or would need a third byte | `Claim_length_out_of_bounds` |
| 10 | a length or a value runs past the end of the file | `Truncated_element` |
| 11 | a value breaks its field's value bound in the table's own terms | `Invalid_claim_value` |
| 12 | bytes follow the element with the largest tag | `Trailing_bytes` |
| 13 | the file ends before every field has occurred | `Missing_claim` |
| 14 | the length of `keys` is not a multiple of `KEY_RECORD_BYTES` | `Malformed_key_record` |
| 15 | a record's status byte is not in the status table | `Unknown_key_status` |
| 16 | a record's public key is not canonical | `Noncanonical_public_key` |
| 17 | a record's public key is one of the eight small-order encodings | `Small_order_public_key` |
| 18 | a record's public key does not decode to a point of the curve | `Invalid_public_key` |
| 19 | a record's kid is not the kid of its public key | `Kid_mismatch` |
| 20 | a record's kid is not above the previous record's | `Out_of_order_key` |
| 21 | the file has no `current` key, more than one, or more than one `next` key | `Invalid_key_statuses` |
| 22 | `generation` is below the generation persisted for `iss` | `Generation_rollback` |
| 23 | `generation` equals the generation persisted for `iss`, and the file's SHA-256 digest differs from the digest persisted with it | `Generation_reused` |
| 24 | `now` is at or after `not_after` | `Key_set_expired` |

Step 11 covers the value bounds a single value can break on its own: the
issuer's alphabet, a generation of 0 or above `MAX_GENERATION`, and a
`not_after` above `MAX_TIME`. The comparisons against the persisted
generation and digest and against `now` are steps 22 to 24. The decoder's denials keep
their token-v1 names.

The denials are one typed variant, one constant constructor per step:

```ocaml
type key_set_denial =
  | Clock_out_of_range
  | Untrusted_key_set_file
  | Key_set_too_large
  | Unsupported_version
  | Unknown_tag
  | Duplicate_tag
  | Out_of_order_tag
  | Non_minimal_length
  | Claim_length_out_of_bounds
  | Truncated_element
  | Invalid_claim_value
  | Trailing_bytes
  | Missing_claim
  | Malformed_key_record
  | Unknown_key_status
  | Noncanonical_public_key
  | Small_order_public_key
  | Invalid_public_key
  | Kid_mismatch
  | Out_of_order_key
  | Invalid_key_statuses
  | Generation_rollback
  | Generation_reused
  | Key_set_expired
```

## Implementation and tests

`Seuil_id_client.Key_set_v1` implements this format. The
`test/key_set_smoke.ml` suite loads a valid set and checks file trust,
expiry, generation rollback and generation reuse. The token vector suite checks
the separate token format. A complete key-set conformance vector suite is not
currently shipped.
