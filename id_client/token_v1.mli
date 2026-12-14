(** Token v1 verification, as [docs/token-v1.md] specifies it.

    A token is verified against a list of trusted keys, each pinned to one
    issuer, the verifier's own audience and the current time. The steps run in
    the document's order and the first that fails is the answer, as one
    constructor of {!denial}. Nothing here raises. The kid in a token only
    looks a key up in the list it is given: no token field names a file, a
    path or a URL, and nothing here opens one. *)

(** {1 Constants} *)

val domain_prefix : string
(** [DOMAIN_PREFIX]: the 15 bytes [suite-token-v1] and a zero byte, first in
    every signing input. *)

val kid_domain_prefix : string
(** [KID_DOMAIN_PREFIX]: the 13 bytes [suite-kid-v1] and a zero byte, first
    in every kid derivation. *)

val text_prefix : string
(** [TEXT_PREFIX]: [v1.], the three characters opening every token. *)

val kid_bytes : int
(** [KID_BYTES]: 16. *)

val signature_bytes : int
(** [SIGNATURE_BYTES]: 64. *)

val max_lifetime_seconds : int
(** [MAX_LIFETIME_SECONDS]: 300, the largest admissible [exp - iat]. *)

val clock_skew_seconds : int
(** [CLOCK_SKEW_SECONDS]: 30. *)

val max_time : int
(** [MAX_TIME]: 253402300799, 9999-12-31T23:59:59Z. *)

val max_payload_bytes : int
(** [MAX_PAYLOAD_BYTES]: 1369, every claim at its largest length with its tag
    and length bytes. Not a step of its own: a token of at most
    [MAX_TOKEN_CHARS] characters decodes to an envelope of at most
    [MAX_ENVELOPE_BYTES] bytes, whose payload is at most this long. *)

val max_envelope_bytes : int
(** [MAX_ENVELOPE_BYTES]: 1449, [KID_BYTES + MAX_PAYLOAD_BYTES +
    SIGNATURE_BYTES]. *)

val max_token_chars : int
(** [MAX_TOKEN_CHARS]: 1935. *)

val claim_table : Tlv.field list
(** The document's claim table, in tag order: each claim's tag, name, length
    bounds and value bound, as {!verify} hands it to {!Tlv.decode}. *)

(** {1 Trusted keys} *)

(** Why a public key is refused, in the order [docs/key-set-v1.md]'s steps 16
    to 18 refuse it. *)
type key_error =
  | Noncanonical_public_key
      (** its [y] is not below [p = 2{^255} - 19], or it sets the sign bit on
          an [x] of zero *)
  | Small_order_public_key  (** it is one of the eight small-order encodings *)
  | Invalid_public_key
      (** it is not 32 bytes long or does not decode to a point of the
          curve *)

type trusted_key
(** An Ed25519 public key that passed {!trusted_key}'s checks, with its kid
    and the issuer it is pinned to. Abstract: the only way to make one is
    {!trusted_key}, so a key that was never validated cannot be handed to
    {!verify}. *)

val small_order_public_keys : string list
(** The eight small-order encodings of [docs/key-set-v1.md], refused by
    {!trusted_key} on their bytes alone. *)

val kid_of_public_key : string -> string
(** [kid_of_public_key public_key] is the first [KID_BYTES] bytes of
    [SHA-256(KID_DOMAIN_PREFIX || public_key)]. *)

val trusted_key : issuer:string -> string -> (trusted_key, key_error) result
(** [trusted_key ~issuer public_key] validates the 32-byte RFC 8032 encoding
    [public_key] — canonicality first, then the small-order list, then the
    curve decoding of [mirage-crypto-ec] — and pins it to [issuer]. The first
    two checks are this function's own and run before the decoder is
    consulted: the decoder accepts every small-order encoding. No signature
    is read: a key is refused on its encoding alone. *)

val kid : trusted_key -> string
(** The key's kid, {!kid_of_public_key} of its encoding. *)

val issuer : trusted_key -> string
(** The issuer the key is pinned to. *)

val public_key : trusted_key -> string
(** The key's 32-byte encoding. *)

(** {1 Verification} *)

(** One constructor per step of the document's denial table, in step order. *)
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

val string_of_denial : denial -> string
(** The constructor's name, as the document writes it. *)

val denial_of_tlv : Tlv.error -> denial
(** The token denial a decoder failure is: the constructor of the same name. *)

type claims = {
  iss : string;
  sub : string;
  aud : string;
  exp : int;
  iat : int;
  nbf : int;
  jti : string;
  scope : string list;  (** the scope list's tokens, in their ascending order *)
  client_id : string;
  auth_time : int;
  sid : string;
}
(** A verified token's claims. *)

val verify :
  keys:trusted_key list -> audience:string -> now:int -> string -> (claims, denial) result
(** [verify ~keys ~audience ~now token] runs the document's steps 1 to 25 in
    order. The signing input is [DOMAIN_PREFIX || kid || payload] with the
    kid and payload exactly as received, and the payload is decoded only once
    its signature has verified under the key whose kid the token carries; the
    token's [iss] must then be that key's issuer. *)
