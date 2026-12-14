module Ed25519 = Mirage_crypto_ec.Ed25519

let domain_prefix = "suite-token-v1\x00"
let kid_domain_prefix = "suite-kid-v1\x00"
let text_prefix = "v1."
let kid_bytes = 16
let signature_bytes = 64
let max_lifetime_seconds = 300
let clock_skew_seconds = 30
let max_time = 253402300799
let max_payload_bytes = 1369
let max_envelope_bytes = kid_bytes + max_payload_bytes + signature_bytes
let max_token_chars = 1935

(* ---- trusted keys ---------------------------------------------------- *)

type key_error = Noncanonical_public_key | Small_order_public_key | Invalid_public_key

type trusted_key = { kid : string; encoding : string; key : Ed25519.pub; issuer : string }

let public_key_bytes = 32

let small_order_public_keys =
  [
    "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    "\xec\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f";
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80";
    "\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x05";
    "\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x85";
    "\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\x7a";
    "\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\xfa";
  ]

(* p = 2^255 - 19, 1 and p - 1, as 32-byte little-endian integers. *)
let field_prime = "\xed" ^ String.make 30 '\xff' ^ "\x7f"
let one = "\x01" ^ String.make 31 '\x00'
let p_minus_one = "\xec" ^ String.make 30 '\xff' ^ "\x7f"

let y_of encoding = String.mapi (fun i c -> if i = 31 then Char.chr (Char.code c land 0x7f) else c) encoding

(* [a < b], both 32-byte little-endian. *)
let less a b =
  let rec go i =
    if i < 0 then false
    else
      let x = Char.code a.[i] and y = Char.code b.[i] in
      if x <> y then x < y else go (i - 1)
  in
  go 31

(* y below p, and no sign bit on an x of zero, which is exactly y = 1 or
   y = p - 1. *)
let canonical encoding =
  let y = y_of encoding in
  let sign = Char.code encoding.[31] lsr 7 = 1 in
  less y field_prime && not (sign && (String.equal y one || String.equal y p_minus_one))

let kid_of_public_key public_key =
  String.sub Digestif.SHA256.(to_raw_string (digest_string (kid_domain_prefix ^ public_key))) 0 kid_bytes

let trusted_key ~issuer encoding =
  if String.length encoding <> public_key_bytes then Error Invalid_public_key
  else if not (canonical encoding) then Error Noncanonical_public_key
  else if List.exists (String.equal encoding) small_order_public_keys then Error Small_order_public_key
  else
    match Ed25519.pub_of_octets encoding with
    | Error _ -> Error Invalid_public_key
    | Ok key -> Ok { kid = kid_of_public_key encoding; encoding; key; issuer }

let kid k = k.kid
let issuer k = k.issuer
let public_key k = k.encoding

(* ---- verification ---------------------------------------------------- *)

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

let string_of_denial = function
  | Clock_out_of_range -> "Clock_out_of_range"
  | Token_too_large -> "Token_too_large"
  | Unsupported_version -> "Unsupported_version"
  | Noncanonical_base64url -> "Noncanonical_base64url"
  | Truncated_envelope -> "Truncated_envelope"
  | Unknown_kid -> "Unknown_kid"
  | Bad_signature -> "Bad_signature"
  | Unknown_tag -> "Unknown_tag"
  | Duplicate_tag -> "Duplicate_tag"
  | Out_of_order_tag -> "Out_of_order_tag"
  | Non_minimal_length -> "Non_minimal_length"
  | Claim_length_out_of_bounds -> "Claim_length_out_of_bounds"
  | Truncated_element -> "Truncated_element"
  | Invalid_claim_value -> "Invalid_claim_value"
  | Trailing_bytes -> "Trailing_bytes"
  | Missing_claim -> "Missing_claim"
  | Wrong_issuer -> "Wrong_issuer"
  | Wrong_audience -> "Wrong_audience"
  | Expiry_not_after_issuance -> "Expiry_not_after_issuance"
  | Lifetime_exceeds_maximum -> "Lifetime_exceeds_maximum"
  | Not_before_out_of_range -> "Not_before_out_of_range"
  | Auth_time_after_issuance -> "Auth_time_after_issuance"
  | Issued_in_future -> "Issued_in_future"
  | Not_yet_valid -> "Not_yet_valid"
  | Expired -> "Expired"

let denial_of_tlv : Tlv.error -> denial = function
  | Unknown_tag -> Unknown_tag
  | Duplicate_tag -> Duplicate_tag
  | Out_of_order_tag -> Out_of_order_tag
  | Non_minimal_length -> Non_minimal_length
  | Claim_length_out_of_bounds -> Claim_length_out_of_bounds
  | Truncated_element -> Truncated_element
  | Invalid_claim_value -> Invalid_claim_value
  | Trailing_bytes -> Trailing_bytes
  | Missing_claim -> Missing_claim

type claims = {
  iss : string;
  sub : string;
  aud : string;
  exp : int;
  iat : int;
  nbf : int;
  jti : string;
  scope : string list;
  client_id : string;
  auth_time : int;
  sid : string;
}

let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

(* Canonical unpadded base64url: its alphabet only, a length that is not
   1 mod 4, and zero unused bits in the last character. *)
let base64url_decode body =
  let n = String.length body in
  if n mod 4 = 1 then None
  else
    let buf = Buffer.create (n * 3 / 4) in
    let rec go i acc bits =
      if i = n then if acc = 0 then Some (Buffer.contents buf) else None
      else
        match String.index_opt alphabet body.[i] with
        | None -> None
        | Some v ->
          let acc = (acc lsl 6) lor v and bits = bits + 6 in
          if bits >= 8 then begin
            Buffer.add_char buf (Char.chr ((acc lsr (bits - 8)) land 0xff));
            go (i + 1) (acc land ((1 lsl (bits - 8)) - 1)) (bits - 8)
          end
          else go (i + 1) acc bits
    in
    go 0 0 0

let is_time value = Option.is_some (Tlv.uint_be ~max:max_time value)

(* Tokens of printable bytes separated by single spaces, none empty, in
   strictly ascending byte order. *)
let scope_tokens value = String.split_on_char ' ' value

let valid_scope value =
  let tokens = scope_tokens value in
  let rec ascending = function
    | a :: (b :: _ as rest) -> String.compare a b < 0 && ascending rest
    | _ -> true
  in
  List.for_all (fun t -> t <> "" && Tlv.printable t) tokens && ascending tokens

let claim_table : Tlv.field list =
  let field tag name min_length max_length valid = { Tlv.tag; name; min_length; max_length; valid } in
  let any _ = true in
  [
    field 0x01 "iss" 1 255 Tlv.printable;
    field 0x02 "sub" 1 128 Tlv.printable;
    field 0x03 "aud" 1 255 Tlv.printable;
    field 0x04 "exp" 8 8 is_time;
    field 0x05 "iat" 8 8 is_time;
    field 0x06 "nbf" 8 8 is_time;
    field 0x07 "jti" 16 16 any;
    field 0x08 "scope" 1 512 valid_scope;
    field 0x09 "client_id" 1 128 Tlv.printable;
    field 0x0a "auth_time" 8 8 is_time;
    field 0x0b "sid" 16 16 any;
  ]

(* Every time value passed [is_time], so the fallback is never taken; it is a
   value out of every comparison's way rather than an exception. *)
let time value = Option.value (Tlv.uint_be ~max:max_time value) ~default:max_time

let claims_of_values = function
  | [ iss; sub; aud; exp; iat; nbf; jti; scope; client_id; auth_time; sid ] ->
    Ok
      {
        iss;
        sub;
        aud;
        exp = time exp;
        iat = time iat;
        nbf = time nbf;
        jti;
        scope = scope_tokens scope;
        client_id;
        auth_time = time auth_time;
        sid;
      }
  | _ -> Error Missing_claim

let check_claims ~issuer ~audience ~now c =
  if not (String.equal c.iss issuer) then Error Wrong_issuer
  else if not (String.equal c.aud audience) then Error Wrong_audience
  else if c.exp <= c.iat then Error Expiry_not_after_issuance
  else if c.exp - c.iat > max_lifetime_seconds then Error Lifetime_exceeds_maximum
  else if c.nbf < c.iat || c.nbf >= c.exp then Error Not_before_out_of_range
  else if c.auth_time > c.iat then Error Auth_time_after_issuance
  else if c.iat > now + clock_skew_seconds then Error Issued_in_future
  else if c.nbf > now + clock_skew_seconds then Error Not_yet_valid
  else if now >= c.exp then Error Expired
  else Ok c

let ( let* ) = Result.bind

let verify ~keys ~audience ~now token =
  let p = String.length text_prefix in
  if now < 0 || now > max_time then Error Clock_out_of_range
  else if String.length token > max_token_chars then Error Token_too_large
  else if String.length token < p || not (String.equal (String.sub token 0 p) text_prefix) then
    Error Unsupported_version
  else
    match base64url_decode (String.sub token p (String.length token - p)) with
    | None -> Error Noncanonical_base64url
    | Some envelope -> (
      let n = String.length envelope in
      if n < kid_bytes + signature_bytes then Error Truncated_envelope
      else
        let kid = String.sub envelope 0 kid_bytes in
        let payload = String.sub envelope kid_bytes (n - kid_bytes - signature_bytes) in
        let signature = String.sub envelope (n - signature_bytes) signature_bytes in
        match List.find_opt (fun k -> String.equal k.kid kid) keys with
        | None -> Error Unknown_kid
        | Some k ->
          if not (Ed25519.verify ~key:k.key signature ~msg:(domain_prefix ^ kid ^ payload)) then
            Error Bad_signature
          else
            let* values = Result.map_error denial_of_tlv (Tlv.decode claim_table payload) in
            let* claims = claims_of_values values in
            check_claims ~issuer:k.issuer ~audience ~now claims)
