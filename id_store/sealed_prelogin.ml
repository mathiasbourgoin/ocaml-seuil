type denial = Invalid_input | Entropy_unavailable | Refused

type key = { id : string; secret : string }
type retiring = { key : key; retired_at : int64 }
type keyring = { active : key; previous : retiring option }

type context = {
  scope_hash : string;
  issued_at : int64;
  key_id : string;
  issuer_fingerprint : string;
  relying_party : Seuil.relying_party;
}

let context_hash context = context.scope_hash
let context_key_id context = context.key_id
let active_key_id ring = ring.active.id

let context_age = 300_000_000_000L
let challenge_age = 60_000_000_000L
let context_length = 121
let challenge_length = 122
let context_expires_ns context = Int64.add context.issued_at context_age
let zero32 = String.make 32 '\000'
let dummy_key = zero32

let draw fresh length =
  try
    match fresh length with
    | Ok value when String.length value = length -> Ok value
    | _ -> Error Entropy_unavailable
  with
  | (Sys.Break | Out_of_memory) as fatal -> raise fatal
  | _ -> Error Entropy_unavailable

let make_key fresh =
  let ( let* ) = Result.bind in
  let* secret = draw fresh 32 in
  let* id = draw fresh 16 in
  Ok { id; secret }

let create_keyring ~fresh =
  Result.map (fun active -> { active; previous = None }) (make_key fresh)

let rotate ring ~now_ns ~fresh =
  let ( let* ) = Result.bind in
  let* active = make_key fresh in
  if active.id = ring.active.id
     || Option.fold ~none:false ~some:(fun prior -> prior.key.id = active.id)
          ring.previous
  then Error Entropy_unavailable
  else Ok { active; previous = Some { key = ring.active; retired_at = now_ns } }

let live ~now_ns issued_at age =
  Int64.unsigned_compare now_ns issued_at >= 0
  && Int64.unsigned_compare (Int64.sub now_ns issued_at) age < 0

let key_for ring ~now_ns id =
  if id = ring.active.id then (ring.active.secret, true)
  else
    match ring.previous with
    | Some prior when id = prior.key.id
                      && live ~now_ns prior.retired_at context_age ->
      (prior.key.secret, true)
    | _ -> (dummy_key, false)

let policy_valid (policy : Seuil.relying_party) =
  policy.rp_id <> "" && policy.origin <> ""
  && String.length policy.rp_id <= 65_535
  && String.length policy.origin <= 65_535

let policy_same (a : Seuil.relying_party) (b : Seuil.relying_party) =
  a.rp_id = b.rp_id && a.origin = b.origin
  && a.require_user_verification = b.require_user_verification

let u16 value =
  String.init 2 (function
    | 0 -> Char.chr ((value lsr 8) land 255)
    | _ -> Char.chr (value land 255))

let u64 value =
  let bytes = Bytes.create 8 in
  Bytes.set_int64_be bytes 0 value;
  Bytes.unsafe_to_string bytes

let mac_input ~domain ~policy payload =
  String.concat ""
    [ domain;
      u16 (String.length policy.Seuil.rp_id); policy.rp_id;
      u16 (String.length policy.origin); policy.origin;
      String.make 1
        (if policy.require_user_verification then '\001' else '\000');
      payload ]

let tag ~key ~domain ~policy payload =
  Digestif.SHA256.hmac_string ~key (mac_input ~domain ~policy payload)

let mac_equal expected actual =
  match Digestif.SHA256.of_raw_string_opt actual with
  | None -> false
  | Some supplied -> Digestif.SHA256.equal expected supplied

let hash value = Digestif.SHA256.(to_raw_string (digest_string value))

let digest_equal a b =
  match Digestif.SHA256.of_raw_string_opt a,
        Digestif.SHA256.of_raw_string_opt b with
  | Some a, Some b -> Digestif.SHA256.equal a b
  | _ -> false

let context_owned ring ~now_ns context =
  let secret, known = key_for ring ~now_ns context.key_id in
  known && digest_equal context.issuer_fingerprint (hash secret)

let context_domain = "seuil-id/context/v1\000"
let challenge_domain = "seuil-id/challenge/v1\000"
let b64 value = Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet value

let unb64_cookie value =
  if String.length value <> 162
     || not (String.for_all
       (function 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '_' -> true
               | _ -> false) value)
  then None
  else
    match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet value with
    | Ok raw when String.length raw = context_length && b64 raw = value -> Some raw
    | _ -> None

let challenge_from_client_data json =
  try
    match Yojson.Safe.from_string json with
    | `Assoc fields ->
      let once name =
        match List.filter_map
                (fun (key, value) -> if key = name then Some value else None)
                fields with
        | [ `String value ] -> Some value
        | _ -> None in
      (match once "type", once "challenge", once "origin" with
      | Some "webauthn.get", Some encoded, Some _
        when String.length encoded = 163 ->
        (match Base64.decode ~pad:false
                 ~alphabet:Base64.uri_safe_alphabet encoded with
        | Ok raw when String.length raw = challenge_length
                      && b64 raw = encoded -> Some raw
        | _ -> None)
      | _ -> None)
    | _ -> None
  with _ -> None

let seal_context ring ~now_ns ~fresh ~relying_party ~csrf =
  if not (policy_valid relying_party) || String.length csrf < 32 then
    Error Invalid_input
  else
    match draw fresh 32 with
    | Error error -> Error error
    | Ok handle when handle = csrf -> Error Entropy_unavailable
    | Ok handle ->
      let payload = String.concat ""
        [ "\001"; ring.active.id; u64 now_ns; handle; hash csrf ] in
      let mac = tag ~key:ring.active.secret ~domain:context_domain
          ~policy:relying_party payload in
      Ok (b64 (payload ^ Digestif.SHA256.to_raw_string mac))

let open_context ring ~now_ns ~relying_party ~csrf cookie =
  match unb64_cookie cookie with
  | None -> Error Refused
  | Some raw ->
    let payload = String.sub raw 0 (context_length - 32) in
    let supplied_tag = String.sub raw (context_length - 32) 32 in
    let id = String.sub raw 1 16 in
    let key, known = key_for ring ~now_ns id in
    let expected = tag ~key ~domain:context_domain ~policy:relying_party payload in
    let matched = mac_equal expected supplied_tag in
    let issued_at = String.get_int64_be raw 17 in
    let stored_csrf = String.sub raw 57 32 in
    if not (policy_valid relying_party) || not known || not matched
       || raw.[0] <> '\001' || String.length csrf < 32
       || not (digest_equal stored_csrf (hash csrf))
       || not (live ~now_ns issued_at context_age)
    then Error Refused
    else Ok { scope_hash = hash raw; issued_at; key_id = id;
              issuer_fingerprint = hash key; relying_party }

let seal_challenge ring ~now_ns ~fresh ~relying_party ~context =
  if not (policy_valid relying_party)
     || Option.fold ~none:false ~some:(fun c ->
          not (policy_same c.relying_party relying_party)
          || not (context_owned ring ~now_ns c)
          || not (live ~now_ns c.issued_at context_age)) context
  then Error Invalid_input
  else
    match draw fresh 32 with
    | Error error -> Error error
    | Ok nonce ->
      let mode, scope_hash = match context with
        | None -> ("\000", zero32)
        | Some c -> ("\001", c.scope_hash) in
      let payload = String.concat ""
        [ "\001"; ring.active.id; u64 now_ns; mode; scope_hash; nonce ] in
      let mac = tag ~key:ring.active.secret ~domain:challenge_domain
          ~policy:relying_party payload in
      Ok (payload ^ Digestif.SHA256.to_raw_string mac)

let open_challenge ring ~now_ns ~relying_party ~context raw =
  if String.length raw <> challenge_length then Error Refused
  else
    let payload = String.sub raw 0 (challenge_length - 32) in
    let supplied_tag = String.sub raw (challenge_length - 32) 32 in
    let id = String.sub raw 1 16 in
    let key, known = key_for ring ~now_ns id in
    let expected = tag ~key ~domain:challenge_domain
        ~policy:relying_party payload in
    let matched = mac_equal expected supplied_tag in
    let issued_at = String.get_int64_be raw 17 in
    let mode = raw.[25] in
    let scope_hash = String.sub raw 26 32 in
    let binding_valid = match context with
      | None -> mode = '\000' && digest_equal scope_hash zero32
      | Some c ->
        mode = '\001' && policy_same c.relying_party relying_party
        && context_owned ring ~now_ns c
        && live ~now_ns c.issued_at context_age
        && Int64.unsigned_compare issued_at c.issued_at >= 0
        && digest_equal scope_hash c.scope_hash in
    if not (policy_valid relying_party) || not known || not matched
       || raw.[0] <> '\001' || not binding_valid
       || not (live ~now_ns issued_at challenge_age)
    then Error Refused
    else Ok ()
