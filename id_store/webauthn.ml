open Connection

let ( let* ) = Result.bind
let flatten = Result.join
let finite = Float.is_finite

let insert c ~digest ~(binding : Seuil.relying_party) ~issued_at ~expiry =
  if not (finite issued_at && finite expiry && expiry > issued_at)
     || binding.rp_id = "" || binding.origin = "" then
    Error Seuil.Storage_unavailable
  else
    let hash = Adapters.digest_bytes digest in
    match flatten (Connection.joined c (fun () ->
        let* changed = Connection.run c
          "INSERT INTO webauthn_challenges (challenge_hash, rp_id, origin, require_uv, issued_at, expires_at) \
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
          [ Blob hash; Text binding.rp_id; Text binding.origin;
            Int (if binding.require_user_verification then 1 else 0); Real issued_at; Real expiry ] in
        if changed = 1 then Ok hash else Error (Sqlite "WebAuthn insertion changed no row"))) with
    | Ok reference -> Ok reference
    | Error _ -> Error Seuil.Storage_unavailable

let find c digest =
  let hash = Adapters.digest_bytes digest in
  match Connection.select c
      "SELECT challenge_hash, rp_id, origin, require_uv, issued_at, expires_at FROM webauthn_challenges \
       WHERE challenge_hash = ?1" [ Blob hash ] with
  | Ok [ [ Some stored_hash; Some rp_id; Some origin; Some uv; Some issued; Some expires ] ] -> (
    match float_of_string_opt issued, float_of_string_opt expires with
    | Some issued_at, Some expiry when finite issued_at && finite expiry && expiry > issued_at
        && rp_id <> "" && origin <> "" && (uv = "0" || uv = "1")
        && Seuil.token_digest_matches_stored_bytes digest ~stored_hash ->
      Some (stored_hash, { Seuil.rp_id; origin; require_user_verification = uv = "1" }, digest)
    | _ -> None)
  | _ -> None

let expiry c reference =
  match Connection.select c
      "SELECT expires_at FROM webauthn_challenges WHERE challenge_hash = ?1" [ Blob reference ] with
  | Ok [ [ Some value ] ] -> (
    match float_of_string_opt value with
    | Some expiry when finite expiry -> Some expiry
    | _ -> None)
  | _ -> None

let consume c ~now reference =
  if not (finite now) then Seuil.Not_consumed
  else
    match flatten (Connection.joined c (fun () ->
        Connection.run c
          "UPDATE webauthn_challenges SET consumed_at = ?1 WHERE challenge_hash = ?2 \
           AND consumed_at IS NULL AND issued_at <= ?1 AND expires_at > ?1 \
           AND abs(issued_at) <= ?3 AND abs(expires_at) <= ?3"
          [ Real now; Blob reference; Real max_float ])) with
    | Ok 1 -> Seuil.Consumed
    | _ -> Seuil.Not_consumed

let checked_storage c ~now =
  let module Store = struct
    type challenge_ref = string
    type binding = Seuil.relying_party
    let insert = insert c
    let find = find c
    let expiry = expiry c
    let consume_challenge = consume c ~now
  end in
  (module Store : Seuil.CHECKED_CHALLENGE_ISSUANCE_STORAGE
    with type binding = Seuil.relying_party and type challenge_ref = string)

let storage c ~now =
  let module Store = (val checked_storage c ~now) in
  (module Store : Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)

let issue c ~relying_party ~now ~ttl =
  let module Store = (val checked_storage c ~now) in
  let module Challenge = Seuil.Challenge_checked (Seuil.Relying_party) (Store) in
  Challenge.issue ~now:(fun () -> now) ~binding:relying_party ~ttl
