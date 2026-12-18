type denial =
  | Invalid_input
  | Clock_rewound
  | Rate_limited
  | Capacity_exhausted
  | Refused
  | Unavailable

let ( let* ) = Result.bind
let max_age = 300
let max_rate = 20
let max_live = 256
let valid_time now = now >= 0 && now < max_int - max_age
let hash = Issuance.hash

let equal_digest a b =
  if String.length a <> 32 || String.length b <> 32 then false
  else
    try
      Digestif.SHA256.equal
        (Digestif.SHA256.of_raw_string a)
        (Digestif.SHA256.of_raw_string b)
    with _ -> false

let one_count = function
  | [ [ Some count; max_created ] ] ->
    (match int_of_string_opt count with
     | Some count when count >= 0 ->
       (match max_created with
        | None -> Ok (count, None)
        | Some value ->
          (match int_of_string_opt value with
           | Some instant when instant >= 0 -> Ok (count, Some instant)
           | _ -> Error Unavailable))
     | _ -> Error Unavailable)
  | _ -> Error Unavailable

let admission c ~now =
  let* latest = Connection.select c
      "SELECT count(*), max(created_at) FROM prelogin_contexts WHERE created_at > ?1 AND expires_at > ?2"
      [Connection.Int (now - 60); Connection.Int now]
      |> Result.map_error (fun _ -> Unavailable) in
  let* rate, _ = one_count latest in
  let* newest = Connection.select c
      "SELECT coalesce(sum(CASE WHEN consumed_at IS NULL THEN 1 ELSE 0 END), 0), max(created_at) FROM prelogin_contexts WHERE expires_at > ?1"
      [Connection.Int now] |> Result.map_error (fun _ -> Unavailable) in
  let* live, max_created = one_count newest in
  if (match max_created with Some created -> created > now | None -> false) then Error Clock_rewound
  else if rate >= max_rate then Error Rate_limited
  else if live >= max_live then Error Capacity_exhausted
  else Ok ()

let create c ~now ~handle ~csrf =
  if not (valid_time now) || String.length handle < 32 || String.length csrf < 32
     || String.equal handle csrf then Error Invalid_input
  else
    let preflight = admission c ~now in
    match preflight with
    | Error denial -> Error denial
    | Ok () ->
      let run () =
        let* () = admission c ~now in
        let* _ = Connection.run c "DELETE FROM prelogin_contexts WHERE expires_at <= ?1"
            [Connection.Int now] |> Result.map_error (fun _ -> Unavailable) in
        let* changed = Connection.run c
            "INSERT INTO prelogin_contexts (handle_hash, csrf_hash, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)"
            [Connection.Blob (hash handle); Connection.Blob (hash csrf);
             Connection.Int now; Connection.Int (now + max_age)]
            |> Result.map_error (fun _ -> Unavailable) in
        if changed = 1 then Ok () else Error Unavailable
      in
      match Connection.immediate c run with
      | Ok result -> result
      | Error _ -> Error Unavailable

let live_challenge c ~now ~handle ~csrf =
  if not (valid_time now) || handle = "" || csrf = "" then Error Refused
  else
    match Connection.select c
      "SELECT csrf_hash, challenge_hash FROM prelogin_contexts WHERE handle_hash = ?1 AND expires_at > ?2 AND consumed_at IS NULL"
      [Connection.Blob (hash handle); Connection.Int now] with
    | Error _ -> Error Unavailable
    | Ok [ [ Some stored_csrf; challenge ] ] when equal_digest stored_csrf (hash csrf) ->
      (match challenge with
       | None -> Ok None
       | Some bytes when String.length bytes = 32 -> Ok (Some bytes)
       | Some _ -> Error Unavailable)
    | Ok [] | Ok [ [ Some _; _ ] ] -> Error Refused
    | Ok _ -> Error Unavailable

let bind_challenge c ~now ~handle ~csrf ~challenge =
  if String.length challenge < 32 then Error Invalid_input
  else
    let* _ = live_challenge c ~now ~handle ~csrf in
    match Connection.run c
      "UPDATE prelogin_contexts SET challenge_hash = ?1 WHERE handle_hash = ?2 AND csrf_hash = ?3 AND expires_at > ?4 AND consumed_at IS NULL"
      [Connection.Blob (hash challenge); Connection.Blob (hash handle);
       Connection.Blob (hash csrf); Connection.Int now] with
    | Ok 1 -> Ok ()
    | Ok _ -> Error Refused
    | Error _ -> Error Unavailable

let bind_once c ~now ~handle ~csrf ~value =
  if String.length value <> 32 then Error Invalid_input
  else
    let* current = live_challenge c ~now ~handle ~csrf in
    match current with
    | Some _ -> Error Refused
    | None ->
      (match Connection.run c
        "UPDATE prelogin_contexts SET challenge_hash = ?1 WHERE handle_hash = ?2 AND csrf_hash = ?3 AND expires_at > ?4 AND consumed_at IS NULL AND challenge_hash IS NULL"
        [Connection.Blob (hash value); Connection.Blob (hash handle);
         Connection.Blob (hash csrf); Connection.Int now] with
       | Ok 1 -> Ok ()
       | Ok _ -> Error Refused
       | Error _ -> Error Unavailable)

let matches_binding c ~now ~handle ~csrf ~value =
  if String.length value <> 32 then Error Refused
  else match live_challenge c ~now ~handle ~csrf with
    | Ok (Some stored) when equal_digest stored (hash value) -> Ok ()
    | Ok _ -> Error Refused
    | Error denial -> Error denial

let consume c ~now ~handle ~csrf =
  let* challenge = live_challenge c ~now ~handle ~csrf in
  match challenge with
  | None -> Error Refused
  | Some _ ->
    (match Connection.run c
      "UPDATE prelogin_contexts SET consumed_at = ?1 WHERE handle_hash = ?2 AND csrf_hash = ?3 AND expires_at > ?1 AND consumed_at IS NULL AND challenge_hash IS NOT NULL"
      [Connection.Int now; Connection.Blob (hash handle); Connection.Blob (hash csrf)] with
    | Ok 1 -> Ok ()
    | Ok _ -> Error Refused
    | Error _ -> Error Unavailable)

let scoped_storage c ~now ~challenge_hash =
  let module Real = (val Webauthn.storage c ~now) in
  let module Scoped = struct
    include Real
    let find digest =
      if equal_digest (Adapters.digest_bytes digest) challenge_hash then Real.find digest
      else None
  end in
  (module Scoped : Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)
