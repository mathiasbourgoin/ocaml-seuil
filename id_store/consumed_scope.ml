type denial = Refused

let unused c ~scope_hash =
  if String.length scope_hash <> 32 then Error Refused
  else
    match Connection.select c
      "SELECT 1 FROM consumed_prelogin_scopes WHERE scope_hash = ?1"
      [ Connection.Blob scope_hash ] with
    | Ok [] -> Ok ()
    | Ok _ | Error _ -> Error Refused

let key_id_absent c ~key_id =
  if String.length key_id <> 16 then Error Refused
  else
    match Connection.select c
      "SELECT 1 FROM consumed_prelogin_scopes WHERE key_id = ?1 LIMIT 1"
      [ Connection.Blob key_id ] with
    | Ok [] -> Ok ()
    | Ok _ | Error _ -> Error Refused

let clear_on_start c =
  let rec batches () =
    match Connection.immediate c (fun () ->
      match Connection.run c
        "DELETE FROM consumed_prelogin_scopes WHERE scope_hash IN \
         (SELECT scope_hash FROM consumed_prelogin_scopes LIMIT 256)" [] with
      | Ok changed -> Ok changed
      | Error _ -> Error Refused) with
    | Ok (Ok 0) -> Ok ()
    | Ok (Ok _) -> batches ()
    | Ok (Error _) | Error _ -> Error Refused in
  batches ()

let purge_expired c ~now_ns =
  let cutoff = Bytes.create 8 in
  Bytes.set_int64_be cutoff 0 now_ns;
  match Connection.run c
    "DELETE FROM consumed_prelogin_scopes WHERE expires_mono_ns <= ?1"
    [ Connection.Blob (Bytes.unsafe_to_string cutoff) ] with
  | Ok _ -> Ok ()
  | Error _ -> Error Refused

let insert c ~scope_hash ~key_id ~expires_ns =
  if String.length scope_hash <> 32 || String.length key_id <> 16 then
    Error Refused
  else
    let expiry = Bytes.create 8 in
    Bytes.set_int64_be expiry 0 expires_ns;
    match Connection.run c
      "INSERT INTO consumed_prelogin_scopes (scope_hash, key_id, expires_mono_ns) \
       VALUES (?1, ?2, ?3)"
      [ Connection.Blob scope_hash; Connection.Blob key_id;
        Connection.Blob (Bytes.unsafe_to_string expiry) ] with
    | Ok 1 -> Ok ()
    | Ok _ | Error _ -> Error Refused

let insert_with_purge c ~scope_hash ~key_id ~expires_ns ~now_ns =
  if Int64.unsigned_compare expires_ns now_ns <= 0 then Error Refused
  else
    match purge_expired c ~now_ns with
    | Error _ -> Error Refused
    | Ok () -> insert c ~scope_hash ~key_id ~expires_ns
