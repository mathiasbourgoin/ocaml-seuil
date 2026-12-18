type denial = Refused

let unused c ~scope_hash =
  if String.length scope_hash <> 32 then Error Refused
  else
    match Connection.select c
      "SELECT 1 FROM consumed_prelogin_scopes WHERE scope_hash = ?1"
      [ Connection.Blob scope_hash ] with
    | Ok [] -> Ok ()
    | Ok _ | Error _ -> Error Refused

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
