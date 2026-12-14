let ( let* ) = Result.bind

let bind c ~session ~csrf =
  if session = "" || csrf = "" then Error (Connection.Sqlite "browser session binding refused")
  else
  let* changed =
    Connection.run c
      "UPDATE sessions SET csrf_hash = ?1 WHERE session_hash = ?2 AND revoked = 0"
      [ Connection.Blob (Issuance.hash csrf); Connection.Blob (Issuance.hash session) ]
  in
  if changed = 1 then Ok () else Error (Connection.Sqlite "browser session binding refused")

let lookup c ~now ~session_hash =
  if now < 0 || now >= max_int - 43_200 then
    Error (Connection.Sqlite "browser session time refused")
  else
  let* rows =
    Connection.select c
      "SELECT csrf_hash FROM sessions WHERE session_hash = ?1 AND revoked = 0 AND absolute_expiry > ?2 AND last_seen_at > ?3"
      [ Connection.Blob session_hash; Connection.Int now; Connection.Int (now - 43_200) ]
  in
  match rows with
  | [ [ Some hash ] ] when String.length hash = 32 -> Ok (Some hash)
  | [] | [ [ None ] ] -> Ok None
  | _ -> Error (Connection.Sqlite "browser session digest malformed")
