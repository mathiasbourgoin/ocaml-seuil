(* See single_use.mli. *)

open Connection

type row = Authorization_code | Challenge | Refresh_token

let rows = [ Authorization_code; Challenge; Refresh_token ]

type outcome = Consumed | Already_consumed | Revoked | Expired | Unknown

let ( let* ) = Result.bind

(* ?1 is now, ?2 the hash. The guards are the whole decision: no row is read
   before this runs. *)
let consume_statement = function
  | Authorization_code ->
    "UPDATE authorization_codes SET consumed_at = ?1 WHERE code_hash = ?2 AND consumed_at IS NULL AND NOT revoked AND expires_at > ?1"
  | Challenge ->
    "UPDATE challenges SET consumed_at = ?1 WHERE challenge_hash = ?2 AND consumed_at IS NULL AND expires_at > ?1"
  | Refresh_token ->
    "UPDATE refresh_tokens SET consumed_at = ?1 WHERE token_hash = ?2 AND consumed_at IS NULL AND expires_at > ?1"

(* Run only after the update changed nothing, to say why. *)
let explain_statement = function
  | Authorization_code ->
    "SELECT consumed_at IS NOT NULL, revoked FROM authorization_codes WHERE code_hash = ?1"
  | Challenge -> "SELECT consumed_at IS NOT NULL FROM challenges WHERE challenge_hash = ?1"
  | Refresh_token -> "SELECT consumed_at IS NOT NULL FROM refresh_tokens WHERE token_hash = ?1"

(* The update changed no row: the row is unknown, already consumed, or —
   unconsumed yet not updated — expired. *)
let explain c row hash =
  let* found = select c (explain_statement row) [ Blob hash ] in
  match (row, found) with
  | _, [] -> Ok Unknown
  | Authorization_code, [ [ Some _; Some "1" ] ] -> Ok Revoked
  | Authorization_code, [ [ Some "1"; Some "0" ] ] -> Ok Already_consumed
  | Authorization_code, [ [ Some "0"; Some "0" ] ] -> Ok Expired
  | (Challenge | Refresh_token), [ [ Some "1" ] ] -> Ok Already_consumed
  | (Challenge | Refresh_token), [ [ Some "0" ] ] -> Ok Expired
  | _ -> Error (Sqlite "a single-use row's state could not be read")

let outcome_after_run c row hash changed =
  match changed with
  | 1 -> Ok Consumed
  | 0 -> explain c row hash
  | n -> Error (Sqlite (Printf.sprintf "one consumption changed %d rows: rolled back" n))

let consume_in c row ~hash ~now =
  let* changed = Connection.run c (consume_statement row) [ Int now; Blob hash ] in
  outcome_after_run c row hash changed

let flatten = function Ok result -> result | Error e -> Error e

let consume c row ~hash ~now = flatten (Connection.immediate c (fun () -> consume_in c row ~hash ~now))

let consume_with_clock c row ~hash ~now =
  flatten (Connection.immediate c (fun () ->
    let* changed = Connection.run_with_clock c (consume_statement row)
      ~values:(fun sampled -> [ Int sampled; Blob hash ]) ~now in
    outcome_after_run c row hash changed))

(* One INSERT in a transaction of its own. *)
let insert c sql values =
  flatten
    (Connection.immediate c (fun () ->
         let* changed = Connection.run c sql values in
         if changed = 1 then Ok () else Error (Sqlite (Printf.sprintf "an insert changed %d rows" changed))))

let add_client c ~client_id ~redirect_uris ~secret_hash =
  insert c "INSERT INTO clients (client_id, redirect_uris, secret_hash) VALUES (?1, ?2, ?3)"
    [ Text client_id; Text redirect_uris; (match secret_hash with Some h -> Blob h | None -> Null) ]

let issue_authorization_code c ~code_hash ~client_id ~subject ~redirect_uri ~code_challenge ~scope
    ~expires_at =
  insert c
    "INSERT INTO authorization_codes (code_hash, client_id, subject, redirect_uri, code_challenge, \
     scope, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
    [ Blob code_hash; Text client_id; Text subject; Text redirect_uri; Text code_challenge; Text scope;
      Int expires_at ]

let issue_challenge c ~challenge_hash ~binding ~issued_at ~expires_at =
  insert c
    "INSERT INTO challenges (challenge_hash, binding, issued_at, expires_at) VALUES (?1, ?2, ?3, ?4)"
    [ Blob challenge_hash; Blob binding; Int issued_at; Int expires_at ]

let open_refresh_family c ~family_id ~client_id ~subject ~scope ~created_at =
  insert c
    "INSERT INTO refresh_families (family_id, client_id, subject, scope, created_at) VALUES (?1, ?2, \
     ?3, ?4, ?5)"
    [ Blob family_id; Text client_id; Text subject; Text scope; Int created_at ]

let issue_refresh_token c ~token_hash ~family_id ~generation ~expires_at =
  insert c
    "INSERT INTO refresh_tokens (token_hash, family_id, generation, expires_at) VALUES (?1, ?2, ?3, ?4)"
    [ Blob token_hash; Blob family_id; Int generation; Int expires_at ]
