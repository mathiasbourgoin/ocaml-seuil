(* See refresh.mli. *)

open Connection

type rotation = Rotated | Reuse_detected | Family_revoked | Expired | Unknown

let ( let* ) = Result.bind

(* ?1 is now, ?2 the token's hash. The guards are the whole decision: the
   token is unconsumed, unexpired, and in a family not revoked. *)
let consume_statement =
  "UPDATE refresh_tokens SET consumed_at = ?1 WHERE token_hash = ?2 AND consumed_at IS NULL AND expires_at > ?1 \
   AND family_id IN (SELECT family_id FROM refresh_families WHERE NOT revoked)"

(* The family's next generation, issued from the token just consumed. *)
let issue_next c ~token_hash ~next_hash ~expires_at =
  let* consumed =
    Connection.select c "SELECT family_id, generation FROM refresh_tokens WHERE token_hash = ?1" [ Blob token_hash ]
  in
  match consumed with
  | [ [ Some family_id; Some generation ] ] -> (
    match int_of_string_opt generation with
    | None -> Error (Sqlite "a refresh token's generation could not be read")
    | Some generation ->
      let* changed =
        Connection.run c
          "INSERT INTO refresh_tokens (token_hash, family_id, generation, expires_at) VALUES (?1, ?2, ?3, ?4)"
          [ Blob next_hash; Blob family_id; Int (generation + 1); Int expires_at ]
      in
      if changed = 1 then Ok Rotated
      else Error (Sqlite (Printf.sprintf "the next generation changed %d rows" changed)))
  | _ -> Error (Sqlite "the consumed refresh token could not be read")

(* The update changed nothing: say why, and revoke the family of a token
   presented again after it was consumed. *)
let explain c ~token_hash =
  let* found =
    Connection.select c
      "SELECT t.family_id, t.consumed_at IS NOT NULL, f.revoked FROM refresh_tokens t JOIN refresh_families f ON \
       f.family_id = t.family_id WHERE t.token_hash = ?1"
      [ Blob token_hash ]
  in
  match found with
  | [] -> Ok Unknown
  | [ [ _; _; Some "1" ] ] -> Ok Family_revoked
  | [ [ Some family_id; Some "1"; Some "0" ] ] ->
    let* _ = Connection.run c "UPDATE refresh_families SET revoked = TRUE WHERE family_id = ?1" [ Blob family_id ] in
    Ok Reuse_detected
  | [ [ _; Some "0"; Some "0" ] ] -> Ok Expired
  | _ -> Error (Sqlite "a refresh token's state could not be read")

let rotate_in c ~token_hash ~next_hash ~now ~expires_at =
  let* changed = Connection.run c consume_statement [ Int now; Blob token_hash ] in
  match changed with
  | 1 -> issue_next c ~token_hash ~next_hash ~expires_at
  | 0 -> explain c ~token_hash
  | n -> Error (Sqlite (Printf.sprintf "one rotation consumed %d rows: rolled back" n))

let flatten = function Ok result -> result | Error e -> Error e

let rotate c ~token_hash ~next_hash ~now ~expires_at =
  flatten (Connection.immediate c (fun () -> rotate_in c ~token_hash ~next_hash ~now ~expires_at))

let family_revoked c ~family_id =
  let* found = Connection.select c "SELECT revoked FROM refresh_families WHERE family_id = ?1" [ Blob family_id ] in
  match found with
  | [] -> Ok None
  | [ [ Some revoked ] ] -> Ok (Some (revoked <> "0"))
  | _ -> Error (Sqlite "a refresh family's state could not be read")
