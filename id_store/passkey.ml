(* Local passkey persistence boundary. See passkey.mli. *)

open Connection

type lookup = Found of { subject : string; credential : Seuil.stored_credential } | Unknown_or_inactive
type advance = Advanced | Stale_or_inactive | Invalid_sign_count
type first_registration = Registered | Active_passkey_exists
type new_subject_registration = New_subject_registered | Credential_history_exists

let ( let* ) = Result.bind
let flatten = function Ok result -> result | Error error -> Error error

let seal_bootstrap = Bootstrap_state.seal

let register c ~subject (enrolled : Seuil.enrolled_credential) =
  flatten
    (Connection.joined c (fun () ->
         let* changed =
           Connection.run c
             "INSERT INTO credentials (credential_id, subject, method, public_key, sign_count, lookup_hash, expires_at) \
              VALUES (?1, ?2, ?3, ?4, 0, NULL, NULL)"
             [ Blob enrolled.credential_id; Text subject; Text "passkey"; Blob enrolled.public_key ]
         in
         if changed = 1 then seal_bootstrap c ~subject
         else Error (Sqlite "a passkey insert changed no row")))

let register_first c ~subject (enrolled : Seuil.enrolled_credential) =
  flatten
    (Connection.joined c (fun () ->
         let* changed = Connection.run c
           "INSERT INTO credentials (credential_id, subject, method, public_key, sign_count, lookup_hash, expires_at) \
            SELECT ?1, ?2, 'passkey', ?3, 0, NULL, NULL \
            WHERE NOT EXISTS (SELECT 1 FROM credentials \
              WHERE subject = ?2 AND method = 'passkey' AND active = 1)"
           [ Blob enrolled.credential_id; Text subject; Blob enrolled.public_key ] in
         match changed with
         | 1 -> let* () = seal_bootstrap c ~subject in Ok Registered
         | 0 -> Ok Active_passkey_exists
         | count -> Error (Sqlite (Printf.sprintf "first passkey insert changed %d rows" count))))

let register_new_subject c ~subject (enrolled : Seuil.enrolled_credential) =
  flatten
    (Connection.joined c (fun () ->
       let* changed = Connection.run c
         "INSERT INTO credentials (credential_id, subject, method, public_key, sign_count, lookup_hash, expires_at) \
          SELECT ?1, ?2, 'passkey', ?3, 0, NULL, NULL \
          WHERE NOT EXISTS (SELECT 1 FROM credentials WHERE subject = ?2)"
         [Blob enrolled.credential_id; Text subject; Blob enrolled.public_key] in
       match changed with
       | 1 -> Ok New_subject_registered
       | 0 -> Ok Credential_history_exists
       | _ -> Error (Sqlite "new-subject insert changed unexpected rows")))

let lookup c ~credential_id =
  let* rows =
    Connection.select c
      "SELECT subject, public_key, sign_count FROM credentials WHERE credential_id = ?1 AND method = ?2 AND active = 1"
      [ Blob credential_id; Text "passkey" ]
  in
  match rows with
  | [] -> Ok Unknown_or_inactive
  | [ [ Some subject; Some public_key; Some sign_count ] ] -> (
    match int_of_string_opt sign_count with
    | Some sign_count when sign_count >= 0 -> Ok (Found { subject; credential = { Seuil.public_key; sign_count } })
    | _ -> Error (Sqlite "a passkey sign count could not be read"))
  | _ -> Error (Sqlite "a passkey row could not be read")

let valid_transition ~previous ~next =
  previous >= 0 && next >= 0 && ((previous = 0 && next = 0) || next > previous)

let advance_sign_count c ~credential_id ~previous ~next =
  if not (valid_transition ~previous ~next) then Ok Invalid_sign_count
  else
    flatten
      (Connection.joined c (fun () ->
           let* changed =
             Connection.run c
               "UPDATE credentials SET sign_count = ?1 WHERE credential_id = ?2 AND method = ?3 AND active = 1 \
                AND sign_count = ?4 AND ((?1 = 0 AND sign_count = 0) OR ?1 > sign_count)"
               [ Int next; Blob credential_id; Text "passkey"; Int previous ]
           in
           match changed with
           | 1 -> Ok Advanced
           | 0 -> Ok Stale_or_inactive
           | count -> Error (Sqlite (Printf.sprintf "a passkey counter update changed %d rows" count))))
