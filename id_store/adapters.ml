(* See adapters.mli. *)

open Connection

let ( let* ) = Result.bind

let digest_bytes digest =
  Bytes.to_string (Seuil.token_digest_bytes digest)

let flatten = function Ok result -> result | Error e -> Error e

(* One write, a transaction of its own or a step of the enclosing one. *)
let write c f = flatten (Connection.joined c f)

let changed_one c sql values =
  let* changed = Connection.run c sql values in
  if changed = 1 then Ok () else Error (Sqlite (Printf.sprintf "a write changed %d rows" changed))

module Credentials = struct
  (* ?1 the credential, ?2 its subject. The count is read by the statement
     itself, from credentials alone: the test and the removal are one
     step. *)
  let revoke_statement =
    "UPDATE credentials SET active = 0 WHERE credential_id = ?1 AND subject = ?2 AND active = 1 AND \
     (SELECT count(*) FROM credentials WHERE subject = ?2 AND active = 1) > 1"

  let revoke c subject credential_id =
    let* changed = Connection.run c revoke_statement [ Blob credential_id; Text subject ] in
    match changed with
    | 1 -> Ok (Ok Seuil.Revoked)
    | 0 -> (
      let* found =
        Connection.select c
          "SELECT count(*) FROM credentials WHERE credential_id = ?1 AND subject = ?2 AND active = 1"
          [ Blob credential_id; Text subject ]
      in
      match found with
      | [ [ Some "1" ] ] -> Ok (Error Seuil.Last_credential)
      | _ -> Ok (Error Seuil.Not_found))
    | n -> Error (Sqlite (Printf.sprintf "one revocation changed %d rows: rolled back" n))

  let storage c =
    (module struct
      type subject = string
      type credential_ref = string

      let lookup digest =
        match
          Connection.select c "SELECT subject, expires_at, active FROM credentials WHERE lookup_hash = ?1"
            [ Blob (digest_bytes digest) ]
        with
        | Ok [ [ Some subject; expiry; Some active ] ] ->
          let expiry = Option.value (Option.bind expiry float_of_string_opt) ~default:neg_infinity in
          Some (subject, digest, expiry, if active = "1" then Seuil.Active else Seuil.Inactive)
        | Ok _ | Error _ -> None

      let revoke_credential subject credential_id =
        match write c (fun () -> revoke c subject credential_id) with
        | Ok revoked -> revoked
        | Error _ -> Error Seuil.Non_atomic_storage

      let delete_expired ~before =
        match write c (fun () -> Connection.run c "DELETE FROM credentials WHERE expires_at <= ?1" [ Real before ]) with
        | Ok deleted -> Ok deleted
        | Error _ -> Error Seuil.Storage_unavailable
    end : Seuil.CREDENTIAL_STORAGE
      with type subject = string
       and type credential_ref = string)

  let register c ~credential_id ~subject ~method_ ~digest ~expiry =
    write c (fun () ->
        let* () = changed_one c
          "INSERT INTO credentials (credential_id, subject, method, public_key, sign_count, lookup_hash, \
           expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
          [ Blob credential_id; Text subject; Text method_; Blob ""; Int 0; Blob (digest_bytes digest); Real expiry ] in
        Bootstrap_state.seal c ~subject)
end

module Challenges = struct
  let storage c ~now =
    (module struct
      type challenge_ref = string

      let consume_challenge hash =
        match Single_use.consume_with_clock c Single_use.Challenge ~hash ~now with
        | Ok Single_use.Consumed -> Seuil.Consumed
        | Ok (Single_use.Already_consumed | Single_use.Revoked | Single_use.Expired | Single_use.Unknown) | Error _ ->
          Seuil.Not_consumed
    end : Seuil.CHALLENGE_STORAGE
      with type challenge_ref = string)
end

(* A store over one connection: [refusing] while an [atomically] runs whose
   transaction could not begin, and [failure] what last failed. *)
type store = { c : Connection.t; mutable refusing : bool; mutable failure : Connection.error option }

let connect c = { c; refusing = false; failure = None }

(* [f store] inside one transaction, joined to an enclosing one. When it
   cannot begin — or [f] raised, and the transaction was rolled back — [f]
   runs with every operation refusing; when it cannot commit, everything is
   rolled back and [f]'s result is still answered: [failure] tells all
   three. *)
let atomically store f =
  if store.refusing then f store
  else (
    store.failure <- None;
    let answered = ref None in
    match
      Connection.joined store.c (fun () ->
          let result = f store in
          answered := Some result;
          result)
    with
    | Ok result -> result
    | Error e -> (
      store.failure <- Some e;
      match !answered with
      | Some result -> result
      | None ->
        store.refusing <- true;
        let result = f store in
        store.refusing <- false;
        result))

(* One guarded consumption: [Some] only when [sql] changed one row, read
   back by [read] in the same transaction. *)
let consume store sql key read =
  if store.refusing then None
  else
    match
      write store.c (fun () ->
          let* changed = Connection.run store.c sql [ Blob key ] in
          if changed = 1 then read () else Ok None)
    with
    | Ok found -> found
    | Error error ->
      store.failure <- Some error;
      None

(* A list of scopes as one text: each scope its length, a colon, itself. *)
let encode_scopes scopes = String.concat "" (List.map (fun s -> Printf.sprintf "%d:%s" (String.length s) s) scopes)

let decode_scopes text =
  let n = String.length text in
  let rec go i acc =
    if i = n then Some (List.rev acc)
    else
      match String.index_from_opt text i ':' with
      | None -> None
      | Some colon -> (
        match int_of_string_opt (String.sub text i (colon - i)) with
        | Some length when length >= 0 && colon + 1 + length <= n ->
          go (colon + 1 + length) (String.sub text (colon + 1) length :: acc)
        | _ -> None)
  in
  go 0 []

module Redemptions = struct
  type t = store
  type credential = int
  type registration_error = Connection.error

  let connect = connect
  let connection store = store.c
  let failure store = store.failure
  let atomically = atomically

  let consume_invitation store digest =
    let key = digest_bytes digest in
    consume store "UPDATE invitations SET redeemed = 1 WHERE invitation_hash = ?1 AND redeemed = 0" key
      (fun () ->
        let* rows =
          Connection.select store.c "SELECT expires_at, role_name, scopes FROM invitations WHERE invitation_hash = ?1"
            [ Blob key ]
        in
        match rows with
        | [ [ Some expires_at; Some role_name; Some scopes ] ] -> (
          match (float_of_string_opt expires_at, decode_scopes scopes) with
          | Some expires_at, Some scopes -> Ok (Some { Seuil.token_digest = digest; expires_at; role_name; scopes })
          | _ -> Error (Sqlite "an invitation row could not be read"))
        | _ -> Error (Sqlite "an invitation row could not be read"))

  let register_pending_credential store ~scopes =
    if store.refusing then Error (Sqlite "the transaction could not begin")
    else
      write store.c (fun () ->
          let* () =
            changed_one store.c "INSERT INTO pending_credentials (scopes) VALUES (?1)" [ Text (encode_scopes scopes) ]
          in
          let* rows = Connection.select store.c "SELECT last_insert_rowid()" [] in
          match rows with
          | [ [ Some id ] ] -> (
            match int_of_string_opt id with Some id -> Ok id | None -> Error (Sqlite "no pending_id"))
          | _ -> Error (Sqlite "no pending_id"))

  let add_invitation store (invitation : Seuil.invitation) =
    write store.c (fun () ->
        changed_one store.c
          "INSERT INTO invitations (invitation_hash, expires_at, role_name, scopes) VALUES (?1, ?2, ?3, ?4)"
          [ Blob (digest_bytes invitation.token_digest); Real invitation.expires_at; Text invitation.role_name;
            Text (encode_scopes invitation.scopes) ])
end

module Enrolment_grants = struct
  type t = store

  let connect = connect
  let connection store = store.c
  let failure store = store.failure
  let atomically store f =
    if store.refusing then Error Seuil.Storage_unavailable
    else (
      store.failure <- None;
      match Connection.joined store.c (fun () -> f store) with
      | Ok result -> Ok result
      | Error error -> store.failure <- Some error; Error Seuil.Storage_unavailable)

  let committed_atomically store f =
    if store.refusing then Error Seuil.Storage_unavailable
    else (
      store.failure <- None;
      match Connection.immediate store.c (fun () -> f store) with
      | Ok result -> Ok result
      | Error error -> store.failure <- Some error; Error Seuil.Storage_unavailable)

  let confirm_inserted_grant c key ~subject ~method_ ~expires_at =
    let* rows =
      Connection.select c
        "SELECT subject, method, expires_at, redeemed FROM main.enrolment_grants WHERE grant_hash = ?1"
        [ Blob key ] in
    match rows with
    | [ [ Some actual_subject; Some actual_method; actual_expiry; Some "0" ] ]
      when actual_subject = subject && actual_method = method_
        && actual_expiry = expires_at -> Ok ()
    | _ -> Error (Sqlite "the inserted enrolment grant row did not read back")

  let add store ~digest ~subject ~method_ ~expires_at =
    if store.refusing then Error (Sqlite "the transaction could not begin")
    else
      let key = digest_bytes digest in
      write store.c (fun () ->
          let* () =
            changed_one store.c
              "INSERT INTO main.enrolment_grants (grant_hash, subject, method, expires_at) VALUES (?1, ?2, ?3, ?4)"
              [ Blob key; Text subject; Text method_;
                (match expires_at with Some raw -> Text raw | None -> Null) ] in
          confirm_inserted_grant store.c key ~subject ~method_ ~expires_at)

  let insert store ~digest ~subject ~method_ ~expires_at =
    if not store.refusing then store.failure <- None;
    match add store ~digest ~subject ~method_ ~expires_at with
    | Ok () -> Ok ()
    | Error e -> store.failure <- Some e; Error Seuil.Storage_unavailable

  let consume_enrolment_grant store digest =
    let key = digest_bytes digest in
    consume store "UPDATE enrolment_grants SET redeemed = 1 WHERE grant_hash = ?1 AND redeemed = 0" key (fun () ->
        let* rows =
          Connection.select store.c "SELECT subject, method, expires_at FROM enrolment_grants WHERE grant_hash = ?1"
            [ Blob key ]
        in
        match rows with
        | [ [ Some subject; Some method_; expires_at ] ] ->
          Ok
            (Some
               { Seuil.enrolment_grant_subject = subject; enrolment_grant_method = method_;
                 enrolment_grant_expires_at = expires_at })
        | _ -> Error (Sqlite "an enrolment grant row could not be read"))
end
