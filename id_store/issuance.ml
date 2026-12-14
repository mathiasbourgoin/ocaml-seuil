(* See issuance.mli. *)

open Connection

let ( let* ) = Result.bind

let hash secret = Adapters.digest_bytes (Seuil.hash_token secret)

let callback kind f =
  match f () with
  | value -> Ok value
  | exception _ -> Error (Sqlite ("issuance " ^ kind ^ " callback raised"))

let audited audit line result =
  match callback "audit" (fun () -> audit line) with
  | Ok () -> result
  | Error audit_error -> (
    match result with
    | Error _ -> result
    | Ok _ -> Error audit_error)

(* [store secret] writes the row keyed on the secret's hash; the secret is
   delivered on success only, and [audit] is told which, never the secret. *)
let issue ~audit ~fresh ~what ~subject store =
  let issued, line =
    match callback "fresh" fresh with
    | Error error -> Error error, Printf.sprintf "%s issuance for %s failed" what subject
    | Ok secret -> (
      match store secret with
      | Ok () -> Ok secret, Printf.sprintf "%s issued for %s" what subject
      | Error error -> Error error, Printf.sprintf "%s issuance for %s failed" what subject)
  in
  audited audit line issued

let flatten = function Ok result -> result | Error e -> Error e

let session c ~audit ~fresh ~subject ~now ~absolute_expiry =
  issue ~audit ~fresh ~what:"session" ~subject (fun secret ->
      flatten
        (Connection.joined c (fun () ->
             let* changed =
               Connection.run c
                 "INSERT INTO sessions (session_hash, subject, created_at, last_seen_at, absolute_expiry) VALUES \
                  (?1, ?2, ?3, ?3, ?4)"
                 [ Blob (hash secret); Text subject; Int now; Int absolute_expiry ]
             in
             if changed = 1 then Ok () else Error (Sqlite "a session insert changed no row"))))

let revoke_sessions c ~audit ~subject =
  let revoked =
    flatten
      (Connection.joined c (fun () ->
           Connection.run c "UPDATE sessions SET revoked = 1 WHERE subject = ?1 AND revoked = 0" [ Text subject ]))
  in
  let line =
    match revoked with
    | Ok n -> Printf.sprintf "%d sessions revoked for %s" n subject
    | Error _ -> Printf.sprintf "session revocation for %s failed" subject
  in
  audited audit line revoked

type revocation = {
  sessions : int;
  refresh_families : int;
  authorization_codes : int;
}

(* One host-local recovery operation: the three independently usable
   artifacts must become unavailable together.  In particular, an
   authorization code is explicitly revoked rather than marked consumed, so
   its denial is truthful and its single-use state remains observable. *)
let revoke_all c ~audit ~subject =
  let revoked =
    flatten
      (Connection.immediate c (fun () ->
           let* counts = Revocation_transaction.steps c ~subject in
           Ok { sessions = counts.sessions; refresh_families = counts.refresh_families;
                authorization_codes = counts.authorization_codes }))
  in
  let line =
    match revoked with
    | Ok { sessions; refresh_families; authorization_codes } ->
      Printf.sprintf "%d sessions, %d refresh families and %d authorization codes revoked for %s" sessions
        refresh_families authorization_codes subject
    | Error _ -> Printf.sprintf "revoke-all for %s failed" subject
  in
  audited audit line revoked

let refresh_family c ~audit ~fresh ~family_id ~client_id ~subject ~scope ~now ~expires_at =
  issue ~audit ~fresh ~what:"refresh family" ~subject (fun secret ->
      let* () = Single_use.open_refresh_family c ~family_id ~client_id ~subject ~scope ~created_at:now in
      Single_use.issue_refresh_token c ~token_hash:(hash secret) ~family_id ~generation:0 ~expires_at)

let rotate c ~audit ~fresh ~presented ~now ~expires_at =
  let rotated =
    match callback "fresh" fresh with
    | Error error -> Error error
    | Ok next -> (
      match Refresh.rotate c ~token_hash:(hash presented) ~next_hash:(hash next) ~now ~expires_at with
      | Error error -> Error error
      | Ok (Refresh.Rotated as rotation) -> Ok (rotation, Some next)
      | Ok (Refresh.Reuse_detected as rotation) -> Ok (rotation, None)
      | Ok ((Refresh.Family_revoked | Refresh.Expired | Refresh.Unknown) as rotation) -> Ok (rotation, None))
  in
  let line =
    match rotated with
    | Error _ -> "refresh token rotation failed"
    | Ok (Refresh.Rotated, Some _) -> "refresh token rotated"
    | Ok (Refresh.Reuse_detected, None) -> "refresh token reused: family revoked"
    | Ok ((Refresh.Family_revoked | Refresh.Expired | Refresh.Unknown), None) -> "refresh token refused"
    | Ok _ -> "refresh token rotation failed"
  in
  audited audit line rotated

let authorization_code c ~audit ~fresh ~client_id ~subject ~redirect_uri ~code_challenge ~scope ~expires_at =
  issue ~audit ~fresh ~what:"authorization code" ~subject (fun secret ->
      Single_use.issue_authorization_code c ~code_hash:(hash secret) ~client_id ~subject ~redirect_uri
        ~code_challenge ~scope ~expires_at)

let bearer_credential c ~audit ~fresh ~credential_id ~subject ~expiry =
  issue ~audit ~fresh ~what:"bearer credential" ~subject (fun secret ->
      Adapters.Credentials.register c ~credential_id ~subject ~method_:"bearer"
        ~digest:(Seuil.hash_token secret) ~expiry)

let enrolment_grant c ~audit ~fresh ~subject ~method_ ~expires_at =
  issue ~audit ~fresh ~what:"enrolment grant" ~subject (fun secret ->
      Adapters.Enrolment_grants.add (Adapters.Enrolment_grants.connect c) ~digest:(Seuil.hash_token secret)
        ~subject ~method_ ~expires_at)
