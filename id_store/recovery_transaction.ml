(* See local_recovery.mli. *)

open Connection

let ttl_seconds = 600
let audit_actor = "host-operator"
let passkey_method = "passkey"
let grant_bytes = 32

type error =
  | Invalid_subject
  | Not_database_owner
  | Schema_refusal of Schema.refusal
  | Unavailable of Connection.error
  | Randomness_unavailable
  | Clock_refusal of Recovery_clock.error
  | Path_refusal of Local_db.error

let error_message = function
  | Invalid_subject -> "the recovery subject must not be empty"
  | Not_database_owner -> "the target is not a private database owned by the effective Unix identity"
  | Schema_refusal refusal -> Schema.refusal_message refusal
  | Unavailable error -> Connection.error_message error
  | Randomness_unavailable -> "the host could not obtain a recovery grant secret"
  | Clock_refusal error -> Recovery_clock.error_message error
  | Path_refusal error -> Local_db.error_message error

let owner_matches = Local_db.owner_matches

let database_owned_by_caller database =
  match Local_db.validate_existing ~path:database with
  | Ok _ -> Ok ()
  | Error _ -> Error Not_database_owner

let generator = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let hex_digit value =
  if value < 10 then Char.chr (value + Char.code '0') else Char.chr (value - 10 + Char.code 'a')

let hex_encode raw =
  let encoded = Buffer.create (String.length raw * 2) in
  String.iter
    (fun char ->
      let byte = Char.code char in
      Buffer.add_char encoded (hex_digit (byte lsr 4));
      Buffer.add_char encoded (hex_digit (byte land 0x0f)))
    raw;
  Buffer.contents encoded

let fresh_secret () =
  try Ok (hex_encode (Mirage_crypto_rng.generate ~g:generator grant_bytes))
  with Unix.Unix_error _ | Failure _ -> Error Randomness_unavailable

let ( let* ) = Result.bind

let audit c ~digest ~subject ~issued_at ~expires_at =
  let* changed =
    Connection.run c
      "INSERT INTO recovery_audit (grant_hash, actor, subject, method, issued_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
      [ Blob (Adapters.digest_bytes digest); Text audit_actor; Text subject; Text passkey_method; Int issued_at;
        Int expires_at ]
  in
  if changed = 1 then Ok () else Error (Sqlite "a recovery audit insert changed no row")

let issue_steps c ~subject =
  let* secret = fresh_secret () in
  let digest = Seuil.hash_token secret in
  let* observed_us =
    Result.map_error (fun error -> Clock_refusal error) (Recovery_clock.observe c)
  in
  let created_at = observed_us / 1_000_000 in
  let expires_at = created_at + ttl_seconds in
  let grants = Adapters.Enrolment_grants.connect c in
  let* () =
    Adapters.Enrolment_grants.add grants ~digest ~subject ~method_:passkey_method
      ~expires_at:(Some (string_of_int expires_at))
    |> Result.map_error (fun error -> Unavailable error)
  in
  let* () = audit c ~digest ~subject ~issued_at:created_at ~expires_at
    |> Result.map_error (fun error -> Unavailable error) in
  Ok (secret, digest, created_at, expires_at)

let issue_on_connection c ~subject =
  let* () = Result.map_error (fun error -> Clock_refusal error) (Recovery_clock.preflight c) in
  let committed = Connection.immediate c (fun () ->
    Result.map (fun (secret, _, _, _) -> secret) (issue_steps c ~subject))
  in
  match committed with
  | Ok (Ok secret) -> Ok secret
  | Ok (Error error) -> Error error
  | Error error -> Error (Unavailable error)

let issue ~database ~subject =
  if String.length subject = 0 then Error Invalid_subject
  else
    let* location = Result.map_error (fun error -> Path_refusal error) (Local_db.validate_existing ~path:database) in
    let* connection =
      match Local_db.open_current location with
      | Ok connection -> Ok connection
      | Error (Local_db.Schema_refusal refusal) -> Error (Schema_refusal refusal)
      | Error refusal -> Error (Path_refusal refusal)
    in
    (* [issue_on_connection] has either rolled its transaction back or made
       both rows durable before this best-effort resource release.  Do not
       turn a post-commit close failure into a reported issuance failure: that
       would claim no grant was issued while leaving a durable grant/audit
       pair behind. *)
    Fun.protect ~finally:(fun () ->
      try ignore (Connection.close connection) with Sys.Break | Out_of_memory -> ())
      (fun () -> issue_on_connection connection ~subject)
