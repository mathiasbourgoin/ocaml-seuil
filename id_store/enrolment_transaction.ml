open Connection

type t = { location : Local_db.location; relying_party : Seuil.relying_party }
type begin_result = { handle : string; challenge : string }

type error =
  | Invalid_configuration
  | Path_refusal of Local_db.error
  | Clock_refusal of Recovery_clock.error
  | Refused
  | Entropy_unavailable
  | Challenge_refused
  | Unavailable of Connection.error
  | Indeterminate of Connection.error

let error_message = function
  | Invalid_configuration -> "the local enrolment RP configuration is invalid"
  | Path_refusal error -> Local_db.error_message error
  | Clock_refusal error -> Recovery_clock.error_message error
  | Refused -> "local first-passkey enrolment refused"
  | Entropy_unavailable -> "local first-passkey entropy unavailable"
  | Challenge_refused -> "local first-passkey challenge refused"
  | Unavailable error -> Connection.error_message error
  | Indeterminate _ -> "local first-passkey redemption outcome is indeterminate; inspect the database before retry"

let valid_label label =
  let length = String.length label in
  length > 0 && length <= 63
  && label.[0] <> '-' && label.[length - 1] <> '-'
  && String.for_all (function 'a' .. 'z' | '0' .. '9' | '-' -> true | _ -> false) label

let valid_rp_id rp_id =
  String.length rp_id > 0 && String.length rp_id <= 253
  && List.for_all valid_label (String.split_on_char '.' rp_id)

let configure location ~rp_id ~origin =
  if valid_rp_id rp_id && origin = "https://" ^ rp_id then
    Ok { location; relying_party = { Seuil.rp_id; origin; require_user_verification = true } }
  else Error Invalid_configuration

let ( let* ) = Result.bind
let unavailable result = Result.map_error (fun error -> Unavailable error) result
let clock result = Result.map_error (fun error -> Clock_refusal error) result
let generator = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let fresh_handle () =
  try Ok (Mirage_crypto_rng.generate ~g:generator 32)
  with Unix.Unix_error _ | Failure _ -> Error Entropy_unavailable

let hash secret = Adapters.digest_bytes (Seuil.hash_token secret)

let scope_live ~mono_ns = function
  | None -> Ok ()
  | Some scope ->
    if Int64.compare (mono_ns ())
        (Sealed_prelogin.context_expires_ns scope) < 0 then Ok ()
    else Error Refused

let scoped_transaction c ~mono_ns browser f =
  match browser with
  | None -> Connection.joined c f
  | Some _ -> Connection.immediate ~before_commit:(fun () -> scope_live ~mono_ns browser) c f

(* The grant probe is not itself authority. A generic Seuil grant can exist
   without a local issuance audit; that second check is mandatory below. *)
let grant_row c ~grant_hash ~now =
  let* rows = unavailable (Connection.select c
    "SELECT subject, method, expires_at FROM enrolment_grants \
     WHERE grant_hash = ?1 AND redeemed = 0"
    [ Blob grant_hash ]) in
  match rows with
  | [ [ Some subject; Some method_; Some raw_expiry ] ] ->
    (match int_of_string_opt raw_expiry with
    | Some expiry when subject <> "" && method_ = Local_recovery.passkey_method
        && raw_expiry = string_of_int expiry && now < float_of_int expiry ->
      Ok (subject, expiry)
    | _ -> Error Refused)
  | _ -> Error Refused

(* Exact-hash local issuance proof. Unlike the generic grant probe above,
   missing or divergent audit data always refuses, even for a live grant. *)
let require_local_audit c ~grant_hash ~subject ~expiry =
  let* rows = unavailable (Connection.select c
    "SELECT actor, subject, method, issued_at, expires_at FROM recovery_audit WHERE grant_hash = ?1"
    [ Blob grant_hash ]) in
  match rows with
  | [ [ Some actor; Some audited_subject; Some method_; Some issued; Some audited_expiry ] ] ->
    (match int_of_string_opt issued, int_of_string_opt audited_expiry with
    | Some issued, Some audited
      when actor = Local_recovery.audit_actor && audited_subject = subject
        && method_ = Local_recovery.passkey_method && audited = expiry
        && issued >= 0 && expiry >= issued && expiry - issued = Local_recovery.ttl_seconds -> Ok ()
    | _ -> Error Refused)
  | _ -> Error Refused

let not_invalidated c grant_hash =
  let* rows = unavailable (Connection.select c
    "SELECT count(*) FROM recovery_migration_invalidations WHERE grant_hash = ?1"
    [ Blob grant_hash ]) in
  match rows with [ [ Some "0" ] ] -> Ok () | _ -> Error Refused

let no_active_passkey c subject =
  let* rows = unavailable (Connection.select c
    "SELECT count(*) FROM credentials WHERE subject = ?1 AND method = 'passkey' AND active = 1"
    [ Text subject ]) in
  match rows with [ [ Some "0" ] ] -> Ok () | _ -> Error Refused

let one_context_slot c ~grant_hash ~now =
  let* _ = unavailable (Connection.run c
    "UPDATE enrolment_contexts SET closed_at = ?1, close_reason = 'expired' \
     WHERE grant_hash = ?2 AND closed_at IS NULL AND expires_at <= ?1"
    [ Real now; Blob grant_hash ]) in
  let* rows = unavailable (Connection.select c
    "SELECT count(*) FROM enrolment_contexts WHERE grant_hash = ?1 AND closed_at IS NULL"
    [ Blob grant_hash ]) in
  match rows with [ [ Some "0" ] ] -> Ok () | _ -> Error Refused

let insert_context c t ~grant_hash ~subject ~handle ~challenge ~now ~expires_at ~browser =
  let* changed = unavailable (Connection.run c
    "INSERT INTO enrolment_contexts \
     (handle_hash, grant_hash, challenge_hash, subject, rp_id, origin, require_uv, created_at, expires_at, browser_scope_hash) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9)"
    [ Blob (hash handle); Blob grant_hash; Blob (hash challenge); Text subject;
      Text t.relying_party.rp_id; Text t.relying_party.origin; Real now; Real expires_at;
      (match browser with None -> Null | Some scope -> Blob (Sealed_prelogin.context_hash scope)) ]) in
  if changed = 1 then Ok () else Error Refused

let require_bootstrap_access c ~grant_hash ~bootstrap =
  if bootstrap then Ok ()
  else
    let* rows = unavailable (Connection.select c
      "SELECT count(*) FROM owner_bootstrap_audit WHERE grant_hash = ?1 AND event = 'approved'"
      [ Blob grant_hash ]) in
    match rows with [ [ Some "0" ] ] -> Ok () | _ -> Error Refused

let begin_internal c t ~bootstrap ~replacement ~grant_secret ~browser ~mono_ns =
  let grant_hash = hash grant_secret in
  let committed = scoped_transaction c ~mono_ns browser (fun () ->
    let* observed_us = clock (Recovery_clock.observe c) in
    let* () = scope_live ~mono_ns browser in
    let now = float_of_int observed_us /. 1_000_000. in
    let* () = require_bootstrap_access c ~grant_hash ~bootstrap in
    let* subject, grant_expiry = grant_row c ~grant_hash ~now in
    let* () = require_local_audit c ~grant_hash ~subject ~expiry:grant_expiry in
    let* () = not_invalidated c grant_hash in
    let* () = if replacement then Ok () else no_active_passkey c subject in
    let* () = one_context_slot c ~grant_hash ~now in
    let* handle = fresh_handle () in
    let* challenge =
      match Webauthn.issue c ~relying_party:t.relying_party ~now ~ttl:60. with
      | Ok challenge -> Ok challenge
      | Error _ -> Error Challenge_refused in
    let expires_at = min (float_of_int grant_expiry) (now +. 60.) in
    if expires_at <= now then Error Refused
    else
      let* () = insert_context c t ~grant_hash ~subject ~handle ~challenge ~now ~expires_at ~browser in
      Ok { handle; challenge }) in
  match committed with
  | Ok (Ok result) -> Ok result
  | Ok (Error error) -> Error error
  | Error error -> Error (Unavailable error)

let begin_on_connection c t ~bootstrap ~grant_secret =
  begin_internal c t ~bootstrap ~replacement:false ~grant_secret ~browser:None
    ~mono_ns:(fun () -> 0L)
let begin_replacement_on_connection c t ~grant_secret =
  begin_internal c t ~bootstrap:false ~replacement:true ~grant_secret ~browser:None
    ~mono_ns:(fun () -> 0L)

let begin_ t ~grant_secret =
  let* c = Result.map_error (fun error -> Path_refusal error) (Local_db.open_current t.location) in
  Fun.protect ~finally:(fun () ->
    try ignore (Connection.close c) with Sys.Break | Out_of_memory -> ()) (fun () ->
    let* _ = clock (Recovery_clock.read c) in
    begin_on_connection c t ~bootstrap:false ~grant_secret)

let begin_browser t ~grant_secret ~browser ~mono_ns =
  let* c = Result.map_error (fun error -> Path_refusal error) (Local_db.open_current t.location) in
  Fun.protect ~finally:(fun () ->
    try ignore (Connection.close c) with Sys.Break | Out_of_memory -> ()) (fun () ->
    let* _ = clock (Recovery_clock.read c) in
    let* () = Result.map_error (fun _ -> Refused)
      (Consumed_scope.unused c ~scope_hash:(Sealed_prelogin.context_hash browser)) in
    begin_internal c t ~bootstrap:false ~replacement:false ~grant_secret
      ~browser:(Some browser) ~mono_ns)

type context = { handle_hash : string; challenge_hash : string; created_at : float; expires_at : float }

let live_context c t ~grant_hash ~subject ~context_handle ~now ~browser =
  let handle_hash = hash context_handle in
  let* rows = unavailable (Connection.select c
    "SELECT challenge_hash, subject, rp_id, origin, require_uv, created_at, expires_at, browser_scope_hash \
     FROM enrolment_contexts WHERE handle_hash = ?1 AND grant_hash = ?2 AND closed_at IS NULL"
    [ Blob handle_hash; Blob grant_hash ]) in
  match rows with
  | [ [ Some challenge_hash; Some stored_subject; Some rp_id; Some origin;
        Some uv; Some created; Some expires; stored_scope ] ] ->
    (match float_of_string_opt created, float_of_string_opt expires with
    | Some created_at, Some expires_at
      when String.length challenge_hash = 32 && stored_subject = subject
        && rp_id = t.relying_party.rp_id && origin = t.relying_party.origin
        && uv = "1" && stored_scope = Option.map Sealed_prelogin.context_hash browser
        && Float.is_finite created_at && Float.is_finite expires_at
        && created_at <= now && now < expires_at && created_at < expires_at ->
      Ok { handle_hash; challenge_hash; created_at; expires_at }
    | _ -> Error Refused)
  | _ -> Error Refused

(* The selected context is the only challenge this reader can expose or
   consume. Its SQL reads use the enclosing Finish connection and every
   returned hash is compared with the presented digest before the existing
   challenge-store signature can receive that digest. *)
let scoped_challenge_storage c t ~context ~now =
  let failure = ref None in
  let read sql values =
    match Connection.select c sql values with
    | Ok rows -> rows
    | Error error -> failure := Some error; [] in
  let module Store = struct
    type challenge_ref = string
    type binding = Seuil.relying_party

    let find presented =
      match read
        "SELECT challenge_hash, rp_id, origin, require_uv, issued_at, expires_at \
         FROM webauthn_challenges WHERE challenge_hash = ?1"
        [ Blob context.challenge_hash ] with
      | [ [ Some stored_hash; Some rp_id; Some origin; Some uv;
            Some issued; Some expires ] ] ->
        (match float_of_string_opt issued, float_of_string_opt expires with
        | Some issued_at, Some expiry
          when String.length stored_hash = 32 && stored_hash = context.challenge_hash
            && Seuil.token_digest_matches_stored_bytes presented ~stored_hash
            && rp_id = t.relying_party.rp_id && origin = t.relying_party.origin
            && uv = "1" && Float.is_finite issued_at && Float.is_finite expiry
            && issued_at = context.created_at && issued_at <= now
            && expiry > now && expiry >= context.expires_at ->
          Some (stored_hash, t.relying_party, presented)
        | _ -> None)
      | _ -> None

    let expiry reference =
      if reference <> context.challenge_hash then None
      else
        match read
          "SELECT expires_at FROM webauthn_challenges WHERE challenge_hash = ?1"
          [ Blob context.challenge_hash ] with
        | [ [ Some raw ] ] ->
          (match float_of_string_opt raw with
          | Some expiry when Float.is_finite expiry && expiry >= context.expires_at -> Some expiry
          | _ -> None)
        | _ -> None

    let consume_challenge reference =
      if reference <> context.challenge_hash then Seuil.Not_consumed
      else
        match Connection.run c
          "UPDATE webauthn_challenges SET consumed_at = ?1 WHERE challenge_hash = ?2 \
           AND consumed_at IS NULL AND issued_at <= ?1 AND expires_at > ?1 \
           AND abs(issued_at) <= ?3 AND abs(expires_at) <= ?3"
          [ Real now; Blob context.challenge_hash; Real max_float ] with
        | Ok 1 -> Seuil.Consumed
        | Ok _ -> Seuil.Not_consumed
        | Error error -> failure := Some error; Seuil.Not_consumed
  end in
  ((module Store : Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string), failure)

let close_context c ~grant_hash ~context ~now =
  let* changed = unavailable (Connection.run c
    "UPDATE enrolment_contexts SET closed_at = ?1, close_reason = 'redeemed' \
     WHERE handle_hash = ?2 AND grant_hash = ?3 AND challenge_hash = ?4 \
       AND closed_at IS NULL AND expires_at > ?1"
    [ Real now; Blob context.handle_hash; Blob grant_hash; Blob context.challenge_hash ]) in
  if changed = 1 then Ok () else Error Refused

let record_redemption c ~grant_hash ~context ~subject ~now =
  let* changed = unavailable (Connection.run c
    "INSERT INTO recovery_redemptions \
     (grant_hash, context_hash, subject, method, actor, committed_at) \
     VALUES (?1, ?2, ?3, 'passkey', 'host-operator', ?4)"
    [ Blob grant_hash; Blob context.handle_hash; Text subject; Real now ]) in
  if changed = 1 then Ok () else Error Refused

let finish_internal c t ~bootstrap ~old_credential ~grant_secret ~context_handle ~response ~browser ~mono_ns =
  let grant_digest = Seuil.hash_token grant_secret in
  let grant_hash = Adapters.digest_bytes grant_digest in
  match scoped_transaction c ~mono_ns browser (fun () ->
      let* observed_us = clock (Recovery_clock.observe c) in
      let* () = scope_live ~mono_ns browser in
      let now = float_of_int observed_us /. 1_000_000. in
      let* () = require_bootstrap_access c ~grant_hash ~bootstrap in
      let* subject, grant_expiry = grant_row c ~grant_hash ~now in
      let* () = require_local_audit c ~grant_hash ~subject ~expiry:grant_expiry in
      let* () = not_invalidated c grant_hash in
      let* context = live_context c t ~grant_hash ~subject ~context_handle ~now ~browser in
      let* () = if context.expires_at <= float_of_int grant_expiry then Ok () else Error Refused in
      let* () = match old_credential with None -> no_active_passkey c subject | Some _ -> Ok () in
      let challenge_store, challenge_failure = scoped_challenge_storage c t ~context ~now in
      let grants = Adapters.Enrolment_grants.connect c in
      let registration_failure = ref None in
      let register () =
        match Seuil.registration_ceremony_read challenge_store t.relying_party response now with
        | Error _ -> registration_failure := Some Challenge_refused; Error ()
        | Ok enrolled ->
          (match old_credential with
          | Some old when old = enrolled.credential_id -> registration_failure := Some Refused; Error ()
          | Some _ -> (match Passkey.register c ~subject enrolled with
            | Ok () -> Ok enrolled.credential_id
            | Error error -> registration_failure := Some (Unavailable error); Error ())
          | None -> match Passkey.register_first c ~subject enrolled with
          | Ok Passkey.Registered -> Ok enrolled.credential_id
          | Ok Passkey.Active_passkey_exists -> registration_failure := Some Refused; Error ()
          | Error error -> registration_failure := Some (Unavailable error); Error ()) in
      let credential_store = Adapters.Credentials.storage c in
      let redemption = Seuil.redeem_enrolment_grant
        (module Adapters.Enrolment_grants) credential_store
        ~now ~subject ~method_:Local_recovery.passkey_method ~token_digest:grant_digest
        ~register ~credential_subject:subject ~old_credential grants in
      let* credential_id =
        match Adapters.Enrolment_grants.failure grants, !challenge_failure, redemption with
        | Some error, _, _ | _, Some error, _ -> Error (Unavailable error)
        | None, None, Error _ -> Error (Option.value !registration_failure ~default:Refused)
        | None, None, Ok { credential; revocation = Seuil.No_old_credential }
          when Option.is_none old_credential -> Ok credential
        | None, None, Ok { credential; revocation = Seuil.Old_credential_revoked }
          when Option.is_some old_credential -> Ok credential
        | None, None, Ok _ -> Error Refused in
      let* () = close_context c ~grant_hash ~context ~now in
      let* () = record_redemption c ~grant_hash ~context ~subject ~now in
      let* () = match browser with
        | None -> Ok ()
        | Some scope -> Result.map_error (fun _ -> Refused)
            (Consumed_scope.insert c
               ~scope_hash:(Sealed_prelogin.context_hash scope)
               ~key_id:(Sealed_prelogin.context_key_id scope)
               ~expires_ns:(Sealed_prelogin.context_expires_ns scope)) in
      Ok credential_id) with
  | Ok (Ok credential_id) -> Ok credential_id
  | Ok (Error error) -> Error error
  | Error error -> Error (Indeterminate error)

let finish_on_connection c t ~bootstrap ~grant_secret ~context_handle ~response =
  finish_internal c t ~bootstrap ~old_credential:None ~grant_secret ~context_handle
    ~response ~browser:None ~mono_ns:(fun () -> 0L)
let finish_replacement_on_connection c t ~old_credential ~grant_secret ~context_handle ~response =
  finish_internal c t ~bootstrap:false ~old_credential:(Some old_credential)
    ~grant_secret ~context_handle ~response ~browser:None ~mono_ns:(fun () -> 0L)

let finish t ~grant_secret ~context_handle ~response =
  let* c = Result.map_error (fun error -> Path_refusal error) (Local_db.open_current t.location) in
  Fun.protect ~finally:(fun () ->
    try ignore (Connection.close c) with Sys.Break | Out_of_memory -> ()) (fun () ->
    let* _ = clock (Recovery_clock.read c) in
    finish_on_connection c t ~bootstrap:false ~grant_secret ~context_handle ~response)

let finish_browser t ~grant_secret ~context_handle ~response ~browser ~mono_ns =
  let* c = Result.map_error (fun error -> Path_refusal error) (Local_db.open_current t.location) in
  Fun.protect ~finally:(fun () ->
    try ignore (Connection.close c) with Sys.Break | Out_of_memory -> ()) (fun () ->
    let* _ = clock (Recovery_clock.read c) in
    finish_internal c t ~bootstrap:false ~old_credential:None ~grant_secret
      ~context_handle ~response ~browser:(Some browser) ~mono_ns)
