(* Durable owner replacement, exact receipts and context-owned grant custody. *)
open Connection
type slot = { operation : int64; grant : string; expires_at : int; custody_deadline : Mtime.t }
type t = { location : Local_db.location; epoch : int64; owner : Domain.id;
  subject : string; rp_id : string; origin : string;
  enrolment : Enrolment_transaction.t;
  mono_clock : unit -> Mtime.t;
  mutable slot : slot option; mutable closed : bool }
type operation_id = int64
type approval = { binding : string; csrf : string }
type begin_result = { context : string; challenge : string; rp_id : string;
  rp_name : string; user_id : string; user_name : string; user_display_name : string }
type error = Invalid_configuration | Refused | Entropy_unavailable |
  Path_refused | Clock_refused | Store_unavailable | Indeterminate
type pending_stage = Approved | Begun
type terminal_reason = Expired | Cancelled | Custody_replaced
type status = Unknown | Prepared | Pending of { expires_at : int; stage : pending_stage }
  | Custody_lost | Completed of { completed_at : int; active_passkeys : int }
  | Terminal of terminal_reason
let operation_id_of_string value =
  match Int64.of_string_opt value with
  | Some id when id > 0L && String.length value <= 19 && Int64.to_string id = value -> Ok id
  | _ -> Error Refused
let operation_id_to_string = Int64.to_string
let ( let* ) = Result.bind
let db result = Result.map_error (fun _ -> Store_unavailable) result
let within_deadline mono_clock = function
  | None -> Ok ()
  | Some deadline -> (try if Mtime.compare (mono_clock ()) deadline < 0
    then Ok () else Error Refused with _ -> Error Clock_refused)
let with_location ?deadline ?(guard=fun () -> Ok ()) ~mono_clock location f =
  let* () = within_deadline mono_clock deadline in
  let* c = Result.map_error (fun _ -> Path_refused) (Local_db.open_current location) in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    let* () = Result.map_error (fun _ -> Clock_refused) (Recovery_clock.preflight c) in
    match Connection.immediate c (fun () ->
      let* () = within_deadline mono_clock deadline in
      let* () = guard () in
      let* observed = Result.map_error (fun _ -> Clock_refused) (Recovery_clock.observe c) in
      let* value = f c (observed / 1_000_000) in
      let* () = within_deadline mono_clock deadline in
      let* () = guard () in Ok value) with
    | Ok (Ok value) -> (match Result.bind (within_deadline mono_clock deadline) guard with
      | Ok () -> Ok value | Error _ -> Error Indeterminate)
    | Ok (Error error) -> Error error | Error _ -> Error Indeterminate)
let current c t =
  let* rows = db (Connection.select c
    "SELECT custody_epoch FROM owner_replacement_config WHERE id = 1" []) in
  match rows with
  | [[Some raw]] when Int64.of_string_opt raw = Some t.epoch -> Ok ()
  | _ -> Error Refused
let with_owned ?deadline ?(custody=true) t f =
  if t.closed || Domain.self () <> t.owner then Error Refused
  else
    let guard () = if not custody then Ok () else match t.slot with
      | None -> Ok () | Some slot -> within_deadline t.mono_clock (Some slot.custody_deadline) in
    let result = with_location ?deadline ~guard ~mono_clock:t.mono_clock t.location (fun c now -> let* () = current c t in f c now) in
    (match result with Error Indeterminate -> t.slot <- None | _ -> ());
    result
let audit c ~operation ~epoch ~event ~now =
  let* n = db (Connection.run c
    "INSERT INTO owner_replacement_audit (operation_id,custody_epoch,event,observed_at) VALUES (?1,?2,?3,?4)"
    [Text (Int64.to_string operation); Text (Int64.to_string epoch); Text event; Int now]) in
  if n = 1 then Ok () else Error Refused
let configure ?deadline ~mono_clock location ~owner_subject ~rp_id ~origin =
  let* enrolment = Result.map_error (fun _ -> Invalid_configuration)
    (Enrolment_transaction.configure location ~rp_id ~origin) in
  let* epoch = with_location ?deadline ~mono_clock location (fun c now ->
    let* sealed = db (Connection.query c
      "SELECT subject,rp_id,origin,closed_at FROM owner_bootstrap_state WHERE id = 1") in
    let* () = match sealed with
      | [[Some subject;Some rp;Some stored_origin;Some _]]
        when subject = owner_subject && rp = rp_id && stored_origin = origin -> Ok ()
      | _ -> Error Invalid_configuration in
    let* active = db (Connection.select c
      "SELECT count(*) FROM credentials WHERE subject = ?1 AND method = 'passkey' AND active = 1"
      [Text owner_subject]) in
    let* () = match active with
      | [[Some raw]] -> (match int_of_string_opt raw with Some n when n > 0 -> Ok () | _ -> Error Refused)
      | _ -> Error Refused in
    let* rows = db (Connection.query c
      "SELECT subject,rp_id,origin,custody_epoch FROM owner_replacement_config WHERE id = 1") in
    let* epoch = match rows with
      | [] ->
        let* _ = db (Connection.run c
          "INSERT INTO owner_replacement_config (id,subject,rp_id,origin,custody_epoch,next_operation) VALUES (1,?1,?2,?3,1,0)"
          [Text owner_subject;Text rp_id;Text origin]) in Ok 1L
      | [[Some subject;Some rp;Some stored_origin;Some raw]]
        when subject = owner_subject && rp = rp_id && stored_origin = origin ->
        (match Int64.of_string_opt raw with
        | Some previous when previous > 0L && previous < Int64.max_int ->
          let next = Int64.succ previous in
          let* n = db (Connection.run c
            "UPDATE owner_replacement_config SET custody_epoch = ?1 WHERE id = 1 AND custody_epoch = ?2"
            [Text (Int64.to_string next);Text (Int64.to_string previous)]) in if n = 1 then Ok next else Error Refused
        | _ -> Error Refused)
      | _ -> Error Invalid_configuration in
    let* pending = db (Connection.query c
      "SELECT operation_id,custody_epoch FROM owner_replacement_attempts WHERE stage IN ('prepared','approved','begun')") in
    let rec terminalize = function
      | [] -> Ok ()
      | [Some raw;Some old_epoch] :: rest ->
        (match Int64.of_string_opt raw,Int64.of_string_opt old_epoch with
        | Some operation,Some old_epoch ->
          let* _ = db (Connection.run c
            "UPDATE enrolment_grants SET redeemed = 1 WHERE grant_hash IN (SELECT grant_hash FROM owner_replacement_attempts WHERE operation_id = ?1)"
            [Text (Int64.to_string operation)]) in
          let* _ = db (Connection.run c
            "UPDATE enrolment_contexts SET closed_at = ?1,close_reason = 'cancelled' WHERE handle_hash IN (SELECT context_hash FROM owner_replacement_attempts WHERE operation_id = ?2) AND closed_at IS NULL"
            [Real (float_of_int now);Text (Int64.to_string operation)]) in
          let* _ = db (Connection.run c
            "UPDATE owner_replacement_attempts SET stage = 'terminal',terminal_at = ?1,terminal_reason = 'custody-replaced' WHERE operation_id = ?2"
            [Int now;Text (Int64.to_string operation)]) in
          let* () = audit c ~operation ~epoch:old_epoch ~event:"custody-replaced" ~now in
          terminalize rest
        | _ -> Error Refused)
      | _ -> Error Refused in
    let* () = terminalize pending in Ok epoch) in
  Ok {location;epoch;owner=Domain.self ();subject=owner_subject;rp_id;origin;
    enrolment;mono_clock;slot=None;closed=false}
let prepare ?deadline t = with_owned ?deadline t (fun c now ->
  let* pending = db (Connection.query c
    "SELECT count(*) FROM owner_replacement_attempts WHERE stage IN ('prepared','approved','begun')") in
  let* () = if pending = [[Some "0"]] then Ok () else Error Refused in
  let* rows = db (Connection.query c "SELECT next_operation FROM owner_replacement_config WHERE id = 1") in
  let* operation = match rows with
    | [[Some raw]] -> (match Int64.of_string_opt raw with
      | Some n when n >= 0L && n < Int64.max_int -> Ok (Int64.succ n)
      | _ -> Error Refused)
    | _ -> Error Refused in
  let* _ = db (Connection.run c "UPDATE owner_replacement_config SET next_operation = ?1 WHERE id = 1"
    [Text (Int64.to_string operation)]) in
  let* n = db (Connection.run c
    "INSERT INTO owner_replacement_attempts (operation_id,custody_epoch,prepared_at,stage) VALUES (?1,?2,?3,'prepared')"
    [Text (Int64.to_string operation);Text (Int64.to_string t.epoch);Int now]) in
  let* () = if n = 1 then Ok () else Error Refused in
  let* () = audit c ~operation ~epoch:t.epoch ~event:"prepared" ~now in
  Ok operation)
let hash value = Adapters.digest_bytes (Seuil.hash_token value)
let generator = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)
let fresh_bytes () =
  try Ok (Mirage_crypto_rng.generate ~g:generator 32) with _ -> Error Entropy_unavailable
let active_keys c t =
  let* rows = db (Connection.select c
    "SELECT credential_id,public_key FROM credentials WHERE subject = ?1 AND method = 'passkey' AND active = 1 ORDER BY credential_id LIMIT 65"
    [Text t.subject]) in
  let rec parse count acc = function
    | [] when count > 0 -> Ok (List.rev acc)
    | [Some id;Some key] :: rest when count < 64 -> parse (count+1) ((id,key)::acc) rest
    | _ -> Error Refused in
  parse 0 [] rows
let set_digest keys = hash (String.concat "" (List.map (fun (id,key) ->
  string_of_int (String.length id) ^ ":" ^ id ^ string_of_int (String.length key) ^ ":" ^ key) keys))
let recovery_error = function
  | Recovery_transaction.Randomness_unavailable -> Entropy_unavailable
  | Recovery_transaction.Clock_refusal _ -> Clock_refused
  | _ -> Store_unavailable
let approve ?deadline t ~operation_id =
  let candidate = ref None in
  let result = with_owned ?deadline t (fun c now ->
    let* rows = db (Connection.select c
      "SELECT stage,custody_epoch FROM owner_replacement_attempts WHERE operation_id = ?1"
      [Text (Int64.to_string operation_id)]) in
    let* () = if rows = [[Some "prepared";Some (Int64.to_string t.epoch)]] then Ok () else Error Refused in
    let* keys = active_keys c t in
    let* custody_deadline = try match Mtime.add_span (t.mono_clock ())
      (Mtime.Span.of_uint64_ns 600_000_000_000L) with
      | Some value -> Ok value | None -> Error Clock_refused
      with _ -> Error Clock_refused in
    let* binding = fresh_bytes () in let* csrf = fresh_bytes () in
    let* grant,digest,issued_at,expires_at = Result.map_error recovery_error
      (Recovery_transaction.issue_steps c ~subject:t.subject) in
    let* n = db (Connection.run c
      "UPDATE owner_replacement_attempts SET stage = 'approved',grant_hash = ?1,old_set_digest = ?2,binding_hash = ?3,csrf_hash = ?4,issued_at = ?5,expires_at = ?6 WHERE operation_id = ?7 AND custody_epoch = ?8 AND stage = 'prepared'"
      [Blob (Adapters.digest_bytes digest);Blob (set_digest keys);Blob (hash binding);Blob (hash csrf);
       Int issued_at;Int expires_at;Text (Int64.to_string operation_id);Text (Int64.to_string t.epoch)]) in
    let* () = if n = 1 then Ok () else Error Refused in
    let rec snapshot = function
      | [] -> Ok ()
      | (id,key)::rest ->
        let* n = db (Connection.run c
          "INSERT INTO owner_replacement_old_credentials (operation_id,credential_id,public_key_digest) VALUES (?1,?2,?3)"
          [Text (Int64.to_string operation_id);Blob id;Blob (hash key)]) in
        let* () = if n = 1 then Ok () else Error Refused in snapshot rest in
    let* () = snapshot keys in
    let* () = audit c ~operation:operation_id ~epoch:t.epoch ~event:"approved" ~now in
    candidate := Some {operation=operation_id;grant;expires_at;custody_deadline};
    t.slot <- !candidate;
    Ok {binding;csrf}) in
  (match result with Ok _ -> t.slot <- !candidate | Error _ when Option.is_some !candidate -> t.slot <- None | _ -> ());
  result
let enrolment_error = function
  | Enrolment_transaction.Entropy_unavailable -> Entropy_unavailable
  | Enrolment_transaction.Unavailable _ -> Store_unavailable
  | Enrolment_transaction.Indeterminate _ -> Indeterminate
  | Enrolment_transaction.Clock_refusal _ -> Clock_refused
  | _ -> Refused
let pending c t ~now ~operation_id ~binding ~csrf ~stage =
  let* slot = match t.slot with
    | Some slot when slot.operation = operation_id && now < slot.expires_at -> Ok slot
    | _ -> Error Refused in
  let* () = within_deadline t.mono_clock (Some slot.custody_deadline) in
  let* rows = db (Connection.select c
    "SELECT grant_hash,old_set_digest,binding_hash,csrf_hash,expires_at FROM owner_replacement_attempts WHERE operation_id = ?1 AND custody_epoch = ?2 AND stage = ?3"
    [Text (Int64.to_string operation_id);Text (Int64.to_string t.epoch);Text stage]) in
  let* digest = match rows with
    | [[Some grant;Some digest;Some bound;Some csrf_hash;Some expiry]]
      when String.length binding = 32 && String.length csrf = 32
        && Seuil.token_digest_matches_stored_bytes (Seuil.hash_token slot.grant) ~stored_hash:grant
        && Seuil.token_digest_matches_stored_bytes (Seuil.hash_token binding) ~stored_hash:bound
        && Seuil.token_digest_matches_stored_bytes (Seuil.hash_token csrf) ~stored_hash:csrf_hash
        && int_of_string_opt expiry = Some slot.expires_at -> Ok digest
    | _ -> Error Refused in
  let* keys = active_keys c t in
  let* () = if set_digest keys = digest then Ok () else Error Refused in
  let* saved = db (Connection.select c
    "SELECT credential_id,public_key_digest FROM owner_replacement_old_credentials WHERE operation_id = ?1 ORDER BY credential_id"
    [Text (Int64.to_string operation_id)]) in
  let* () = if saved = List.map (fun (id,key) -> [Some id;Some (hash key)]) keys then Ok () else Error Refused in
  Ok (slot,keys)
let begin_ ?deadline t ~operation_id ~binding ~csrf = with_owned ?deadline t (fun c now ->
  let* slot,_ = pending c t ~now ~operation_id ~binding ~csrf ~stage:"approved" in
  let* begun = Result.map_error enrolment_error
    (Enrolment_transaction.begin_replacement_on_connection c t.enrolment ~grant_secret:slot.grant) in
  let* n = db (Connection.run c
    "UPDATE owner_replacement_attempts SET stage = 'begun',context_hash = ?1 WHERE operation_id = ?2 AND custody_epoch = ?3 AND stage = 'approved'"
    [Blob (hash begun.handle);Text (Int64.to_string operation_id);Text (Int64.to_string t.epoch)]) in
  let* () = if n = 1 then Ok () else Error Refused in
  let* () = audit c ~operation:operation_id ~epoch:t.epoch ~event:"begun" ~now in
  Ok {context=begun.handle;challenge=begun.challenge;rp_id=t.rp_id;
    rp_name="Local identity";user_id=begun.handle;user_name="owner";user_display_name="Owner"})
let finish ?deadline t ~operation_id ~binding ~csrf ~context ~response =
  let result = with_owned ?deadline t (fun c now ->
    let* slot,keys = pending c t ~now ~operation_id ~binding ~csrf ~stage:"begun" in
    let* rows = db (Connection.select c
      "SELECT context_hash FROM owner_replacement_attempts WHERE operation_id = ?1"
      [Text (Int64.to_string operation_id)]) in
    let* () = if String.length context = 32 && rows = [[Some (hash context)]] then Ok () else Error Refused in
    let* first,rest = match keys with (first,_)::rest -> Ok (first,rest) | _ -> Error Refused in
    let* credential = Result.map_error enrolment_error
      (Enrolment_transaction.finish_replacement_on_connection c t.enrolment ~old_credential:first
        ~grant_secret:slot.grant ~context_handle:context ~response) in
    let* () = if List.exists (fun (old,_) -> old = credential) keys then Error Refused else Ok () in
    let module Credentials = (val Adapters.Credentials.storage c) in
    let rec revoke = function
      | [] -> Ok ()
      | (id,_)::rest -> (match Credentials.revoke_credential t.subject id with
        | Ok Seuil.Revoked -> revoke rest | _ -> Error Refused) in
    let* () = revoke rest in
    let* counts = db (Revocation_transaction.steps c ~subject:t.subject) in
    let* n = db (Connection.run c
      "UPDATE owner_replacement_attempts SET stage = 'completed',terminal_at = ?1,terminal_reason = 'completed' WHERE operation_id = ?2 AND custody_epoch = ?3 AND stage = 'begun'"
      [Int now;Text (Int64.to_string operation_id);Text (Int64.to_string t.epoch)]) in
    let* () = if n = 1 then Ok () else Error Refused in
    let* n = db (Connection.run c
      "INSERT INTO owner_replacement_audit (operation_id,custody_epoch,event,observed_at,old_passkeys,sessions,refresh_families,authorization_codes,runner_sessions,runner_credentials,runner_registrations,active_passkeys) VALUES (?1,?2,'completed',?3,?4,?5,?6,?7,?8,?9,?10,1)"
      [Text (Int64.to_string operation_id);Text (Int64.to_string t.epoch);Int now;Int (List.length keys);
       Int counts.sessions;Int counts.refresh_families;Int counts.authorization_codes;
       Int counts.runner_sessions;Int counts.runner_credentials;Int counts.runner_registrations]) in
    if n = 1 then Ok () else Error Refused) in
  (match result with Ok () -> t.slot <- None | _ -> ());
  result
let status location ~operation_id =
  let* c = Result.map_error (fun _ -> Path_refused) (Local_db.open_current location) in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    let* rows = db (Connection.select c
      "SELECT a.stage,a.expires_at,a.terminal_at,a.terminal_reason,a.custody_epoch,c.custody_epoch,(SELECT active_passkeys FROM owner_replacement_audit WHERE operation_id = a.operation_id AND event = 'completed') FROM owner_replacement_attempts a JOIN owner_replacement_config c ON c.id = 1 WHERE a.operation_id = ?1"
      [Text (Int64.to_string operation_id)]) in
    match rows with
    | [] -> Ok Unknown
    | [[Some "completed";_;Some time;Some "completed";_;_;Some count]] ->
      (match int_of_string_opt time,int_of_string_opt count with
      | Some completed_at,Some active_passkeys -> Ok (Completed {completed_at;active_passkeys})
      | _ -> Error Refused)
    | [[Some "terminal";_;_;Some reason;_;_;_]] ->
      (match reason with
      | "expired" -> Ok (Terminal Expired) | "cancelled" -> Ok (Terminal Cancelled)
      | "custody-replaced" -> Ok (Terminal Custody_replaced) | _ -> Error Refused)
    | [[Some stage;expiry;_;_;Some epoch;Some current;_]] ->
      if epoch <> current then Ok Custody_lost
      else (match stage,Option.bind expiry int_of_string_opt with
      | "prepared",None -> Ok Prepared
      | "approved",Some expires_at -> Ok (Pending {expires_at;stage=Approved})
      | "begun",Some expires_at -> Ok (Pending {expires_at;stage=Begun})
      | _ -> Error Refused)
    | _ -> Error Refused)
let cleanup c t ~now ~reason ~expired_only =
  let* rows = db (Connection.select c
    "SELECT operation_id,expires_at FROM owner_replacement_attempts WHERE custody_epoch = ?1 AND stage IN ('prepared','approved','begun')"
    [Text (Int64.to_string t.epoch)]) in
  match rows with
  | [] -> Ok ()
  | [[Some raw;expiry]] ->
    if expired_only && (match Option.bind expiry int_of_string_opt with
      | Some expiry -> now < expiry | None -> true) then Ok ()
    else
      let* operation = operation_id_of_string raw in
      let* _ = db (Connection.run c
        "UPDATE enrolment_grants SET redeemed = 1 WHERE grant_hash IN (SELECT grant_hash FROM owner_replacement_attempts WHERE operation_id = ?1)"
        [Text raw]) in
      let* _ = db (Connection.run c
        "UPDATE enrolment_contexts SET closed_at = ?1,close_reason = 'cancelled' WHERE handle_hash IN (SELECT context_hash FROM owner_replacement_attempts WHERE operation_id = ?2) AND closed_at IS NULL"
        [Real (float_of_int now);Text raw]) in
      let* n = db (Connection.run c
        "UPDATE owner_replacement_attempts SET stage = 'terminal',terminal_at = ?1,terminal_reason = ?2 WHERE operation_id = ?3 AND custody_epoch = ?4 AND stage IN ('prepared','approved','begun')"
        [Int now;Text reason;Text raw;Text (Int64.to_string t.epoch)]) in
      let* () = if n = 1 then Ok () else Error Refused in
      audit c ~operation ~epoch:t.epoch ~event:reason ~now
  | _ -> Error Refused
let expire_pending ?deadline t =
  let expired = ref false in
  let result = with_owned ?deadline ~custody:false t (fun c now ->
    let* mono_expired = match t.slot with None -> Ok false | Some slot ->
      (match within_deadline t.mono_clock (Some slot.custody_deadline) with
      | Ok () -> Ok false | Error Refused -> Ok true | Error error -> Error error) in
    let* () = cleanup c t ~now ~reason:"expired" ~expired_only:(not mono_expired) in
    expired := mono_expired || (match t.slot with Some slot -> now >= slot.expires_at | None -> false);
    Ok ()) in
  (match result with Ok () when !expired -> t.slot <- None | _ -> ());
  result
let close ?deadline t =
  if t.closed && Domain.self () = t.owner then Ok ()
  else
    let result = with_owned ?deadline ~custody:false t (fun c now -> cleanup c t ~now ~reason:"cancelled" ~expired_only:false) in
    if Domain.self () = t.owner then (t.slot <- None;t.closed <- true);
    result
