open Connection

type slot = { grant : string; expires_at : int }
type t = {
  location : Local_db.location;
  enrolment : Enrolment_transaction.t;
  subject : string;
  rp_id : string;
  origin : string;
  owner : Domain.id;
  mutable slot : slot option;
  mutable closed : bool;
}
type approval = { binding : string; csrf : string }
type begin_result = { context : string; challenge : string }
type error = Invalid_configuration | Refused | Entropy_unavailable
           | Path_refused | Clock_refused | Store_unavailable | Indeterminate

let error_message = function
  | Invalid_configuration -> "owner bootstrap configuration refused"
  | Refused -> "owner bootstrap refused"
  | Entropy_unavailable -> "owner bootstrap entropy unavailable"
  | Path_refused -> "owner bootstrap private store refused"
  | Clock_refused -> "owner bootstrap clock refused"
  | Store_unavailable -> "owner bootstrap store unavailable"
  | Indeterminate -> "owner bootstrap write outcome indeterminate"

let ( let* ) = Result.bind
let db result = Result.map_error (fun _ -> Store_unavailable) result
let hash secret = Adapters.digest_bytes (Seuil.hash_token secret)
let clock c = Result.map_error (fun _ -> Clock_refused) (Recovery_clock.observe c)
let owned_here t = Domain.self () = t.owner
let close t = if owned_here t then (t.slot <- None; t.closed <- true)

let with_connection t f =
  if not (owned_here t) || t.closed then Error Refused
  else
    let* c = Result.map_error (fun _ -> Path_refused) (Local_db.open_current t.location) in
    let completed = ref false in
    Fun.protect ~finally:(fun () ->
      if not !completed then t.slot <- None;
      (try ignore (Connection.close c) with Sys.Break | Out_of_memory -> ())) (fun () ->
      let* () = Result.map_error (fun _ -> Clock_refused) (Recovery_clock.preflight c) in
      let outcome = match Connection.immediate c (fun () ->
        let* observed = clock c in
        let now = observed / 1_000_000 in
        (match t.slot with Some slot when now >= slot.expires_at -> t.slot <- None | _ -> ());
        f c now observed) with
      | Ok result -> result
      | Error _ -> t.slot <- None; Error Indeterminate in
      completed := true;
      outcome)

let exact_state c t =
  let* rows = db (Connection.query c
    "SELECT subject, rp_id, origin, closed_at FROM owner_bootstrap_state WHERE id = 1") in
  match rows with
  | [[Some subject; Some rp_id; Some origin; None]]
    when subject = t.subject && rp_id = t.rp_id && origin = t.origin -> Ok ()
  | _ -> Error Refused

let no_history c t =
  let* rows = db (Connection.select c
    "SELECT count(*) FROM credentials WHERE subject = ?1" [Text t.subject]) in
  match rows with [[Some "0"]] -> Ok () | _ -> Error Refused

let check_available t =
  let result = with_connection t (fun c _now _observed_us ->
    let* () = exact_state c t in no_history c t) in
  (match result with Ok () -> () | Error _ -> if owned_here t then t.slot <- None);
  result

let audit c ~grant_hash ~event ~now =
  let* count = db (Connection.run c
    "INSERT INTO owner_bootstrap_audit (grant_hash, event, observed_at) VALUES (?1, ?2, ?3)"
    [Blob grant_hash; Text event; Int now]) in
  if count = 1 then Ok () else Error Refused

let terminalize c ~now ~observed_us ~reason =
  let* rows = db (Connection.select c
    "SELECT grant_hash FROM owner_bootstrap_pending WHERE id = 1 AND terminal_at IS NULL" []) in
  match rows with
  | [] -> Ok ()
  | [[Some grant_hash]] ->
    let* _ = db (Connection.run c
      "UPDATE enrolment_grants SET redeemed = 1 WHERE grant_hash = ?1" [Blob grant_hash]) in
    let* _ = db (Connection.run c
      "UPDATE enrolment_contexts SET closed_at = ?1, close_reason = 'cancelled' \
       WHERE grant_hash = ?2 AND closed_at IS NULL"
      [Real (float_of_int observed_us /. 1_000_000.); Blob grant_hash]) in
    let* count = db (Connection.run c
      "UPDATE owner_bootstrap_pending SET terminal_at = ?1, terminal_reason = ?2 \
       WHERE id = 1 AND terminal_at IS NULL" [Int now; Text reason]) in
    if count <> 1 then Error Refused else audit c ~grant_hash ~event:reason ~now
  | _ -> Error Refused

let configure location ~owner_subject ~rp_id ~origin =
  if owner_subject = "" || String.length owner_subject > 256 ||
     not (String.for_all (fun c -> Char.code c >= 33 && Char.code c <= 126) owner_subject)
  then Error Invalid_configuration
  else
    let* enrolment = Result.map_error (fun _ -> Invalid_configuration)
      (Enrolment_transaction.configure location ~rp_id ~origin) in
    let t = {location; enrolment; subject = owner_subject; rp_id; origin;
      owner = Domain.self (); slot = None; closed = false} in
    let* () = with_connection t (fun c now observed_us ->
      let* rows = db (Connection.query c
        "SELECT subject, rp_id, origin FROM owner_bootstrap_state WHERE id = 1") in
      let* () = match rows with
      | [] ->
        let* count = db (Connection.run c
          "INSERT INTO owner_bootstrap_state (id, subject, rp_id, origin, closed_at, close_reason) \
           SELECT 1, ?1, ?2, ?3, \
           CASE WHEN EXISTS (SELECT 1 FROM credentials WHERE subject = ?1) THEN ?4 ELSE NULL END, \
           CASE WHEN EXISTS (SELECT 1 FROM credentials WHERE subject = ?1) THEN 'preexisting-credential' ELSE NULL END"
          [Text owner_subject; Text rp_id; Text origin; Int now]) in
        if count = 1 then Ok () else Error Refused
      | [[Some subject; Some stored_rp; Some stored_origin]]
        when subject = owner_subject && stored_rp = rp_id && stored_origin = origin -> Ok ()
      | _ -> Error Invalid_configuration in
      let* _ = db (Connection.run c
        "UPDATE owner_bootstrap_state SET closed_at = ?1, close_reason = 'preexisting-credential' \
         WHERE id = 1 AND closed_at IS NULL AND EXISTS (SELECT 1 FROM credentials WHERE subject = ?2)"
        [Int now; Text owner_subject]) in
      terminalize c ~now ~observed_us ~reason:"restart-invalidated") in
    Ok t

let expire t c now observed_us =
  let* rows = db (Connection.query c
    "SELECT expires_at FROM owner_bootstrap_pending WHERE id = 1 AND terminal_at IS NULL") in
  match rows with
  | [] -> Ok ()
  | [[Some raw]] ->
    (match int_of_string_opt raw with
    | Some expiry when now >= expiry ->
      t.slot <- None; terminalize c ~now ~observed_us ~reason:"expired"
    | Some _ -> Ok ()
    | None -> Error Refused)
  | _ -> Error Refused

let expire_pending t =
  let result = with_connection t (fun c now observed_us -> expire t c now observed_us) in
  (match result with Ok () -> () | Error _ -> if owned_here t then t.slot <- None);
  result

let recovery_error = function
  | Recovery_transaction.Randomness_unavailable -> Entropy_unavailable
  | Recovery_transaction.Clock_refusal _ -> Clock_refused
  | _ -> Store_unavailable

let approve t =
  let candidate = ref None in
  let result = with_connection t (fun c now observed_us ->
    let* () = exact_state c t in
    let* () = no_history c t in
    let* () = expire t c now observed_us in
    let* rows = db (Connection.query c
      "SELECT count(*) FROM owner_bootstrap_pending WHERE terminal_at IS NULL") in
    let* () = if rows = [[Some "0"]] then Ok () else Error Refused in
    let* binding = Result.map_error recovery_error (Recovery_transaction.fresh_secret ()) in
    let* csrf = Result.map_error recovery_error (Recovery_transaction.fresh_secret ()) in
    let* grant, digest, issued_at, expires_at =
      Result.map_error recovery_error (Recovery_transaction.issue_steps c ~subject:t.subject) in
    let grant_hash = Adapters.digest_bytes digest in
    let* _ = db (Connection.run c "DELETE FROM owner_bootstrap_pending WHERE terminal_at IS NOT NULL" []) in
    let* count = db (Connection.run c
      "INSERT INTO owner_bootstrap_pending \
       (id, grant_hash, binding_hash, csrf_hash, issued_at, expires_at) VALUES (1, ?1, ?2, ?3, ?4, ?5)"
      [Blob grant_hash; Blob (hash binding); Blob (hash csrf); Int issued_at; Int expires_at]) in
    let* () = if count = 1 then Ok () else Error Refused in
    let* () = audit c ~grant_hash ~event:"approved" ~now:issued_at in
    candidate := Some {grant; expires_at};
    Ok {binding; csrf}) in
  (match result with Ok _ -> t.slot <- !candidate | Error _ -> ());
  result

let matches secret stored_hash =
  String.length secret = 64 &&
  Seuil.token_digest_matches_stored_bytes (Seuil.hash_token secret) ~stored_hash

let live_join t c ~now ~binding ~csrf =
  let* () = exact_state c t in
  let* () = no_history c t in
  let* rows = db (Connection.select c
    "SELECT grant_hash, binding_hash, csrf_hash, expires_at, context_hash \
     FROM owner_bootstrap_pending WHERE id = 1 AND terminal_at IS NULL" []) in
  match t.slot, rows with
  | Some slot, [[Some grant_hash; Some binding_hash; Some csrf_hash; Some expiry; context]]
    when matches binding binding_hash && matches csrf csrf_hash &&
      Seuil.token_digest_matches_stored_bytes (Seuil.hash_token slot.grant) ~stored_hash:grant_hash ->
    (match int_of_string_opt expiry with
    | Some expires when expires = slot.expires_at && now < expires -> Ok (slot.grant, context)
    | _ -> t.slot <- None; Error Refused)
  | _ -> Error Refused

let enrolment_error = function
  | Enrolment_transaction.Entropy_unavailable -> Entropy_unavailable
  | Enrolment_transaction.Clock_refusal _ -> Clock_refused
  | Enrolment_transaction.Unavailable _ -> Store_unavailable
  | Enrolment_transaction.Indeterminate _ -> Indeterminate
  | _ -> Refused

let begin_ t ~binding ~csrf =
  with_connection t (fun c now _observed_us ->
    let* grant, context = live_join t c ~now ~binding ~csrf in
    let* () = if context = None then Ok () else Error Refused in
    let* begun = Result.map_error enrolment_error
      (Enrolment_transaction.begin_on_connection c t.enrolment ~bootstrap:true ~grant_secret:grant) in
    let* count = db (Connection.run c
      "UPDATE owner_bootstrap_pending SET context_hash = ?1 WHERE id = 1 AND context_hash IS NULL AND terminal_at IS NULL"
      [Blob (hash begun.handle)]) in
    if count = 1 then Ok {context = begun.handle; challenge = begun.challenge} else Error Refused)

let finish t ~binding ~csrf ~context ~response =
  let result = if String.length context <> 32 then Error Refused else with_connection t (fun c now _observed_us ->
    let* grant, stored_context = live_join t c ~now ~binding ~csrf in
    let* () = match stored_context with
      | Some stored when Seuil.token_digest_matches_stored_bytes (Seuil.hash_token context) ~stored_hash:stored -> Ok ()
      | _ -> Error Refused in
    let* credential = Result.map_error enrolment_error
      (Enrolment_transaction.finish_on_connection c t.enrolment ~bootstrap:true
        ~grant_secret:grant ~context_handle:context ~response) in
    let* count = db (Connection.run c
      "UPDATE owner_bootstrap_state SET closed_at = ?1, close_reason = 'registered' WHERE id = 1 AND closed_at IS NULL"
      [Int now]) in
    (* Passkey registration may already have closed the state in this transaction. *)
    let* () = if count = 0 || count = 1 then Ok () else Error Refused in
    let* count = db (Connection.run c
      "UPDATE owner_bootstrap_pending SET terminal_at = ?1, terminal_reason = 'registered' \
       WHERE id = 1 AND terminal_at IS NULL" [Int now]) in
    let* () = if count = 1 then Ok () else Error Refused in
    let* () = audit c ~grant_hash:(hash grant) ~event:"registered" ~now in
    Ok credential) in
  (match result with Ok _ | Error Indeterminate -> t.slot <- None | Error _ -> ());
  result
