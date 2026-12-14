module C = Seuil_id_store.Connection
module Store = Seuil_id_store.Content_grant_location
module Clock = Seuil_id_store.Recovery_clock
module L = Seuil_content_device.Lifecycle
module G = Seuil_content_device.Grant

type t = { location : Store.t; uid : int; domain : Domain.id; store_id : string }
type prepared = { intent : L.intent }

type error =
  | Invalid_input
  | Conflict
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error Deadline else Ok ()

let map_store = function
  | Store.Refused -> Refused
  | Deadline -> Deadline
  | Unavailable -> Unavailable

let exact_context context =
  context.uid = Unix.geteuid () && context.uid <> 0
  && context.domain = Domain.self ()

let with_connection ~mutating ~now ~deadline context action =
  if not (exact_context context) then Error Refused
  else
    let* () = budget ~now ~deadline in
    let* db =
      Result.map_error map_store
        (Store.open_before ~now ~deadline context.location)
    in
    match C.Foreign_primary.capture (fun () -> action db) with
    | Error primary ->
        C.Foreign_primary.after_cleanup primary (fun () -> ignore (C.close db))
    | Ok result -> (
        match C.close db with
        | Ok () -> result
        | Error _ -> if mutating then Error Indeterminate else Error Unavailable)

let map_transaction_failure = function
  | C.Before_begin C.Deadline -> Deadline
  | C.Before_begin _ -> Unavailable
  | C.After_begin _ -> Indeterminate

let transaction ~now ~deadline db action =
  match C.immediate_classified ~before_commit:(fun () -> budget ~now ~deadline) db action with
  | Ok result -> result
  | Error failure -> Error (map_transaction_failure failure)

let configure_before ~now ~deadline ~path =
  let* location = Result.map_error map_store (Store.validate ~path) in
  let store_id =
    Digestif.SHA256.(to_raw_string (digest_string (Unix.realpath path)))
  in
  let context =
    { location; uid = Store.owner_uid location; domain = Domain.self (); store_id }
  in
  let* () = with_connection ~mutating:false ~now ~deadline context (fun _ -> Ok ()) in
  Ok context

type maintenance = { store_id : string; cutoff_us : int64; retention_us : int64 }

let map_clock = function
  | Clock.Unavailable C.Deadline -> Deadline
  | Clock.Invalid_time | Clock.Rollback_detected | Clock.Corrupt_clock
  | Clock.Unavailable _ -> Unavailable
let clock db = Result.map_error map_clock (Clock.observe db)
let read_clock db = Result.map_error map_clock (Clock.read db)

let maintenance_before ~retention_us ~now ~deadline context =
  with_connection ~mutating:false ~now ~deadline context (fun db ->
      let* micros = read_clock db in
      Ok
        { store_id = context.store_id;
          cutoff_us = Int64.sub (Int64.of_int micros) retention_us;
          retention_us })

let compact_request_before =
  maintenance_before ~retention_us:L.audit_retention_us_v1

let cleanup_request_before =
  maintenance_before ~retention_us:L.terminal_retention_us_v1

let maintenance_binding operation request =
  Digestif.SHA256.(to_raw_string
    (digest_string
       (String.concat "\000"
          [ operation; request.store_id; Int64.to_string request.cutoff_us;
            Int64.to_string request.retention_us ])))

let operation_text = function L.Add -> "add" | Revoke -> "revoke" | Recover -> "recover"

let tuple_values (tuple : L.joined_tuple) =
  [ C.Int64 tuple.membership_generation; C.Int64 tuple.client_version; C.Int64 tuple.sender_key_epoch ]

let current_tuple db =
  let* rows =
    C.select db
      "SELECT generation,client_version,sender_key_epoch FROM content_lifecycle_state WHERE id=1"
      []
    |> Result.map_error (fun _ -> Unavailable)
  in
  (match rows with
       | [ [ Some generation; Some version; Some epoch ] ] -> (
           match
             (Int64.of_string_opt generation, Int64.of_string_opt version, Int64.of_string_opt epoch)
           with
           | Some membership_generation, Some client_version, Some sender_key_epoch ->
               Ok { L.membership_generation; client_version; sender_key_epoch }
           | _ -> Error Refused)
       | _ -> Error Refused)

let same_tuple left right = left = right

let audit db intent action micros =
  let* changed =
    C.run db
      "INSERT INTO content_lifecycle_audit(intent,action,at_us) SELECT ?1,?2,?3 WHERE (SELECT count(*) FROM content_lifecycle_audit) < 65536"
      [ C.Text (L.intent_id intent); C.Text action; C.Int micros ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  if changed = 1 then Ok () else Error Refused

let audit_capacity db =
  let* rows =
    C.select db "SELECT count(*) FROM content_lifecycle_audit" []
    |> Result.map_error (fun _ -> Unavailable)
  in
  (match rows with
       | [ [ Some value ] ] -> (
           match int_of_string_opt value with
           | Some count when count < L.max_audit_rows_v1 -> Ok ()
           | _ -> Error Refused)
       | _ -> Error Refused)

let pending_capacity db intent =
  let* store =
    C.select db "SELECT count(*) FROM content_lifecycle_intents WHERE phase='pending'" []
    |> Result.map_error (fun _ -> Unavailable)
  in
  let* owner =
    C.select db
      "SELECT count(*) FROM content_lifecycle_intents WHERE phase='pending' AND owner_subject=?1 AND runner=?2"
      [ C.Text (L.owner_subject intent); C.Text (L.runner intent) ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  match (store, owner) with
  | [ [ Some store ] ], [ [ Some owner ] ] -> (
      match (int_of_string_opt store, int_of_string_opt owner) with
      | Some store, Some owner
        when store < L.max_pending_store_v1
             && owner < L.max_pending_per_owner_runner_v1 -> Ok ()
      | _ -> Error Refused)
  | _ -> Error Refused

let retain_actor db intent =
  C.run db
    "INSERT OR IGNORE INTO content_lifecycle_actors(runner,resource,incarnation,owner_subject) VALUES (?1,?2,?3,?4)"
    [ C.Text (L.runner intent); C.Text (L.resource intent);
      C.Text (L.incarnation intent); C.Text (L.owner_subject intent) ]
  |> Result.map_error (fun _ -> Unavailable)
  |> Result.map (fun _ -> ())

type exact_intent = Absent | Pending | Terminal_or_expired

let exact_intent db intent micros =
  let* rows =
    C.select db
      "SELECT canonical,phase,expires_us FROM content_lifecycle_intents WHERE id=?1"
      [ C.Text (L.intent_id intent) ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  (match rows with
       | [] -> Ok Absent
       | [ [ Some canonical; Some phase; Some expires ] ]
         when String.equal canonical (L.canonical_bytes intent) -> (
           match Int64.of_string_opt expires with
           | Some expires
             when phase = "pending" && Int64.of_int micros < expires -> Ok Pending
           | Some _ -> Ok Terminal_or_expired
           | None -> Error Refused)
       | [ [ Some _; _; _ ] ] -> Error Conflict
       | _ -> Error Refused)

let prepare_before ~now ~deadline context intent =
  with_connection ~mutating:true ~now ~deadline context (fun db ->
      let* () = Result.map_error (fun _ -> Refused) (Clock.preflight db) in
      transaction ~now ~deadline db (fun () ->
          let* micros = clock db in
          let* existing = exact_intent db intent micros in
          match existing with
          | Pending -> Ok { intent }
          | Terminal_or_expired -> Error Refused
          | Absent ->
            let lifetime = Int64.sub (L.expires_at_us intent) (Int64.of_int micros) in
            let* () =
              if lifetime > 0L && lifetime <= L.max_offer_lifetime_us_v1 then Ok ()
              else Error Refused
            in
            let* current = current_tuple db in
            let* () = if same_tuple current (L.predecessor intent) then Ok () else Error Conflict in
            let* () = pending_capacity db intent in
            let* () = audit_capacity db in
            let* () = retain_actor db intent in
            let predecessor = L.predecessor intent and proposed = L.proposed intent in
            let counters = L.counters intent in
            let old_counter, new_counter =
              match counters with
              | None -> (C.Null, C.Null)
              | Some value -> (C.Int64 value.old_value, C.Int64 value.new_value)
            in
            let* inserted =
              C.run db
                "INSERT INTO content_lifecycle_intents(id,canonical,digest,operation,owner_subject,runner,resource,incarnation,device,key_digest,predecessor_generation,predecessor_version,predecessor_epoch,proposed_generation,proposed_version,proposed_epoch,old_counter,new_counter,offer_digest,expires_us,phase,created_us) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,'pending',?21)"
                ([ C.Text (L.intent_id intent); C.Blob (L.canonical_bytes intent);
                   C.Blob (L.intent_digest intent); C.Text (operation_text (L.operation intent));
                   C.Text (L.owner_subject intent); C.Text (L.runner intent);
                   C.Text (L.resource intent); C.Text (L.incarnation intent);
                   C.Text (L.device intent); C.Blob (L.key_digest intent) ]
                 @ tuple_values predecessor @ tuple_values proposed
                 @ [ old_counter; new_counter; C.Blob (L.offer_digest intent);
                     C.Int64 (L.expires_at_us intent); C.Int micros ])
              |> Result.map_error (fun _ -> Unavailable)
            in
            let* () = if inserted = 1 then Ok () else Error Indeterminate in
            let* () = audit db intent "prepared" micros in
            Ok { intent }))

let claim_delivery_before ~now ~deadline context prepared offer =
  if not (L.offer_matches prepared.intent offer) then Error Refused
  else
    with_connection ~mutating:true ~now ~deadline context (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* micros = clock db in
            let* changed =
              C.run db
                "UPDATE content_lifecycle_intents SET delivery_claims=delivery_claims+1 WHERE id=?1 AND phase='pending' AND expires_us>?2 AND delivery_claims<16"
                [ C.Text (L.intent_id prepared.intent); C.Int micros ]
              |> Result.map_error (fun _ -> Unavailable)
            in
            if changed <> 1 then Error Refused
            else
              let* () = audit db prepared.intent "delivered" micros in
              Ok (L.metadata prepared.intent)))

let scope_mask scopes =
  List.fold_left
    (fun mask -> function G.Read -> mask lor 1 | Input -> mask lor 2 | Restore -> mask lor 4)
    0 scopes

let status_fields intent =
  { L.operation = L.operation intent; intent_digest = L.intent_digest intent;
    joined = L.proposed intent; key_digest = L.key_digest intent;
    counters = L.counters intent }

let phase_status intent phase =
  let fields = status_fields intent in
  match phase with
  | "pending" -> L.Pending fields
  | "committed" -> L.Committed fields
  | "aborted" -> L.Aborted fields
  | _ -> L.Missing

let terminal_status db intent micros =
  let* rows =
    C.select db
      "SELECT phase,expires_us,terminal_us,CASE WHEN operation IN ('add','recover') AND EXISTS (SELECT 1 FROM content_grant_approvals WHERE id=content_lifecycle_intents.id AND revoked=1) THEN 1 ELSE 0 END FROM content_lifecycle_intents WHERE id=?1 AND canonical=?2"
      [ C.Text (L.intent_id intent); C.Blob (L.canonical_bytes intent) ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  (match rows with
       | [] -> Ok L.Missing
       | [ [ Some phase; Some expires; terminal; Some revoked ] ] -> (
           match (Int64.of_string_opt expires, Option.bind terminal Int64.of_string_opt) with
           | Some expires, terminal ->
               let now = Int64.of_int micros in
               if phase = "pending" && now >= expires then Ok (L.Expired (status_fields intent))
               else
                 (match terminal with
                 | Some at when Int64.sub now at >= L.terminal_retention_us_v1 -> Ok L.Missing
                 | _ when phase = "committed" && revoked = "1" ->
                     Ok (L.Revoked (status_fields intent))
                 | _ -> Ok (phase_status intent phase))
           | _ -> Error Refused)
       | _ -> Error Refused)

let resume_before ~now ~deadline context intent offer =
  if not (L.offer_matches intent offer) then Error Refused
  else
    with_connection ~mutating:false ~now ~deadline context (fun db ->
        let* micros = read_clock db in
        let* exact = exact_intent db intent micros in
        match exact with Pending -> Ok { intent } | Absent | Terminal_or_expired -> Error Refused)

let status_before_with_clock ~read_clock ~now ~deadline context intent =
  with_connection ~mutating:false ~now ~deadline context (fun db ->
      let* micros = read_clock db in
      let* exact = exact_intent db intent micros in
      match exact with
      | Absent -> Ok L.Missing
      | Pending | Terminal_or_expired -> terminal_status db intent micros)

let status_before ~now ~deadline context intent =
  status_before_with_clock ~read_clock ~now ~deadline context intent

module For_testing = struct
  let status_before_at ~now ~deadline context intent ~micros =
    status_before_with_clock ~read_clock:(fun _ -> Ok micros) ~now ~deadline
      context intent

  let maintenance_with_cutoff request ~cutoff_us = { request with cutoff_us }

  let status_before_clock_error ~now ~deadline context intent error =
    status_before_with_clock
      ~read_clock:(fun _ -> Result.map_error map_clock (Error error)) ~now ~deadline
      context intent

  let transaction_failure error = map_transaction_failure error
end

let ensure_pending db intent micros =
  let* status = terminal_status db intent micros in
  match status with
  | L.Pending _ -> Ok ()
  | L.Committed _ | L.Aborted _ -> Error Conflict
  | L.Expired _ | L.Revoked _ | L.Missing -> Error Refused

let update_tuple db predecessor proposed =
  let* changed =
    C.run db
      "UPDATE content_lifecycle_state SET generation=?1,client_version=?2,sender_key_epoch=?3 WHERE id=1 AND generation=?4 AND client_version=?5 AND sender_key_epoch=?6"
      (tuple_values proposed @ tuple_values predecessor)
    |> Result.map_error (fun _ -> Unavailable)
  in
  if changed = 1 then Ok () else Error Conflict

let update_recovery_counter db intent =
  match L.counters intent with
  | None -> Error Refused
  | Some counters ->
      let* changed =
        C.run db
          "UPDATE content_lifecycle_state SET recovery_counter=?1 WHERE id=1 AND recovery_counter=?2"
          [ C.Int64 counters.new_value; C.Int64 counters.old_value ]
        |> Result.map_error (fun _ -> Unavailable)
      in
      if changed = 1 then Ok () else Error Conflict

let finish db intent micros =
  let* changed =
    C.run db
      "UPDATE content_lifecycle_intents SET phase='committed',terminal_us=?2 WHERE id=?1 AND phase='pending'"
      [ C.Text (L.intent_id intent); C.Int micros ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  let* () = if changed = 1 then Ok () else Error Conflict in
  let* () = audit db intent "committed" micros in
  Ok (L.Committed (status_fields intent))

let key_matches intent public_key =
  String.equal (L.key_digest intent)
    Digestif.SHA256.(to_raw_string (digest_string public_key))

let insert_membership db intent public_key micros =
  let proposed = L.proposed intent in
  let id = L.intent_id intent in
  let* approval =
    C.run db
      "INSERT INTO content_grant_approvals(id,subject,device,runner,resource,incarnation,suite,commitment,public_key,scopes,generation,issued_us,expires_us,consumed,revoked) VALUES (?1,?2,?3,?4,?5,?6,'lifecycle-v1',?7,?8,?9,?10,?11,?12,1,0)"
      [ C.Text id; C.Text (L.owner_subject intent); C.Text (L.device intent);
        C.Text (L.runner intent); C.Text (L.resource intent); C.Text (L.incarnation intent);
        C.Blob (L.key_digest intent); C.Blob public_key; C.Int (scope_mask (L.scopes intent));
        C.Int64 proposed.membership_generation; C.Int micros;
        C.Int (micros + 60_000_000) ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  let* () = if approval = 1 then Ok () else Error Indeterminate in
  let* changed =
    C.run db "INSERT INTO content_grants(id,approval) VALUES (?1,?1)" [ C.Text id ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  if changed = 1 then Ok () else Error Indeterminate

let commit_add_before ~now ~deadline context prepared ~authorize ~public_key =
  if L.operation prepared.intent <> L.Add
     || not (key_matches prepared.intent public_key) then Error Refused
  else
    with_connection ~mutating:true ~now ~deadline context (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* micros = clock db in
            let* () = ensure_pending db prepared.intent micros in
            let* () = authorize () in
            let* () = update_tuple db (L.predecessor prepared.intent) (L.proposed prepared.intent) in
            let* () = insert_membership db prepared.intent public_key micros in
            finish db prepared.intent micros))

let revoke_matching db intent =
  let* approvals =
    C.run db
      "UPDATE content_grant_approvals SET revoked=1 WHERE subject=?1 AND device=?2 AND commitment=?3 AND consumed=1 AND revoked=0"
      [ C.Text (L.owner_subject intent); C.Text (L.device intent); C.Blob (L.key_digest intent) ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  if approvals <> 1 then Error Conflict
  else
    C.run db
      "UPDATE content_grants SET revoked=1 WHERE approval IN (SELECT id FROM content_grant_approvals WHERE subject=?1 AND device=?2 AND commitment=?3) AND revoked=0"
      [ C.Text (L.owner_subject intent); C.Text (L.device intent); C.Blob (L.key_digest intent) ]
    |> Result.map_error (fun _ -> Unavailable)
    |> Result.map (fun _ -> ())

let commit_revoke_before ~now ~deadline context prepared ~authorize =
  if L.operation prepared.intent <> L.Revoke then Error Refused
  else
    with_connection ~mutating:true ~now ~deadline context (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* micros = clock db in
            let* () = ensure_pending db prepared.intent micros in
            let* () = authorize () in
            let* () = update_tuple db (L.predecessor prepared.intent) (L.proposed prepared.intent) in
            let* () = revoke_matching db prepared.intent in
            let* () = audit db prepared.intent "revoked" micros in
            finish db prepared.intent micros))

let revoke_all db intent =
  let* _ =
    C.run db
      "UPDATE content_grants SET revoked=1 WHERE approval IN (SELECT id FROM content_grant_approvals WHERE subject=?1 AND consumed=1 AND revoked=0) AND revoked=0"
      [ C.Text (L.owner_subject intent) ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  C.run db
    "UPDATE content_grant_approvals SET revoked=1 WHERE subject=?1 AND consumed=1 AND revoked=0"
    [ C.Text (L.owner_subject intent) ]
  |> Result.map_error (fun _ -> Unavailable)
  |> Result.map (fun _ -> ())

let commit_recover_before ~now ~deadline context prepared ~authorize ~public_key =
  if L.operation prepared.intent <> L.Recover
     || not (key_matches prepared.intent public_key) then Error Refused
  else
    with_connection ~mutating:true ~now ~deadline context (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* micros = clock db in
            let* () = ensure_pending db prepared.intent micros in
            let* () = authorize () in
            let* () = update_tuple db (L.predecessor prepared.intent) (L.proposed prepared.intent) in
            let* () = update_recovery_counter db prepared.intent in
            let* () = revoke_all db prepared.intent in
            let* () = insert_membership db prepared.intent public_key micros in
            let* () = audit db prepared.intent "revoked" micros in
            finish db prepared.intent micros))

let abort_before ~now ~deadline context prepared ~authorize =
  with_connection ~mutating:true ~now ~deadline context (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* micros = clock db in
            let* status = terminal_status db prepared.intent micros in
            match status with
            | L.Pending _ ->
                let* () = authorize () in
                let* changed =
                  C.run db
                    "UPDATE content_lifecycle_intents SET phase='aborted',terminal_us=?2 WHERE id=?1 AND phase='pending'"
                    [ C.Text (L.intent_id prepared.intent); C.Int micros ]
                  |> Result.map_error (fun _ -> Unavailable)
                in
                let* () = if changed = 1 then Ok () else Error Conflict in
                let* () = audit db prepared.intent "aborted" micros in
                Ok (L.Aborted (status_fields prepared.intent))
            | (L.Committed _ | L.Aborted _) as terminal -> Ok terminal
            | L.Expired _ | L.Revoked _ | L.Missing -> Error Refused))

let authorized_actor db ~runner ~resource ~incarnation ~owner_subject =
  let* rows =
    C.select db
      "SELECT 1 FROM content_lifecycle_actors WHERE runner=?1 AND resource=?2 AND incarnation=?3 AND owner_subject=?4 LIMIT 1"
      [ C.Text runner; C.Text resource; C.Text incarnation; C.Text owner_subject ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  match rows with [ [ Some "1" ] ] -> Ok () | _ -> Error Refused

let valid_maintenance (context : t) ~retention_us (request : maintenance) =
  String.equal request.store_id context.store_id
  && Int64.equal request.retention_us retention_us

let compact_audit_before ~now ~deadline context ~request ~runner ~resource ~incarnation
    ~owner_subject =
  if not (valid_maintenance context ~retention_us:L.audit_retention_us_v1 request)
  then Error Refused
  else
  with_connection ~mutating:true ~now ~deadline context (fun db ->
      transaction ~now ~deadline db (fun () ->
          let* () =
            authorized_actor db ~runner ~resource ~incarnation ~owner_subject
          in
          let* micros = clock db in
          let threshold = Int64.sub (Int64.of_int micros) L.audit_retention_us_v1 in
          if request.cutoff_us > threshold then Error Refused
          else if request.cutoff_us < 0L then Ok 0
          else
            C.run db "DELETE FROM content_lifecycle_audit WHERE at_us<?1"
              [ C.Int64 request.cutoff_us ]
            |> Result.map_error (fun _ -> Unavailable)))

let cleanup_status_before ~now ~deadline context ~request ~runner ~resource ~incarnation
    ~owner_subject =
  if not (valid_maintenance context ~retention_us:L.terminal_retention_us_v1 request)
  then Error Refused
  else
  with_connection ~mutating:true ~now ~deadline context (fun db ->
      transaction ~now ~deadline db (fun () ->
          let* () =
            authorized_actor db ~runner ~resource ~incarnation ~owner_subject
          in
          let* micros = clock db in
          let threshold = Int64.sub (Int64.of_int micros) L.terminal_retention_us_v1 in
          if request.cutoff_us > threshold then Error Refused
          else if request.cutoff_us < 0L then Ok 0
          else
            C.run db
              "DELETE FROM content_lifecycle_intents WHERE phase IN ('committed','aborted') AND terminal_us<=?1"
              [ C.Int64 request.cutoff_us ]
            |> Result.map_error (fun _ -> Unavailable)))
