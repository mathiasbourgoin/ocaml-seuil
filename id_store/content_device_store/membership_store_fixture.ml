let provision_before = Local_grants.provision_before

module C = Seuil_id_store.Connection
module Location = Seuil_id_store.Content_grant_location
module L = Seuil_content_device.Lifecycle

type durable_snapshot = {
  phase : string;
  generation : int64;
  client_version : int64;
  sender_key_epoch : int64;
  recovery_counter : int64;
  live_memberships : int;
}

let ( let* ) = Result.bind
let unavailable = function Ok value -> Ok value | Error _ -> Error "store unavailable"

let int64_field name = function
  | Some value -> (
      match Int64.of_string_opt value with
      | Some value -> Ok value
      | None -> Error (name ^ " is malformed"))
  | None -> Error (name ^ " is null")

let phase_before db intent =
  match intent with
  | None -> Ok "Missing"
  | Some intent ->
      let* rows =
        unavailable
          (C.select db
             "SELECT phase,expires_us,CASE WHEN operation IN ('add','recover') AND EXISTS (SELECT 1 FROM content_grant_approvals WHERE id=content_lifecycle_intents.id AND revoked=1) THEN 1 ELSE 0 END FROM content_lifecycle_intents WHERE id=?1 AND canonical=?2"
             [ C.Text (L.intent_id intent); C.Blob (L.canonical_bytes intent) ])
      in
      (match rows with
      | [] -> Ok "Missing"
      | [ [ Some phase; expires; Some revoked ] ] ->
          let* expires = int64_field "expires_us" expires in
          let now_us =
            Int64.of_float (Unix.gettimeofday () *. 1_000_000.)
          in
          if phase = "pending" && now_us >= expires then Ok "Expired"
          else if phase = "committed" && revoked = "1" then Ok "Revoked"
          else
            Ok
              (match phase with
              | "pending" -> "Pending"
              | "committed" -> "Committed"
              | "aborted" -> "Aborted"
              | _ -> "Missing")
      | _ -> Error "intent status is malformed")

let observe_before ~now ~deadline ~path ~intent =
  if Mtime.compare (now ()) deadline >= 0 then Error "deadline"
  else
    let* location =
      match Location.validate ~path with
      | Ok value -> Ok value
      | Error _ -> Error "store custody refused"
    in
    let* db =
      match Location.open_before ~now ~deadline location with
      | Ok value -> Ok value
      | Error _ -> Error "store open refused"
    in
    Fun.protect
      ~finally:(fun () -> ignore (C.close db))
      (fun () ->
        let* phase = phase_before db intent in
        let* state =
          unavailable
            (C.select db
               "SELECT generation,client_version,sender_key_epoch,recovery_counter FROM content_lifecycle_state WHERE id=1"
               [])
        in
        let* live =
          unavailable
            (C.select db
               "SELECT count(*) FROM content_grants g JOIN content_grant_approvals a ON a.id=g.approval WHERE g.revoked=0 AND a.revoked=0 AND a.consumed=1 AND a.expires_us>?1"
               [
                 C.Int64
                   (Int64.of_float (Unix.gettimeofday () *. 1_000_000.));
               ])
        in
        match (state, live) with
        | [ [ generation; version; epoch; recovery ] ], [ [ Some live ] ] ->
            let* generation = int64_field "generation" generation in
            let* client_version = int64_field "client_version" version in
            let* sender_key_epoch = int64_field "sender_key_epoch" epoch in
            let* recovery_counter = int64_field "recovery_counter" recovery in
            let* live_memberships =
              match int_of_string_opt live with
              | Some value -> Ok value
              | None -> Error "live membership count is malformed"
            in
            Ok
              {
                phase;
                generation;
                client_version;
                sender_key_epoch;
                recovery_counter;
                live_memberships;
              }
        | _ -> Error "lifecycle state is malformed")
