module G = Seuil_content_device.Grant
module L = Seuil_id_store.Content_grant_location
module C = Seuil_id_store.Connection

type t = { location : L.t; uid : int; domain : Domain.id; id : string }
type recipient = { binding : G.binding; public_key : string }

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error G.Deadline else Ok ()

let location_error = function
  | L.Refused -> G.Refused
  | L.Deadline -> G.Deadline
  | L.Unavailable -> G.Unavailable

let valid_id s =
  String.length s > 0
  && String.length s <= 64
  && String.for_all
       (function
         | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' -> true | _ -> false)
       s

let scope_mask scopes =
  List.fold_left
    (fun mask -> function
      | G.Read -> mask lor 1 | G.Input -> mask lor 2 | G.Restore -> mask lor 4)
    0 scopes

let has_read_scope scopes =
  List.exists (function G.Read -> true | G.Input | G.Restore -> false) scopes

let configure_before ~now ~deadline ~path ~id =
  if not (valid_id id) then Error G.Invalid_input
  else
    let* () = budget ~now ~deadline in
    let* location = Result.map_error location_error (L.validate ~path) in
    let t =
      { location; uid = L.owner_uid location; domain = Domain.self (); id }
    in
    if t.uid = 0 || t.uid <> Unix.geteuid () then Error G.Refused else Ok t

let read_before ~now ~deadline t binding =
  let* () = budget ~now ~deadline in
  if t.uid <> Unix.geteuid () || t.uid = 0 || t.domain <> Domain.self () then
    Error G.Refused
  else
    let* db =
      Result.map_error location_error (L.open_before ~now ~deadline t.location)
    in
    let result =
      C.Foreign_primary.capture (fun () ->
          let f = G.fields binding in
          let* rows =
            Result.map_error
              (fun _ -> G.Unavailable)
              (C.select db
                 "SELECT \
                  a.subject,a.device,a.runner,a.resource,a.incarnation,a.suite,a.commitment,a.scopes,a.generation,a.public_key \
                  FROM content_grants g JOIN content_grant_approvals a ON \
                  a.id=g.approval WHERE g.id=?1 AND a.consumed=1 AND \
                  a.revoked=0 AND g.revoked=0"
                 [ C.Text t.id ])
          in
          match rows with
          | [
           [
             Some subject;
             Some device;
             Some runner;
             Some resource;
             Some incarnation;
             Some suite;
             Some commitment;
             Some scopes;
             Some generation;
             Some public_key;
           ];
          ]
            when has_read_scope f.scopes && subject = f.subject
                 && device = f.device && runner = f.runner
                 && resource = f.resource
                 && incarnation = f.incarnation
                 && suite = f.suite && commitment = f.commitment
                 && scopes = string_of_int (scope_mask f.scopes)
                 && generation = Int64.to_string f.generation
                 && String.length public_key >= 1
                 && String.length public_key <= 8192
                 && Digestif.SHA256.(to_raw_string (digest_string public_key))
                    = commitment ->
              let* () = budget ~now ~deadline in
              Ok { binding; public_key }
          | _ -> Error G.Refused)
    in
    match result with
    | Error primary ->
        C.Foreign_primary.after_cleanup primary (fun () -> ignore (C.close db))
    | Ok checked -> (
        match C.close db with
        | Ok () -> checked
        | Error _ -> Error G.Unavailable)

let inventory_before ~now ~deadline ~path ~capacity ~subject ~runner ~resource
    ~incarnation =
  if capacity < 1 || capacity > 256 then Error G.Invalid_input
  else
    let* () = budget ~now ~deadline in
    let* location = Result.map_error location_error (L.validate ~path) in
    let uid = L.owner_uid location in
    if uid = 0 || uid <> Unix.geteuid () then Error G.Refused
    else
      let* db =
        Result.map_error location_error (L.open_before ~now ~deadline location)
      in
      let result =
        C.Foreign_primary.capture (fun () ->
            (* A single SELECT is the SQLite snapshot point. Include rows
               whose target or scope is ambiguous, so corruption cannot
               silently turn an active recipient into an omission. *)
            let* rows =
              Result.map_error
                (fun _ -> G.Unavailable)
                (C.select db
                   "SELECT g.id,g.revoked,a.subject,a.device,a.runner,\
                    a.resource,a.incarnation,a.suite,a.commitment,a.scopes,\
                    a.generation,a.public_key,a.consumed,a.revoked,\
                    typeof(g.revoked),typeof(a.commitment),\
                    typeof(a.scopes),typeof(a.generation),\
                    typeof(a.public_key),typeof(a.consumed),typeof(a.revoked),\
                    typeof(g.id),typeof(a.subject),typeof(a.device),\
                    typeof(a.runner),typeof(a.resource),\
                    typeof(a.incarnation),typeof(a.suite) \
                    FROM content_grants g LEFT JOIN content_grant_approvals a \
                    ON a.id=g.approval WHERE \
                    (a.subject=?1 OR typeof(a.subject)<>'text') AND \
                    (a.runner=?2 OR typeof(a.runner)<>'text') AND \
                    (a.resource=?3 OR typeof(a.resource)<>'text') AND \
                    (a.incarnation=?4 OR typeof(a.incarnation)<>'text') AND \
                    (typeof(g.revoked)<>'integer' OR g.revoked<>1) AND \
                    (typeof(a.consumed)<>'integer' OR a.consumed<>0) AND \
                    (typeof(a.revoked)<>'integer' OR a.revoked<>1) AND \
                    (typeof(a.scopes)<>'integer' OR \
                    a.scopes NOT IN (1,2,3,4,5,6,7) \
                    OR (a.scopes & 1)=1) \
                    ORDER BY g.id LIMIT ?5"
                   [
                     C.Text subject;
                     C.Text runner;
                     C.Text resource;
                     C.Text incarnation;
                     C.Int (capacity + 1);
                   ])
            in
            let* () =
              if List.length rows > capacity then Error G.Refused else Ok ()
            in
            let parse row =
              match row with
              | [
               Some id; Some "0"; Some actual_subject; Some device;
               Some actual_runner; Some actual_resource;
               Some actual_incarnation; Some suite; Some commitment;
               Some scopes; Some raw_generation; Some public_key;
               Some "1"; Some "0"; Some "integer"; Some "blob";
               Some "integer"; Some "integer"; Some "blob";
               Some "integer"; Some "integer";
               Some "text"; Some "text"; Some "text"; Some "text";
               Some "text"; Some "text"; Some "text";
              ]
                when valid_id id && actual_subject = subject
                     && actual_runner = runner && actual_resource = resource
                     && actual_incarnation = incarnation
                     && String.length commitment = 32
                     && String.length public_key >= 1
                     && String.length public_key <= 8192
                     && Digestif.SHA256.(to_raw_string (digest_string public_key))
                        = commitment -> (
                  let scopes =
                    match scopes with
                    | "1" -> Some [ G.Read ]
                    | "3" -> Some [ G.Read; G.Input ]
                    | "5" -> Some [ G.Read; G.Restore ]
                    | "7" -> Some [ G.Read; G.Input; G.Restore ]
                    | _ -> None
                  in
                  match (scopes, Int64.of_string_opt raw_generation) with
                  | Some scopes, Some generation
                    when Int64.to_string generation = raw_generation ->
                      let* binding =
                        Result.map_error (fun _ -> G.Refused)
                          (G.binding
                             {
                               subject;
                               device;
                               runner;
                               resource;
                               incarnation;
                               suite;
                               commitment;
                               scopes;
                               generation;
                             })
                      in
                      Ok
                        ( { location; uid; domain = Domain.self (); id },
                          binding )
                  | _ -> Error G.Refused)
              | _ -> Error G.Refused
            in
            let rec collect seen = function
              | [] -> Ok (List.rev seen)
              | row :: rest ->
                  let* (reader, binding) = parse row in
                  let device = (G.fields binding).device in
                  if
                    List.exists
                      (fun (_, prior) -> (G.fields prior).device = device)
                      seen
                  then Error G.Refused
                  else collect ((reader, binding) :: seen) rest
            in
            let* inventory = collect [] rows in
            let* () = budget ~now ~deadline in
            Ok inventory)
      in
      match result with
      | Error primary ->
          C.Foreign_primary.after_cleanup primary (fun () -> ignore (C.close db))
      | Ok checked -> (
          match C.close db with
          | Ok () -> checked
          | Error _ -> Error G.Unavailable)

let binding r = r.binding
let public_key r = r.public_key
