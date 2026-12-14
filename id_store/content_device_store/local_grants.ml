module G = Seuil_content_device.Grant
module C = Seuil_id_store.Connection
module L = Seuil_id_store.Content_grant_location
module Clock = Seuil_id_store.Recovery_clock

type context = { location : L.t; uid : int; domain : Domain.id }
type operator = Operator of context
type reader = Reader of context

type confirmation = {
  context : context;
  binding : G.binding;
  public_key : string;
  used : bool Atomic.t;
  clock : unit -> Mtime.t;
  original_deadline : Mtime.t;
}

type approval = { context : context; id : string; binding : G.binding }
type grant = { approval : approval }
type recipient = { binding : G.binding; public_key : string }

type current =
  | Missing
  | Pending of approval
  | Granted of grant
  | Revoked
  | Expired

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error G.Deadline else Ok ()

let map_location = function
  | L.Refused -> G.Refused
  | L.Deadline -> G.Deadline
  | L.Unavailable -> G.Unavailable

let storage result = Result.map_error (fun _ -> G.Unavailable) result

let exact_context c =
  c.uid = Unix.geteuid () && c.domain = Domain.self () && c.uid <> 0

let with_connection ~now ~deadline c action =
  if not (exact_context c) then Error G.Refused
  else
    let* () = budget ~now ~deadline in
    let* db =
      Result.map_error map_location (L.open_before ~now ~deadline c.location)
    in
    match C.Foreign_primary.capture (fun () -> action db) with
    | Error p ->
        C.Foreign_primary.after_cleanup p (fun () -> ignore (C.close db))
    | Ok result ->
        ignore (C.close db);
        result

let transaction ~now ~deadline db action =
  match
    C.immediate ~before_commit:(fun () -> budget ~now ~deadline) db action
  with
  | Ok result -> result
  | Error _ -> Error G.Indeterminate

let provision_before ~now ~deadline ~path =
  let* location = Result.map_error map_location (L.validate ~path) in
  let* db =
    Result.map_error map_location (L.open_empty_before ~now ~deadline location)
  in
  let action () =
    transaction ~now ~deadline db (fun () ->
        let* empty = storage (C.empty_for_provision db) in
        if not empty then Error G.Refused
        else
          let* () =
            List.fold_left
              (fun acc sql ->
                let* () = acc in
                storage (C.exec db sql))
              (Ok ()) L.schema_statements
          in
          let* _ =
            storage (C.run db "INSERT INTO content_grant_version VALUES (2)" [])
          in
          let* _ =
            storage (C.run db "INSERT INTO recovery_clock VALUES (1,0)" [])
          in
          let* _ =
            storage
              (C.run db
                 "INSERT INTO content_lifecycle_state VALUES (1,0,0,0,0)" [])
          in
          Ok ())
  in
  match C.Foreign_primary.capture action with
  | Error p -> C.Foreign_primary.after_cleanup p (fun () -> ignore (C.close db))
  | Ok result ->
      ignore (C.close db);
      result

let configure_before ~now ~deadline ~path =
  let* location = Result.map_error map_location (L.validate ~path) in
  let c = { location; uid = L.owner_uid location; domain = Domain.self () } in
  let* () = with_connection ~now ~deadline c (fun _ -> Ok ()) in
  Ok (Operator c, Reader c)

let confirmation_text binding =
  let f = G.fields binding in
  "approve "
  ^ Digestif.SHA256.(
      to_hex
        (digest_string
           (String.concat "\000"
              [
                f.subject;
                f.device;
                f.runner;
                f.resource;
                f.incarnation;
                f.suite;
                f.commitment;
                Int64.to_string f.generation;
                String.concat ","
                  (List.map
                     (function
                       | G.Read -> "read"
                       | G.Input -> "input"
                       | G.Restore -> "restore")
                     f.scopes);
              ])))

let confirm_local_before ~now ~deadline (Operator c) ~tty ~public_key binding =
  let* () = budget ~now ~deadline in
  let* () = Result.map_error map_location (L.revalidate c.location) in
  let f = G.fields binding in
  if
    (not (exact_context c))
    || String.length public_key = 0
    || String.length public_key > 8192
    || Digestif.SHA256.(to_raw_string (digest_string public_key))
       <> f.commitment
  then Error G.Refused
  else
    try
      let st = Unix.fstat tty in
      if (not (Unix.isatty tty)) || st.Unix.st_uid <> c.uid then Error G.Refused
      else
        let text = confirmation_text binding in
        let scopes =
          String.concat ","
            (List.map
               (function
                 | G.Read -> "read"
                 | G.Input -> "input"
                 | G.Restore -> "restore")
               f.scopes)
        in
        let prompt =
          String.concat "\n"
            [
              "Independent local content-device approval";
              "subject=" ^ f.subject;
              "device=" ^ f.device;
              "runner=" ^ f.runner;
              "resource=" ^ f.resource;
              "incarnation=" ^ f.incarnation;
              "suite=" ^ f.suite;
              "scopes=" ^ scopes;
              "generation=" ^ Int64.to_string f.generation;
              ("public-key-commitment="
              ^ Digestif.SHA256.(to_hex (digest_string public_key)));
              "Type " ^ text;
              "";
            ]
        in
        let rec write offset =
          if offset = String.length prompt then Ok ()
          else
            let* () = budget ~now ~deadline in
            let n =
              Unix.write_substring tty prompt offset
                (String.length prompt - offset)
            in
            if n = 0 then Error G.Unavailable else write (offset + n)
        in
        let* () = write 0 in
        let buffer = Buffer.create 80 in
        let rec read () =
          let* () = budget ~now ~deadline in
          let sampled = now () in
          let* () =
            if Mtime.compare sampled deadline >= 0 then Error G.Deadline
            else Ok ()
          in
          let remaining =
            Mtime.Span.to_float_ns (Mtime.span sampled deadline) /. 1e9
          in
          let ready, _, _ = Unix.select [ tty ] [] [] (max 0. remaining) in
          if ready = [] then Error G.Deadline
          else
            let b = Bytes.create 1 in
            if Unix.read tty b 0 1 <> 1 then Error G.Unavailable
            else
              match Bytes.get b 0 with
              | '\n' | '\r' ->
                  let* () = budget ~now ~deadline in
                  if Buffer.contents buffer = text then
                    Ok
                      {
                        context = c;
                        binding;
                        public_key;
                        used = Atomic.make false;
                        clock = now;
                        original_deadline = deadline;
                      }
                  else Error G.Refused
              | ch when Buffer.length buffer < 80 ->
                  Buffer.add_char buffer ch;
                  read ()
              | _ -> Error G.Refused
        in
        read ()
    with Unix.Unix_error _ -> Error G.Unavailable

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

let audit db c id action =
  let* _ =
    storage
      (C.run db
         "INSERT INTO content_grant_audit(approval,action,actor_uid) VALUES \
          (?1,?2,?3)"
         [ C.Text id; C.Text action; C.Int c.uid ])
  in
  Ok ()

let approve_before ~now ~deadline (Operator c) ~id (confirmation : confirmation)
    =
  if (not (valid_id id)) || c != confirmation.context then Error G.Refused
  else
    let* () = budget ~now ~deadline in
    let* () =
      budget ~now:confirmation.clock ~deadline:confirmation.original_deadline
    in
    if not (Atomic.compare_and_set confirmation.used false true) then
      Error G.Refused
    else
      let deadline =
        if Mtime.compare deadline confirmation.original_deadline < 0 then
          deadline
        else confirmation.original_deadline
      in
      let now = confirmation.clock in
      with_connection ~now ~deadline c (fun db ->
          let* () =
            Result.map_error (fun _ -> G.Refused) (Clock.preflight db)
          in
          transaction ~now ~deadline db (fun () ->
              let* count =
                storage
                  (C.select db "SELECT count(*) FROM content_grant_approvals" [])
              in
              let* () =
                match count with
                | [ [ Some n ] ] -> (
                    match int_of_string_opt n with
                    | Some n when n < 200 -> Ok ()
                    | _ -> Error G.Refused)
                | _ -> Error G.Refused
              in
              let* micros =
                Result.map_error (fun _ -> G.Refused) (Clock.observe db)
              in
              let* () =
                if micros > max_int - 60000000 then Error G.Refused else Ok ()
              in
              let f = G.fields confirmation.binding in
              let* _ =
                storage
                  (C.run db
                     "INSERT INTO \
                      content_grant_approvals(id,subject,device,runner,resource,incarnation,suite,commitment,public_key,scopes,generation,issued_us,expires_us) \
                      VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)"
                     [
                       C.Text id;
                       C.Text f.subject;
                       C.Text f.device;
                       C.Text f.runner;
                       C.Text f.resource;
                       C.Text f.incarnation;
                       C.Text f.suite;
                       C.Blob f.commitment;
                       C.Blob confirmation.public_key;
                       C.Int (scope_mask f.scopes);
                       C.Int (Int64.to_int f.generation);
                       C.Int micros;
                       C.Int (micros + 60000000);
                     ])
              in
              let* () = audit db c id "approved" in
              Ok { context = c; id; binding = confirmation.binding }))

let approval_binding (a : approval) = a.binding

let consume_before ~now ~deadline (a : approval) =
  with_connection ~now ~deadline a.context (fun db ->
      let* () = Result.map_error (fun _ -> G.Refused) (Clock.preflight db) in
      transaction ~now ~deadline db (fun () ->
          let* micros =
            Result.map_error (fun _ -> G.Refused) (Clock.observe db)
          in
          let* changed =
            storage
              (C.run db
                 "UPDATE content_grant_approvals SET consumed=1 WHERE id=?1 \
                  AND consumed=0 AND revoked=0 AND issued_us<=?2 AND \
                  expires_us>?2"
                 [ C.Text a.id; C.Int micros ])
          in
          if changed <> 1 then Error G.Refused
          else
            let* _ =
              storage
                (C.run db
                   "INSERT INTO content_grants(id,approval) VALUES (?1,?1)"
                   [ C.Text a.id ])
            in
            let* () = audit db a.context a.id "consumed" in
            Ok { approval = a }))

let recipient_before ~now ~deadline (g : grant) =
  let a = g.approval in
  with_connection ~now ~deadline a.context (fun db ->
      let f = G.fields a.binding in
      let* rows =
        storage
          (C.select db
             "SELECT \
              a.subject,a.device,a.runner,a.resource,a.incarnation,a.suite,a.commitment,a.scopes,a.generation,a.public_key \
              FROM content_grants g JOIN content_grant_approvals a ON \
              a.id=g.approval WHERE g.id=?1 AND a.consumed=1 AND a.revoked=0 \
              AND g.revoked=0"
             [ C.Text a.id ])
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
        when subject = f.subject && device = f.device && runner = f.runner
             && resource = f.resource
             && incarnation = f.incarnation
             && suite = f.suite && commitment = f.commitment
             && scopes = string_of_int (scope_mask f.scopes)
             && generation = Int64.to_string f.generation
             && Digestif.SHA256.(to_raw_string (digest_string public_key))
                = commitment ->
          let* () = budget ~now ~deadline in
          Ok { binding = a.binding; public_key }
      | _ -> Error G.Refused)

let recipient_binding r = r.binding
let recipient_public_key r = r.public_key

let check_before ~now ~deadline g =
  Result.map recipient_binding (recipient_before ~now ~deadline g)

let current_before ~now ~deadline (Reader c) ~id ~binding =
  if not (valid_id id) then Error G.Invalid_input
  else
    with_connection ~now ~deadline c (fun db ->
        let f = G.fields binding in
        let* rows =
          storage
            (C.select db
               "SELECT \
                subject,device,runner,resource,incarnation,suite,commitment,scopes,generation,public_key,consumed,revoked,expires_us \
                FROM content_grant_approvals WHERE id=?1"
               [ C.Text id ])
        in
        match rows with
        | [] ->
            let* () = budget ~now ~deadline in
            Ok Missing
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
           Some consumed;
           Some revoked;
           Some expires;
         ];
        ]
          when subject = f.subject && device = f.device && runner = f.runner
               && resource = f.resource
               && incarnation = f.incarnation
               && suite = f.suite && commitment = f.commitment
               && scopes = string_of_int (scope_mask f.scopes)
               && generation = Int64.to_string f.generation
               && Digestif.SHA256.(to_raw_string (digest_string public_key))
                  = commitment ->
            let a = { context = c; id; binding } in
            if revoked = "1" then
              let* () = budget ~now ~deadline in
              Ok Revoked
            else if revoked <> "0" then Error G.Refused
            else if consumed = "1" then
              let g = { approval = a } in
              let* _ = check_before ~now ~deadline g in
              Ok (Granted g)
            else if consumed <> "0" then Error G.Refused
            else
              let* () =
                Result.map_error (fun _ -> G.Refused) (Clock.preflight db)
              in
              transaction ~now ~deadline db (fun () ->
                  let* micros =
                    Result.map_error (fun _ -> G.Refused) (Clock.observe db)
                  in
                  match int_of_string_opt expires with
                  | Some expiry ->
                      Ok (if expiry <= micros then Expired else Pending a)
                  | None -> Error G.Refused)
        | _ -> Error G.Refused)

let revoke_before ~now ~deadline (Operator c) ~id =
  if not (valid_id id) then Error G.Invalid_input
  else
    with_connection ~now ~deadline c (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* rows =
              storage
                (C.select db
                   "SELECT revoked FROM content_grant_approvals WHERE id=?1"
                   [ C.Text id ])
            in
            match rows with
            | [ [ Some "1" ] ] -> Ok ()
            | [ [ Some "0" ] ] ->
                let* _ =
                  storage
                    (C.run db
                       "UPDATE content_grant_approvals SET revoked=1 WHERE \
                        id=?1"
                       [ C.Text id ])
                in
                let* _ =
                  storage
                    (C.run db
                       "UPDATE content_grants SET revoked=1 WHERE approval=?1"
                       [ C.Text id ])
                in
                audit db c id "revoked"
            | _ -> Error G.Refused))
