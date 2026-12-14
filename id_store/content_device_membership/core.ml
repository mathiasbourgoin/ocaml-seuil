module G = Seuil_content_device.Grant
module C = Seuil_id_store.Connection
module L = Seuil_id_store.Content_grant_location
module Clock = Seuil_id_store.Recovery_clock

type context = { location : L.t; uid : int; domain : Domain.id }
type t = context

type intent = {
  id : string;
  device : string;
  suite : string;
  public_key : string;
  scopes : G.scope list;
  commitment : string;
}

type identity = {
  subject : string;
  runner : string;
  resource : string;
  incarnation : string;
}

type prepared = { context : context; intent : intent; binding : G.binding }

type revoke_prepared = {
  context : context;
  identity : identity;
  intent : intent;
  binding : G.binding;
}

type confirmation = {
  prepared : prepared;
  used : bool Atomic.t;
  clock : unit -> Mtime.t;
  original_deadline : Mtime.t;
}

type ceremony_phase = Writing | Reading | Closed

type ceremony = {
  context : context;
  prepared : prepared;
  origin : Domain.id;
  clock : unit -> Mtime.t;
  mutable deadline : Mtime.t;
  mutable tty : Unix.file_descr option;
  prompt : string;
  expected : string;
  mutable prompt_offset : int;
  input : Buffer.t;
  mutable phase : ceremony_phase;
}

type membership = { id : string; binding : G.binding }

type state =
  | Missing
  | Pending of int64
  | Active of membership
  | Expired of int64
  | Revoked of int64

type error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
  | Conflict

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error Deadline else Ok ()

let valid_id value =
  String.length value > 0
  && String.length value <= 64
  && String.for_all
       (function
         | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' -> true | _ -> false)
       value

let intent ~id ~device ~suite ~public_key ~scopes =
  let commitment = Digestif.SHA256.(to_raw_string (digest_string public_key)) in
  if
    valid_id id && valid_id device && valid_id suite
    && String.length public_key > 0
    && String.length public_key <= 8192
    && scopes <> []
    && List.sort_uniq compare scopes = scopes
  then Ok { id; device; suite; public_key; scopes; commitment }
  else Error Invalid_input

let identity ~subject ~runner ~resource ~incarnation =
  { subject; runner; resource; incarnation }

let map_location = function
  | L.Refused -> Refused
  | L.Deadline -> Deadline
  | L.Unavailable -> Unavailable

let exact_context context =
  context.uid = Unix.geteuid ()
  && context.uid <> 0
  && context.domain = Domain.self ()

let with_connection ~close_error ~now ~deadline context action =
  if not (exact_context context) then Error Refused
  else
    let* () = budget ~now ~deadline in
    let* db =
      Result.map_error map_location
        (L.open_before ~now ~deadline context.location)
    in
    match C.Foreign_primary.capture (fun () -> action db) with
    | Error primary ->
        C.Foreign_primary.after_cleanup primary (fun () -> ignore (C.close db))
    | Ok result -> (
        match C.close db with
        | Ok () -> result
        | Error _ -> Error (close_error result))

let transaction ~now ~deadline db action =
  match
    C.immediate ~before_commit:(fun () -> budget ~now ~deadline) db action
  with
  | Ok result -> result
  | Error _ -> Error Indeterminate

let configure_before ~now ~deadline ~path =
  let* location = Result.map_error map_location (L.validate ~path) in
  let context =
    { location; uid = L.owner_uid location; domain = Domain.self () }
  in
  let* () =
    with_connection
      ~close_error:(fun _ -> Unavailable)
      ~now ~deadline context
      (fun _ -> Ok ())
  in
  Ok context

let scope_mask scopes =
  List.fold_left
    (fun mask -> function
      | G.Read -> mask lor 1 | G.Input -> mask lor 2 | G.Restore -> mask lor 4)
    0 scopes

let binding identity intent generation =
  G.binding
    {
      subject = identity.subject;
      device = intent.device;
      runner = identity.runner;
      resource = identity.resource;
      incarnation = identity.incarnation;
      suite = intent.suite;
      commitment = intent.commitment;
      scopes = intent.scopes;
      generation;
    }
  |> Result.map_error (fun _ -> Invalid_input)

let row_matches identity intent row =
  match row with
  | [
   Some subject;
   Some device;
   Some runner;
   Some resource;
   Some incarnation;
   Some suite;
   Some commitment;
   Some public_key;
   Some scopes;
   Some generation;
   Some consumed;
   Some revoked;
   Some expires;
   Some grant_state;
  ] -> (
      match
        ( Int64.of_string_opt generation,
          int_of_string_opt expires,
          int_of_string_opt scopes,
          consumed,
          revoked,
          grant_state )
      with
      | ( Some generation,
          Some expires,
          Some stored_scopes,
          ("0" | "1"),
          ("0" | "1"),
          ("-1" | "0" | "1") )
        when generation > 0L
             && generation <= 9007199254740991L
             && expires >= 0 && stored_scopes >= 1 && stored_scopes <= 7
             && String.length commitment = 32
             && String.length public_key > 0
             && String.length public_key <= 8192
             && Digestif.SHA256.(to_raw_string (digest_string public_key))
                = commitment
             &&
             let consumed = consumed = "1"
             and revoked = revoked = "1"
             and grant_state = int_of_string grant_state in
             (if consumed then grant_state >= 0 else grant_state = -1)
             && (if grant_state = 1 then revoked else true)
             && (if consumed && revoked then grant_state = 1 else true)
             && if consumed && not revoked then grant_state = 0 else true ->
          if
            subject = identity.subject && device = intent.device
            && runner = identity.runner
            && resource = identity.resource
            && incarnation = identity.incarnation
            && suite = intent.suite
            && commitment = intent.commitment
            && public_key = intent.public_key
            && stored_scopes = scope_mask intent.scopes
          then
            Ok
              ( generation,
                expires,
                consumed = "1",
                revoked = "1",
                grant_state <> "-1" )
          else Error Conflict
      | _ -> Error Refused)
  | _ -> Error Refused

let select_intent db id =
  C.select db
    "SELECT \
     a.subject,a.device,a.runner,a.resource,a.incarnation,a.suite,a.commitment,a.public_key,a.scopes,a.generation,a.consumed,a.revoked,a.expires_us,CASE \
     WHEN g.id IS NULL THEN -1 ELSE g.revoked END FROM content_grant_approvals \
     a LEFT JOIN content_grants g ON g.approval=a.id WHERE a.id=?1"
    [ C.Text id ]
  |> Result.map_error (fun _ -> Unavailable)

let prepare_before ~now ~deadline context ~identity (intent : intent) =
  with_connection
    ~close_error:(function Ok _ -> Indeterminate | Error error -> error)
    ~now ~deadline context
    (fun db ->
      let* () = Result.map_error (fun _ -> Refused) (Clock.preflight db) in
      transaction ~now ~deadline db (fun () ->
          let* existing = select_intent db intent.id in
          match existing with
          | [ row ] ->
              let* generation, _, _, _, _ = row_matches identity intent row in
              let* binding = binding identity intent generation in
              Ok { context; intent; binding }
          | _ :: _ -> Error Refused
          | [] ->
              let* reused =
                C.select db
                  "SELECT id FROM content_grant_approvals WHERE commitment=?1 \
                   LIMIT 1"
                  [ C.Blob intent.commitment ]
                |> Result.map_error (fun _ -> Unavailable)
              in
              let* () = if reused = [] then Ok () else Error Conflict in
              let* count =
                C.select db "SELECT count(*) FROM content_grant_approvals" []
                |> Result.map_error (fun _ -> Unavailable)
              in
              let* () =
                match count with
                | [ [ Some value ] ] -> (
                    match int_of_string_opt value with
                    | Some value when value < 200 -> Ok ()
                    | _ -> Error Refused)
                | _ -> Error Refused
              in
              let* generations =
                C.select db
                  "SELECT COALESCE(MAX(generation),0) FROM \
                   content_grant_approvals"
                  []
                |> Result.map_error (fun _ -> Unavailable)
              in
              let* generation =
                match generations with
                | [ [ Some value ] ] -> (
                    match Int64.of_string_opt value with
                    | Some value when value < 9007199254740991L ->
                        Ok (Int64.succ value)
                    | _ -> Error Refused)
                | _ -> Error Refused
              in
              let* binding = binding identity intent generation in
              let* micros =
                Result.map_error (fun _ -> Refused) (Clock.observe db)
              in
              let* () =
                if micros <= max_int - 60000000 then Ok () else Error Refused
              in
              let fields = G.fields binding in
              let* changed =
                C.run db
                  "INSERT INTO \
                   content_grant_approvals(id,subject,device,runner,resource,incarnation,suite,commitment,public_key,scopes,generation,issued_us,expires_us) \
                   VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)"
                  [
                    C.Text intent.id;
                    C.Text fields.subject;
                    C.Text fields.device;
                    C.Text fields.runner;
                    C.Text fields.resource;
                    C.Text fields.incarnation;
                    C.Text fields.suite;
                    C.Blob fields.commitment;
                    C.Blob intent.public_key;
                    C.Int (scope_mask fields.scopes);
                    C.Int (Int64.to_int fields.generation);
                    C.Int micros;
                    C.Int (micros + 60000000);
                  ]
                |> Result.map_error (fun _ -> Unavailable)
              in
              if changed = 1 then Ok { context; intent; binding }
              else Error Indeterminate))

let confirmation_text (prepared : prepared) =
  let fields = G.fields prepared.binding in
  "approve "
  ^ Digestif.SHA256.(
      to_hex
        (digest_string
           (String.concat "\000"
              [
                prepared.intent.id;
                fields.subject;
                fields.device;
                fields.runner;
                fields.resource;
                fields.incarnation;
                fields.suite;
                fields.commitment;
                Int64.to_string fields.generation;
                String.concat ","
                  (List.map
                     (function
                       | G.Read -> "read"
                       | G.Input -> "input"
                       | G.Restore -> "restore")
                     fields.scopes);
              ])))

external tty_device : Unix.file_descr -> int64 = "seuil_membership_tty_device"
external tty_owner : Unix.file_descr -> int = "seuil_membership_tty_owner"

let same_terminal left right =
  let a = tty_device left and b = tty_device right in
  a <> 0L && a = b

let prompt (prepared : prepared) =
  let fields = G.fields prepared.binding in
  let text = confirmation_text prepared in
  let scopes =
    String.concat ","
      (List.map
         (function
           | G.Read -> "read" | G.Input -> "input" | G.Restore -> "restore")
         fields.scopes)
  in
  ( text,
    String.concat "\n"
      [
        "Independent local content-device membership";
        "intent=" ^ prepared.intent.id;
        "subject=" ^ fields.subject;
        "device=" ^ fields.device;
        "runner=" ^ fields.runner;
        "resource=" ^ fields.resource;
        "incarnation=" ^ fields.incarnation;
        "suite=" ^ fields.suite;
        "scopes=" ^ scopes;
        "generation=" ^ Int64.to_string fields.generation;
        ("public-key-commitment="
        ^ Digestif.SHA256.(to_hex (digest_string prepared.intent.public_key)));
        "Type " ^ text;
        "";
      ] )

let close_descriptor tty = try Unix.close tty with Unix.Unix_error _ -> ()

let close_ceremony ceremony =
  ceremony.phase <- Closed;
  match ceremony.tty with
  | None -> ()
  | Some tty ->
      ceremony.tty <- None;
      close_descriptor tty

let fail_ceremony ceremony error =
  close_ceremony ceremony;
  Error error

let with_exception_cleanup ceremony action =
  match action () with
  | result -> result
  | exception primary ->
      let trace = Printexc.get_raw_backtrace () in
      close_ceremony ceremony;
      Printexc.raise_with_backtrace primary trace

let begin_local_before ~now ~deadline context (prepared : prepared) =
  let* () = budget ~now ~deadline in
  let* () = Result.map_error map_location (L.revalidate context.location) in
  if prepared.context != context || not (exact_context context) then
    Error Refused
  else
    match
      Unix.openfile "/dev/tty"
        [ Unix.O_RDWR; Unix.O_CLOEXEC; Unix.O_NOCTTY; Unix.O_NONBLOCK ]
        0
    with
    | exception Unix.Unix_error _ -> Error Refused
    | tty -> (
        try
          if
            (not (Unix.isatty tty))
            || tty_owner tty <> context.uid
            || same_terminal tty Unix.stdout
            || same_terminal tty Unix.stderr
          then (
            close_descriptor tty;
            Error Refused)
          else
            let expected, rendered_prompt = prompt prepared in
            Ok
              {
                context;
                prepared;
                origin = Domain.self ();
                clock = now;
                deadline;
                tty = Some tty;
                prompt = rendered_prompt;
                expected;
                prompt_offset = 0;
                input = Buffer.create 80;
                phase = Writing;
              }
        with
        | Unix.Unix_error _ ->
            close_descriptor tty;
            Error Unavailable
        | primary ->
            let trace = Printexc.get_raw_backtrace () in
            close_descriptor tty;
            Printexc.raise_with_backtrace primary trace)

let progress_local_before ~deadline ceremony =
  if ceremony.phase = Closed then Error Refused
  else
    with_exception_cleanup ceremony (fun () ->
        if
          ceremony.origin <> Domain.self ()
          || not (exact_context ceremony.context)
        then fail_ceremony ceremony Refused
        else (
          if Mtime.compare deadline ceremony.deadline < 0 then
            ceremony.deadline <- deadline;
          match budget ~now:ceremony.clock ~deadline:ceremony.deadline with
          | Error error -> fail_ceremony ceremony error
          | Ok () -> (
              match ceremony.tty with
              | None -> fail_ceremony ceremony Refused
              | Some tty -> (
                  try
                    match ceremony.phase with
                    | Closed -> Error Refused
                    | Writing ->
                        let remaining =
                          String.length ceremony.prompt - ceremony.prompt_offset
                        in
                        if remaining = 0 then (
                          ceremony.phase <- Reading;
                          Ok `Pending)
                        else
                          let written =
                            Unix.write_substring tty ceremony.prompt
                              ceremony.prompt_offset remaining
                          in
                          if written = 0 then fail_ceremony ceremony Unavailable
                          else (
                            ceremony.prompt_offset <-
                              ceremony.prompt_offset + written;
                            if
                              ceremony.prompt_offset
                              = String.length ceremony.prompt
                            then ceremony.phase <- Reading;
                            Ok `Pending)
                    | Reading -> (
                        let bytes = Bytes.create 1 in
                        let count =
                          Unix.read tty bytes 0 (Bytes.length bytes)
                        in
                        if count = 0 then fail_ceremony ceremony Unavailable
                        else
                          match Bytes.get bytes 0 with
                          | '\n' | '\r' ->
                              if
                                Buffer.contents ceremony.input
                                = ceremony.expected
                              then (
                                let confirmation =
                                  {
                                    prepared = ceremony.prepared;
                                    used = Atomic.make false;
                                    clock = ceremony.clock;
                                    original_deadline = ceremony.deadline;
                                  }
                                in
                                close_ceremony ceremony;
                                Ok (`Confirmed confirmation))
                              else fail_ceremony ceremony Refused
                          | character when Buffer.length ceremony.input < 80 ->
                              Buffer.add_char ceremony.input character;
                              Ok `Pending
                          | _ -> fail_ceremony ceremony Refused)
                  with
                  | Unix.Unix_error
                      ((Unix.EAGAIN | Unix.EWOULDBLOCK | Unix.EINTR), _, _) ->
                      Ok `Pending
                  | Unix.Unix_error _ -> fail_ceremony ceremony Unavailable))))

let cancel_local = close_ceremony

let confirm_local_before ~now ~deadline context prepared =
  let* ceremony = begin_local_before ~now ~deadline context prepared in
  with_exception_cleanup ceremony (fun () ->
      let rec drive () =
        match progress_local_before ~deadline ceremony with
        | Error error -> Error error
        | Ok (`Confirmed confirmation) -> Ok confirmation
        | Ok `Pending -> (
            match ceremony.tty with
            | None -> fail_ceremony ceremony Refused
            | Some tty -> (
                let sampled = now () in
                if Mtime.compare sampled ceremony.deadline >= 0 then
                  fail_ceremony ceremony Deadline
                else
                  let remaining =
                    Mtime.Span.to_float_ns
                      (Mtime.span sampled ceremony.deadline)
                    /. 1e9
                  in
                  try
                    let readable, writable, _ =
                      match ceremony.phase with
                      | Writing -> Unix.select [] [ tty ] [] (max 0. remaining)
                      | Reading -> Unix.select [ tty ] [] [] (max 0. remaining)
                      | Closed -> ([], [], [])
                    in
                    if readable = [] && writable = [] then
                      fail_ceremony ceremony Deadline
                    else drive ()
                  with Unix.Unix_error _ -> fail_ceremony ceremony Unavailable))
      in
      drive ())

let confirm_passkey_before ~now ~deadline (prepared : prepared) =
  if not (exact_context prepared.context) then Error Refused
  else
    let* () = budget ~now ~deadline in
    Ok
      {
        prepared;
        used = Atomic.make false;
        clock = now;
        original_deadline = deadline;
      }

let audit db context id action =
  let* changed =
    C.run db
      "INSERT INTO content_grant_audit(approval,action,actor_uid) VALUES \
       (?1,?2,?3)"
      [ C.Text id; C.Text action; C.Int context.uid ]
    |> Result.map_error (fun _ -> Unavailable)
  in
  if changed = 1 then Ok () else Error Indeterminate

let active_duplicate db (prepared : prepared) =
  let fields = G.fields prepared.binding in
  C.select db
    "SELECT a.id FROM content_grant_approvals a JOIN content_grants g ON \
     g.approval=a.id WHERE a.subject=?1 AND a.device=?2 AND a.id<>?3 AND \
     a.consumed=1 AND a.revoked=0 AND g.revoked=0 LIMIT 1"
    [ C.Text fields.subject; C.Text fields.device; C.Text prepared.intent.id ]
  |> Result.map_error (fun _ -> Unavailable)

let approve_before ~now ~deadline context (prepared : prepared)
    (confirmation : confirmation) =
  if
    prepared.context != context
    || confirmation.prepared != prepared
    || not (Atomic.compare_and_set confirmation.used false true)
  then Error Refused
  else
    let deadline =
      if Mtime.compare deadline confirmation.original_deadline < 0 then deadline
      else confirmation.original_deadline
    in
    let now = confirmation.clock in
    let* () = budget ~now ~deadline in
    with_connection
      ~close_error:(function Ok _ -> Indeterminate | Error error -> error)
      ~now ~deadline context
      (fun db ->
        let* () = Result.map_error (fun _ -> Refused) (Clock.preflight db) in
        transaction ~now ~deadline db (fun () ->
            let* rows = select_intent db prepared.intent.id in
            let identity =
              let fields = G.fields prepared.binding in
              identity ~subject:fields.subject ~runner:fields.runner
                ~resource:fields.resource ~incarnation:fields.incarnation
            in
            match rows with
            | [ row ] ->
                let* generation, expires, consumed, revoked, granted =
                  row_matches identity prepared.intent row
                in
                if generation <> (G.fields prepared.binding).generation then
                  Error Conflict
                else if revoked then Error Refused
                else if consumed && granted then
                  Ok { id = prepared.intent.id; binding = prepared.binding }
                else if consumed || granted then Error Refused
                else
                  let* micros =
                    Result.map_error (fun _ -> Refused) (Clock.observe db)
                  in
                  if expires <= micros then Error Refused
                  else
                    let* duplicate = active_duplicate db prepared in
                    let* () =
                      if duplicate = [] then Ok () else Error Conflict
                    in
                    let* key_reuse =
                      C.select db
                        "SELECT id FROM content_grant_approvals WHERE \
                         commitment=?1 AND id<>?2 LIMIT 1"
                        [
                          C.Blob prepared.intent.commitment;
                          C.Text prepared.intent.id;
                        ]
                      |> Result.map_error (fun _ -> Unavailable)
                    in
                    let* () =
                      if key_reuse = [] then Ok () else Error Conflict
                    in
                    let* changed =
                      C.run db
                        "UPDATE content_grant_approvals SET consumed=1 WHERE \
                         id=?1 AND consumed=0 AND revoked=0 AND expires_us>?2"
                        [ C.Text prepared.intent.id; C.Int micros ]
                      |> Result.map_error (fun _ -> Unavailable)
                    in
                    if changed <> 1 then Error Indeterminate
                    else
                      let* inserted =
                        C.run db
                          "INSERT INTO content_grants(id,approval) VALUES \
                           (?1,?1)"
                          [ C.Text prepared.intent.id ]
                        |> Result.map_error (fun _ -> Unavailable)
                      in
                      if inserted <> 1 then Error Indeterminate
                      else
                        let* () =
                          audit db context prepared.intent.id "approved"
                        in
                        let* () =
                          audit db context prepared.intent.id "consumed"
                        in
                        Ok
                          {
                            id = prepared.intent.id;
                            binding = prepared.binding;
                          }
            | [] -> Error Conflict
            | _ -> Error Refused))

let status_before ~now ~deadline context ~identity (intent : intent) =
  with_connection
    ~close_error:(fun _ -> Unavailable)
    ~now ~deadline context
    (fun db ->
      let* rows = select_intent db intent.id in
      match rows with
      | [] ->
          let* () = budget ~now ~deadline in
          Ok Missing
      | [ row ] ->
          let* generation, expires, consumed, revoked, granted =
            row_matches identity intent row
          in
          let* stored_binding = binding identity intent generation in
          if revoked then Ok (Revoked generation)
          else if consumed && granted then
            Ok (Active { id = intent.id; binding = stored_binding })
          else if consumed || granted then Error Refused
          else
            let* () =
              Result.map_error (fun _ -> Refused) (Clock.preflight db)
            in
            transaction ~now ~deadline db (fun () ->
                let* micros =
                  Result.map_error (fun _ -> Refused) (Clock.observe db)
                in
                Ok
                  (if expires <= micros then Expired generation
                   else Pending generation))
      | _ -> Error Refused)

let prepare_revoke_before ~now ~deadline context ~identity (intent : intent) =
  with_connection
    ~close_error:(fun _ -> Unavailable)
    ~now ~deadline context
    (fun db ->
      let* rows = select_intent db intent.id in
      match rows with
      | [ row ] ->
          let* generation, _, _, revoked, _ = row_matches identity intent row in
          let* () = if revoked then Error Refused else Ok () in
          let* binding = binding identity intent generation in
          Ok { context; identity; intent; binding }
      | [] -> Error Refused
      | _ -> Error Refused)

let revoke_before ~now ~deadline context ~identity (intent : intent) =
  with_connection
    ~close_error:(function Ok _ -> Indeterminate | Error error -> error)
    ~now ~deadline context
    (fun db ->
      transaction ~now ~deadline db (fun () ->
          let* rows = select_intent db intent.id in
          match rows with
          | [ row ] ->
              let* _, _, _, revoked, _ = row_matches identity intent row in
              if revoked then Ok ()
              else
                let* changed =
                  C.run db
                    "UPDATE content_grant_approvals SET revoked=1 WHERE id=?1 \
                     AND revoked=0"
                    [ C.Text intent.id ]
                  |> Result.map_error (fun _ -> Unavailable)
                in
                if changed <> 1 then Error Indeterminate
                else
                  let* _ =
                    C.run db
                      "UPDATE content_grants SET revoked=1 WHERE approval=?1 \
                       AND revoked=0"
                      [ C.Text intent.id ]
                    |> Result.map_error (fun _ -> Unavailable)
                  in
                  audit db context intent.id "revoked"
          | [] -> Error Refused
          | _ -> Error Refused))

let revoke_prepared_before ~now ~deadline context (prepared : revoke_prepared) =
  if prepared.context != context then Error Refused
  else
    with_connection
      ~close_error:(function Ok _ -> Indeterminate | Error error -> error)
      ~now ~deadline context
      (fun db ->
        transaction ~now ~deadline db (fun () ->
            let* rows = select_intent db prepared.intent.id in
            match rows with
            | [ row ] ->
                let* generation, _, _, revoked, _ =
                  row_matches prepared.identity prepared.intent row
                in
                if generation <> (G.fields prepared.binding).generation then
                  Error Conflict
                else if revoked then Ok ()
                else
                  let* changed =
                    C.run db
                      "UPDATE content_grant_approvals SET revoked=1 WHERE \
                       id=?1 AND generation=?2 AND revoked=0"
                      [
                        C.Text prepared.intent.id;
                        C.Int (Int64.to_int generation);
                      ]
                    |> Result.map_error (fun _ -> Unavailable)
                  in
                  if changed <> 1 then Error Indeterminate
                  else
                    let* _ =
                      C.run db
                        "UPDATE content_grants SET revoked=1 WHERE approval=?1 \
                         AND revoked=0"
                        [ C.Text prepared.intent.id ]
                      |> Result.map_error (fun _ -> Unavailable)
                    in
                    audit db context prepared.intent.id "revoked"
            | [] -> Error Refused
            | _ -> Error Refused))

let membership_id (membership : membership) = membership.id
let membership_binding (membership : membership) = membership.binding
let prepared_binding (prepared : prepared) = prepared.binding
let revoke_prepared_binding (prepared : revoke_prepared) = prepared.binding
let requested_scopes (intent : intent) = intent.scopes
