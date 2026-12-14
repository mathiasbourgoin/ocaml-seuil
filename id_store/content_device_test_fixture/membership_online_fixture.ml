module R = Seuil_id_http.Runner_online_authority
module A = R.Lanes
module S = Seuil_content_device_store.Membership_store_fixture
module G = Seuil_id_store.Content_grant_location
module C = Seuil_id_store.Connection

type slot = A | B
type error = Invalid_input | Refused | Busy | Deadline | Unavailable | Unknown

type commissioning_error =
  [ `Invalid_input
  | `Refused
  | `Busy
  | `Deadline
  | `Unavailable
  | `Unknown
  | `Indeterminate
  | `Conflict ]

type response_delivery =
  | Deliver
  | Lose_response_after_commit
  | Membership_indeterminate

type commissioning_request = {
  id : string;
  device : string;
  suite : string;
  public_key : string;
  scopes : Seuil_content_device.Grant.scope list;
}

module type PUBLIC_OBSERVATION = sig
  type artifact

  val derive : R.facts -> (artifact, error) result
  val canonical_public_bytes : artifact -> string
end

module type COMMISSIONING = sig
  type pending
  type approval

  val prepare : unit -> (string * pending, error) result
  val compare_complete : pending -> expected:string -> (approval, error) result

  val commit :
    pending -> approval ->
    (Seuil_content_device_membership.Membership.membership, error) result
end

module type OBSERVED_PASSKEY_COMMISSIONING = sig
  type pending
  type observation_approval
  type passkey_approval
  type durable_intent

  val prepare :
    unit ->
    (string *
     Seuil_content_device_membership.Membership.passkey_request_options *
     pending * durable_intent, commissioning_error)
    result

  val compare_complete :
    pending -> expected:string -> (observation_approval, commissioning_error) result

  val finish_passkey :
    pending ->
    Seuil_content_device_membership.Membership.passkey_response ->
    (passkey_approval, commissioning_error) result

  val commit :
    pending -> observation_approval -> passkey_approval ->
    (Seuil_content_device_membership.Membership.membership, commissioning_error) result

  val status :
    deadline:Mtime.t -> durable_intent ->
    (Seuil_content_device_membership.Membership.state, commissioning_error) result
end

type evidence_inputs = {
  request_packet : string;
  audit_log : string;
  stdout : string;
  stderr : string;
}

type evidence_surface =
  | Request_packet
  | Database
  | Database_journal
  | Database_wal
  | Database_shm
  | Audit_log
  | Stdout
  | Stderr

type evidence_policy = { forbidden : string list }

type t = {
  lanes : A.t;
  mutable current : A.authority;
  lane : A.lane;
  issue : deadline:Mtime.t -> (string, error) result;
  now : unit -> Mtime.t;
  original_deadline : Mtime.t;
  store : string;
}

type identity = { dev : int; ino : int; uid : int }

type owned_store = {
  main : identity;
  journal : identity option;
  wal : identity option;
  shm : identity option;
}

let context t = t.lanes
let authority t = t.current
let store_path t = t.store
let ( let* ) = Result.bind

let target = function
  | A -> ("terminal-a", "00000000000000000000000000000001")
  | B -> ("terminal-b", "00000000000000000000000000000002")

let online_error = function
  | R.Refused -> Refused
  | R.Busy -> Busy
  | R.Deadline -> Deadline
  | R.Unavailable -> Unavailable
  | R.Unknown -> Unknown

let store_error = function
  | Seuil_content_device.Grant.Invalid_input -> Invalid_input
  | Seuil_content_device.Grant.Refused -> Refused
  | Seuil_content_device.Grant.Deadline -> Deadline
  | Seuil_content_device.Grant.Unavailable -> Unavailable
  | Seuil_content_device.Grant.Indeterminate -> Unknown

let location_error = function
  | G.Refused -> Refused
  | G.Deadline -> Deadline
  | G.Unavailable -> Unavailable

let stage label result =
  match result with
  | Error error ->
      ignore (Seuil_id_store.Cli_output.line Unix.stderr
        ("membership fixture stage failed: " ^ label));
      Error error
  | Ok value -> Ok value

let membership_error = function
  | Seuil_content_device_membership.Membership.Invalid_input -> Invalid_input
  | Seuil_content_device_membership.Membership.Refused -> Refused
  | Seuil_content_device_membership.Membership.Deadline -> Deadline
  | Seuil_content_device_membership.Membership.Unavailable -> Unavailable
  | Seuil_content_device_membership.Membership.Indeterminate -> Unknown
  | Seuil_content_device_membership.Membership.Conflict -> Refused

let commissioning_membership_error = function
  | Seuil_content_device_membership.Membership.Invalid_input -> `Invalid_input
  | Seuil_content_device_membership.Membership.Refused -> `Refused
  | Seuil_content_device_membership.Membership.Deadline -> `Deadline
  | Seuil_content_device_membership.Membership.Unavailable -> `Unavailable
  | Seuil_content_device_membership.Membership.Indeterminate -> `Indeterminate
  | Seuil_content_device_membership.Membership.Conflict -> `Conflict

let commissioning_fixture_error = function
  | Invalid_input -> `Invalid_input
  | Refused -> `Refused
  | Busy -> `Busy
  | Deadline -> `Deadline
  | Unavailable -> `Unavailable
  | Unknown -> `Unknown

let budget clock deadline =
  if Mtime.compare (Eio.Time.Mono.now clock) deadline >= 0 then Error Deadline
  else Ok ()

let identity_fd fd =
  let stat = Unix.fstat fd in
  if stat.Unix.st_kind <> Unix.S_REG then Error Refused
  else Ok { dev = stat.st_dev; ino = stat.st_ino; uid = stat.st_uid }

let same_identity expected stat =
  stat.Unix.st_kind = Unix.S_REG
  && stat.st_dev = expected.dev && stat.st_ino = expected.ino
  && stat.st_uid = expected.uid

let quarantine_name path =
  let suffix =
    Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet
      (Mirage_crypto_rng.generate 18)
  in
  path ^ ".seuil-cleanup-" ^ suffix

let remove_exact path expected =
  match Unix.lstat path with
  | stat when same_identity expected stat -> (
      (* Detach the checked name atomically before unlink. The unguessable name
         closes the ordinary check/unlink substitution window; a surprising
         object at quarantine is preserved rather than deleted. *)
      let quarantine = quarantine_name path in
      try
        Unix.rename path quarantine;
        match Unix.lstat quarantine with
        | moved when same_identity expected moved ->
            Unix.unlink quarantine;
            Ok ()
        | _ -> Error Unavailable
        | exception Unix.Unix_error _ -> Error Unavailable
      with Unix.Unix_error _ -> Error Unavailable)
  | _ -> Error Unavailable
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok ()
  | exception Unix.Unix_error _ -> Error Unavailable

let optional_identity path =
  match Unix.lstat path with
  | stat when stat.Unix.st_kind = Unix.S_REG ->
      Ok (Some { dev = stat.st_dev; ino = stat.st_ino; uid = stat.st_uid })
  | _ -> Error Unavailable
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok None
  | exception Unix.Unix_error _ -> Error Unavailable

let capture_store path main =
  let* journal = optional_identity (path ^ "-journal") in
  let* wal = optional_identity (path ^ "-wal") in
  let* shm = optional_identity (path ^ "-shm") in
  Ok { main; journal; wal; shm }

let cleanup_owned path expected =
  match expected with
  | Some identity -> remove_exact path identity
  | None -> (
      match Unix.lstat path with
      | _ -> Error Unavailable
      | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok ()
      | exception Unix.Unix_error _ -> Error Unavailable)

let cleanup_store path owned =
  match owned with
  | None -> Ok ()
  | Some expected ->
      (* Inspect every owned name even when another one is missing or replaced;
         a hostile leaf must not suppress cleanup of independent exact inodes. *)
      let results =
        [
          cleanup_owned (path ^ "-journal") expected.journal;
          cleanup_owned (path ^ "-wal") expected.wal;
          cleanup_owned (path ^ "-shm") expected.shm;
          cleanup_owned path (Some expected.main);
        ]
      in
      if List.for_all Result.is_ok results then Ok () else Error Unavailable

let bounded_deadline t supplied =
  if Mtime.compare supplied t.original_deadline < 0 then supplied
  else t.original_deadline

let commissioning_current t authority =
  if Mtime.compare (t.now ()) t.original_deadline >= 0 then Error Deadline
  else
    match A.check t.lanes ~deadline:t.original_deadline authority with
    | Ok _ when authority == t.current -> Ok ()
    | Ok _ | Error _ -> Error Refused

let with_commissioning t (module Observation : PUBLIC_OBSERVATION) request
    consumer =
  let module C = struct
    module M = Seuil_content_device_membership.Membership

    type pending = {
      store : M.t;
      prepared : M.prepared;
      artifact : string;
      authority : A.authority;
      mutable compared : bool;
      mutable consumed : bool;
      mutable committed : M.membership option;
    }

    type approval = { pending : pending; mutable consumed : bool }

    let prepared_once = ref false
    let configured_store = ref None

    let rec current (pending : pending) =
      if pending.consumed then Error Refused
      else commissioning_current t pending.authority

    and budget_clock () =
      if Mtime.compare (t.now ()) t.original_deadline >= 0 then Error Deadline
      else Ok ()

    let prepare () =
      let* () = budget_clock () in
      if !prepared_once then Error Refused
      else
        let* artifact = Observation.derive (A.facts t.current) in
        let artifact = Observation.canonical_public_bytes artifact in
        let* () =
          if String.length artifact = 0 || String.length artifact > 65_536 then
            Error Invalid_input
          else Ok ()
        in
        let* store =
          match !configured_store with
          | Some store -> Ok store
          | None ->
              let* store =
                Result.map_error membership_error
                  (M.configure_before ~now:t.now ~deadline:t.original_deadline
                     ~path:t.store)
              in
              configured_store := Some store;
              Ok store
        in
        let* intent =
          Result.map_error membership_error
            (M.intent ~id:request.id ~device:request.device ~suite:request.suite
               ~public_key:request.public_key ~scopes:request.scopes)
        in
        let* prepared =
          Result.map_error membership_error
            (M.prepare_before ~now:t.now ~deadline:t.original_deadline store
               ~context:t.lanes ~authority:t.current intent)
        in
        prepared_once := true;
        Ok
          ( artifact,
            {
              store;
              prepared;
              artifact;
              authority = t.current;
              compared = false;
              consumed = false;
              committed = None;
            }
          )

    let compare_complete (pending : pending) ~expected =
      let* () = current pending in
      if pending.compared then Error Refused
      else if not (String.equal pending.artifact expected) then (
        pending.consumed <- true;
        Error Refused)
      else (
        pending.compared <- true;
        Ok { pending; consumed = false })

    let commit (pending : pending) (approval : approval) =
      let* () = current pending in
      if approval.consumed || approval.pending != pending || not pending.compared
      then Error Refused
      else (
        let* current_artifact = Observation.derive (A.facts t.current) in
        let current_artifact = Observation.canonical_public_bytes current_artifact in
        let* () =
          if String.equal pending.artifact current_artifact then Ok ()
          else Error Refused
        in
        approval.consumed <- true;
        pending.consumed <- true;
        let* confirmation =
          Result.map_error membership_error
            (M.confirm_local_before ~now:t.now ~deadline:t.original_deadline
               pending.store pending.prepared)
        in
        let result =
          Result.map_error membership_error
            (M.approve_before ~now:t.now ~deadline:t.original_deadline
               pending.store pending.prepared confirmation)
        in
        match result with
        | Ok membership ->
            pending.committed <- Some membership;
            Ok membership
        | Error error -> Error error)
  end in
  consumer (module C : COMMISSIONING)

let with_observed_passkey_commissioning (type credentials)
    t (module Observation : PUBLIC_OBSERVATION)
    (module Credentials :
      Seuil_content_device_membership.Membership.PINNED_OWNER_CREDENTIAL
        with type t = credentials)
    ~credentials ~relying_party ~response_delivery request consumer =
  let module C = struct
    module M = Seuil_content_device_membership.Membership
    module P = M.Passkey (Credentials)

    type pending = {
      store : M.t;
      intent : M.intent;
      ceremony : P.pair_ceremony;
      artifact : string;
      authority : A.authority;
      subject : string;
      runner : string;
      resource : string;
      incarnation : string;
      epoch : int64;
      mutable observation_compared : bool;
      mutable passkey_finished : bool;
      mutable consumed : bool;
    }

    type observation_approval = {
      observation_pending : pending;
      mutable observation_consumed : bool;
    }

    type passkey_approval = {
      passkey_pending : pending;
      confirmation : P.pair_confirmation;
      mutable passkey_consumed : bool;
    }

    type durable_intent = {
      durable_pending : pending;
      intent : M.intent;
      artifact : string;
    }

    let prepared_once = ref false
    let configured_store = ref None
    let pending_ceremony = ref None
    (* Closed, private evidence that this composition crosses the membership
       mutation boundary at most once. *)
    let activation_calls = ref 0

    let budget_clock () =
      if Mtime.compare (t.now ()) t.original_deadline >= 0 then Error `Deadline
      else Ok ()

    let live pending =
      if pending.consumed then Error `Refused
      else
        Result.map_error commissioning_fixture_error
          (commissioning_current t pending.authority)

    let derive_complete () =
      let* artifact =
        Result.map_error commissioning_fixture_error
          (Observation.derive (A.facts t.current))
      in
      let bytes = Observation.canonical_public_bytes artifact in
      if String.length bytes = 0 || String.length bytes > 65_536 then
        Error `Invalid_input
      else Ok bytes

    let exact_current_lane pending =
      let facts = A.facts t.current in
      if
        String.equal pending.subject (R.subject facts)
        && String.equal pending.runner (R.runner_id facts)
        && String.equal pending.resource (R.resource facts)
        && String.equal pending.incarnation (R.incarnation facts)
        && Int64.equal pending.epoch (R.epoch facts)
      then Ok ()
      else Error `Refused

    let prepare () =
      let* () = budget_clock () in
      if !prepared_once then Error `Refused
      else
        let* artifact = derive_complete () in
        let* store =
          match !configured_store with
          | Some store -> Ok store
          | None ->
              let* store =
                Result.map_error commissioning_membership_error
                  (M.configure_before ~now:t.now ~deadline:t.original_deadline
                     ~path:t.store)
              in
              configured_store := Some store;
              Ok store
        in
        let* intent =
          Result.map_error commissioning_membership_error
            (M.intent ~id:request.id ~device:request.device ~suite:request.suite
               ~public_key:request.public_key ~scopes:request.scopes)
        in
        let* prepared =
          Result.map_error commissioning_membership_error
            (M.prepare_before ~now:t.now ~deadline:t.original_deadline store
               ~context:t.lanes ~authority:t.current intent)
        in
        let* options, ceremony =
          Result.map_error commissioning_membership_error
            (P.begin_pair_before ~now:t.now ~deadline:t.original_deadline
               credentials store ~relying_party prepared)
        in
        prepared_once := true;
        let facts = A.facts t.current in
        let pending =
          {
            store;
            intent;
            ceremony;
            artifact;
            authority = t.current;
            subject = R.subject facts;
            runner = R.runner_id facts;
            resource = R.resource facts;
            incarnation = R.incarnation facts;
            epoch = R.epoch facts;
            observation_compared = false;
            passkey_finished = false;
            consumed = false;
          }
        in
        pending_ceremony := Some pending;
        Ok
          ( artifact,
            options,
            pending,
            { durable_pending = pending; intent; artifact } )

    let compare_complete pending ~expected =
      let* () = live pending in
      if pending.observation_compared then Error `Refused
      else if String.compare pending.artifact expected <> 0 then (
        pending.consumed <- true;
        P.cancel_pair pending.ceremony;
        Error `Refused)
      else (
        pending.observation_compared <- true;
        Ok
          {
            observation_pending = pending;
            observation_consumed = false;
          })

    let finish_passkey pending response =
      let* () = live pending in
      if pending.passkey_finished then Error `Refused
      else (
        pending.passkey_finished <- true;
        match
          Result.map_error commissioning_membership_error
            (P.finish_pair_before ~deadline:t.original_deadline credentials
               pending.ceremony response)
        with
        | Ok confirmation ->
            pending_ceremony := None;
            Ok
              {
                passkey_pending = pending;
                confirmation;
                passkey_consumed = false;
              }
        | Error error ->
            pending.consumed <- true;
            Error error)

    let commit pending observation passkey =
      let* () = live pending in
      if
        observation.observation_consumed
        || passkey.passkey_consumed
        || observation.observation_pending != pending
        || passkey.passkey_pending != pending
        || not pending.observation_compared
        || not pending.passkey_finished
        || !activation_calls <> 0
      then Error `Refused
      else
        let* current_artifact = derive_complete () in
        if String.compare pending.artifact current_artifact <> 0 then (
          pending.consumed <- true;
          Error `Refused)
        else (
          observation.observation_consumed <- true;
          passkey.passkey_consumed <- true;
          pending.consumed <- true;
          incr activation_calls;
          let activation =
            match response_delivery with
            | Membership_indeterminate -> Error M.Indeterminate
            | Deliver | Lose_response_after_commit ->
                P.approve_before ~deadline:t.original_deadline pending.store
                  passkey.confirmation
          in
          match Result.map_error commissioning_membership_error activation with
          | Ok _ when response_delivery = Lose_response_after_commit ->
              Error `Indeterminate
          | result -> result)

    let status ~deadline durable =
      let* () =
        if Mtime.compare (t.now ()) deadline >= 0 then Error `Deadline else Ok ()
      in
      let pending = durable.durable_pending in
      let* () = exact_current_lane pending in
      let* current_artifact = derive_complete () in
      if String.compare durable.artifact current_artifact <> 0 then Error `Refused
      else
        Result.map_error commissioning_membership_error
          (M.status_before ~now:t.now ~deadline pending.store
             ~context:t.lanes ~authority:t.current durable.intent)

    let cleanup () =
      match !pending_ceremony with
      | None -> ()
      | Some pending ->
          pending_ceremony := None;
          pending.consumed <- true;
          P.cancel_pair pending.ceremony
  end in
  Fun.protect ~finally:C.cleanup (fun () ->
      consumer (module C : OBSERVED_PASSKEY_COMMISSIONING))

let evidence_limit = 1_048_576
let forbidden_limit = 256
let forbidden_count_limit = 64
let inspection_work_limit = 268_435_456

let evidence_policy ~forbidden =
  if
    forbidden = []
    || List.length forbidden > forbidden_count_limit
    || List.exists
         (fun bytes ->
           String.length bytes = 0 || String.length bytes > forbidden_limit)
         forbidden
  then Error Invalid_input
  else Ok { forbidden }

let read_exact_bounded ~clock ~deadline path expected =
  match expected with
  | None -> Ok ""
  | Some identity -> (
      try
        let fd = Unix.openfile path [ Unix.O_RDONLY; Unix.O_CLOEXEC ] 0 in
        Fun.protect
          ~finally:(fun () -> Unix.close fd)
          (fun () ->
            let* actual = identity_fd fd in
            if actual <> identity then Error Unavailable
            else
              let stat = Unix.fstat fd in
              if stat.Unix.st_size > evidence_limit then Error Refused
              else
                let bytes = Bytes.create stat.Unix.st_size in
                let rec read offset =
                  let* () = budget clock deadline in
                  if offset = Bytes.length bytes then Ok (Bytes.unsafe_to_string bytes)
                  else
                    let count =
                      Unix.read fd bytes offset
                        (min 4096 (Bytes.length bytes - offset))
                    in
                    if count = 0 then Error Unavailable else read (offset + count)
                in
                read 0)
      with Unix.Unix_error _ -> Error Unavailable)

let inspection_budget clock deadline = budget clock deadline

let evidence_inputs_bounded inputs =
  List.for_all
    (fun bytes -> String.length bytes <= evidence_limit)
    [ inputs.request_packet; inputs.audit_log; inputs.stdout; inputs.stderr ]

let inspect_evidence ~clock ~deadline ~path ~owned (inputs : evidence_inputs)
    policy =
  let* () = inspection_budget clock deadline in
  if not (evidence_inputs_bounded inputs) then
    Error Refused
  else
    let* database = read_exact_bounded ~clock ~deadline path (Some owned.main) in
    let* database_journal =
      read_exact_bounded ~clock ~deadline (path ^ "-journal") owned.journal
    in
    let* database_wal = read_exact_bounded ~clock ~deadline (path ^ "-wal") owned.wal in
    let* database_shm = read_exact_bounded ~clock ~deadline (path ^ "-shm") owned.shm in
    (* Whole surfaces are bounded above. Matching itself is index-based: it
       creates no substring or result value per candidate offset. *)
    let request_packet_surface = inputs.request_packet in
    let database_surface = database in
    let journal_surface = database_journal in
    let wal_surface = database_wal in
    let shm_surface = database_shm in
    let audit_surface = inputs.audit_log in
    let stdout_surface = inputs.stdout in
    let stderr_surface = inputs.stderr in
    let surfaces =
      [| request_packet_surface; database_surface; journal_surface; wal_surface;
         shm_surface; audit_surface; stdout_surface; stderr_surface |]
    in
    let needles = Array.of_list policy.forbidden in
    let exception Scan_deadline in
    let exception Scan_refused in
    let work = ref 0 in
    let checkpoint () =
      if !work >= inspection_work_limit then raise_notrace Scan_refused;
      if
        !work land 4095 = 0
        && Mtime.compare (Eio.Time.Mono.now clock) deadline >= 0
      then raise_notrace Scan_deadline
    in
    let found bytes needle =
      let offset = ref 0 in
      let found = ref false in
      let limit = String.length bytes - String.length needle in
      while not !found && !offset <= limit do
        let index = ref 0 in
        while
          !index < String.length needle
          && String.get bytes (!offset + !index) = String.get needle !index
        do
          incr work;
          checkpoint ();
          incr index
        done;
        if !index = String.length needle then found := true
        else (
          incr work;
          checkpoint ();
          incr offset)
      done;
      !found
    in
    try
      for surface = 0 to Array.length surfaces - 1 do
        for needle = 0 to Array.length needles - 1 do
          checkpoint ();
          if found surfaces.(surface) needles.(needle) then
            raise_notrace Scan_refused
        done
      done;
      if Mtime.compare (Eio.Time.Mono.now clock) deadline >= 0 then Error Deadline
      else Ok ()
    with Scan_deadline -> Error Deadline | Scan_refused -> Error Refused

let replace_pty_before t ~deadline =
  let deadline = bounded_deadline t deadline in
  let* () =
    if Mtime.compare (t.now ()) deadline >= 0 then Error Deadline else Ok ()
  in
  let* token = t.issue ~deadline in
  let* replacement =
    Result.map_error online_error (A.activate t.lanes ~deadline t.lane ~token)
  in
  t.current <- replacement;
  Ok replacement

let exactly_once names =
  List.length names = List.length (List.sort_uniq String.compare names)

let object_ = function
  | `Assoc fields when exactly_once (List.map fst fields) -> Ok fields
  | _ -> Error Invalid_input

let field fields name =
  match List.assoc_opt name fields with
  | Some value -> Ok value
  | None -> Error Invalid_input

let string fields name =
  let* value = field fields name in
  match value with
  | `String value when value <> "" -> Ok value
  | _ -> Error Invalid_input

let integer fields name =
  let* value = field fields name in
  match value with
  | `Int value when value > 0 -> Ok value
  | _ -> Error Invalid_input

let list fields name =
  let* value = field fields name in
  match value with `List values -> Ok values | _ -> Error Invalid_input

let select_profile ~slot fields =
  let alias = match slot with A -> "a" | B -> "b" in
  let* profiles = list fields "profiles" in
  let* online = list fields "onlineProfiles" in
  let find values =
    let rec loop = function
      | [] -> Error Invalid_input
      | value :: rest -> (
          let* candidate = object_ value in
          match string candidate "runnerId" with
          | Ok runner when runner = "runner-" ^ alias -> Ok candidate
          | Ok _ -> loop rest
          | Error error -> Error error)
    in
    loop values
  in
  let* profile =
    let rec loop = function
      | [] -> Error Invalid_input
      | value :: rest -> (
          let* candidate = object_ value in
          match string candidate "alias" with
          | Ok candidate_alias when candidate_alias = alias -> Ok candidate
          | Ok _ -> loop rest
          | Error error -> Error error)
    in
    loop profiles
  in
  let* remote = find online in
  Ok (profile, remote)

let issue_token ~sw ~net ~clock ~deadline ~fields ~profile =
  let* () = budget clock deadline in
  let* issuer = string fields "issuer" in
  let* session = string fields "session" in
  let* csrf = string fields "csrf" in
  let* port = integer profile "idPort" in
  let* alias = string profile "alias" in
  let body =
    Yojson.Safe.to_string
      (`Assoc
         [
           ("csrf", `String csrf);
           ("runner", `String alias);
           ("kind", `String "pty");
         ])
  in
  let headers =
    Cohttp.Header.of_list
      [
        ("Origin", issuer);
        ("Content-Type", "application/json");
        ("Content-Length", string_of_int (String.length body));
        ("Connection", "close");
        ("X-ID-Runner-Issue", "1");
        ("Cookie", "__Host-id_session=" ^ session ^ "; __Host-id_csrf=" ^ csrf);
      ]
  in
  try
    Eio.Fiber.first
      (fun () ->
        Eio.Switch.run (fun request_sw ->
            let client = Cohttp_eio.Client.make ~https:None net in
            let response, response_body =
              Cohttp_eio.Client.post client ~sw:request_sw ~headers
                ~chunked:false
                ~body:(Cohttp_eio.Body.of_string body)
                (Uri.of_string
                   ("http://127.0.0.1:" ^ string_of_int port ^ "/runner/issue"))
            in
            if Cohttp.Response.status response <> `OK then Error Refused
            else if
              Cohttp.Header.get
                (Cohttp.Response.headers response)
                "cache-control"
              <> Some "no-store"
            then Error Refused
            else
              let bytes =
                Eio.Buf_read.take_all
                  (Eio.Buf_read.of_flow ~max_size:32768 response_body)
              in
              let* response_fields =
                try object_ (Yojson.Safe.from_string bytes)
                with Yojson.Json_error _ -> Error Invalid_input
              in
              string response_fields "token"))
      (fun () ->
        Eio.Time.Mono.sleep_until clock deadline;
        Error Deadline)
  with Eio.Io _ | Unix.Unix_error _ -> Error Unavailable

let with_pty_before_impl ~inspection ~sw ~net ~mono_clock ~deadline ~input ~slot
    ~store_path consumer =
  let result =
    let* () = budget mono_clock deadline in
    let* line =
      try
        Ok
          (Eio.Fiber.first
             (fun () ->
               Eio.Buf_read.line (Eio.Buf_read.of_flow ~max_size:65538 input))
             (fun () ->
               Eio.Time.Mono.sleep_until mono_clock deadline;
               raise Exit))
      with
      | Exit -> Error Deadline
      | End_of_file | Eio.Io _ -> Error Unavailable
    in
    let* fields =
      try object_ (Yojson.Safe.from_string line)
      with Yojson.Json_error _ -> Error Invalid_input
    in
    let* profile, remote = select_profile ~slot fields in
    let* issuer = string fields "issuer" in
    let* audience = string fields "audience" in
    let* id_port = integer fields "idPort" in
    let* trusted_ca = string fields "trustedIdCaPem" in
    let* certificate = string remote "clientCertificatePem" in
    let* private_key = string remote "clientPrivateKeyPem" in
    let* id_dns_name = string fields "idDnsName" in
    let* id_pin = string fields "idCertificateSha256" in
    let* activation_database = string remote "activationDatabase" in
    let* runner_id = string remote "runnerId" in
    let* registration_id = string remote "registrationId" in
    let* checkpoint_socket = string remote "checkpointSocket" in
    let* max_lanes = integer remote "maxLanes" in
    let* ca =
      Result.map_error
        (fun _ -> Invalid_input)
        (X509.Certificate.decode_pem trusted_ca)
    in
    let* certificate =
      Result.map_error
        (fun _ -> Invalid_input)
        (X509.Certificate.decode_pem certificate)
    in
    let* private_key =
      Result.map_error
        (fun _ -> Invalid_input)
        (X509.Private_key.decode_pem private_key)
    in
    let* tls =
      Result.map_error online_error
        (R.tls_profile ~certificate_chain:[ certificate ] ~private_key
           ~trusted_id_cas:[ ca ] ~id_dns_name ~id_certificate_sha256:id_pin)
    in
    let* lanes =
      Result.map_error online_error
        (A.configure ~sw net ~mono_clock ~deadline
           ~id_address:(`Tcp (Eio.Net.Ipaddr.V4.loopback, id_port))
           ~tls ~activation_database ~issuer ~audience ~runner_id ~max_lanes
           ~socket:checkpoint_socket ~checkpoint_uid:2 ~service_uid:1
           ~channel_gid:3)
    in
    let cleanup_deadline () =
      Mtime.add_span
        (Eio.Time.Mono.now mono_clock)
        (Mtime.Span.of_uint64_ns 250_000_000L)
      |> Option.get
    in
    let owned_store = ref None in
    let pinned_store = ref None in
    let run () =
      let resource, incarnation = target slot in
      let* lane = stage "lane-open" (
        Result.map_error online_error
          (A.open_lane lanes ~deadline ~registration_id ~purpose:A.Pty
             ~resource ~incarnation))
      in
      let issue ~deadline =
        issue_token ~sw ~net ~clock:mono_clock ~deadline ~fields ~profile
      in
      let* token = stage "token-issue" (issue ~deadline) in
      let* current = stage "lane-activate" (
        Result.map_error online_error (A.activate lanes ~deadline lane ~token)
      )
      in
      let fd =
        try
          Ok
            (Unix.openfile store_path
               [ Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL ]
               0o600)
        with Unix.Unix_error _ -> Error Refused
      in
      let* fd = fd in
      let store_identity = identity_fd fd in
      Unix.close fd;
      let* store_identity = store_identity in
      owned_store :=
        Some { main = store_identity; journal = None; wal = None; shm = None };
      let now () = Eio.Time.Mono.now mono_clock in
      let* () = stage "store-provision" (
        Result.map_error store_error
          (S.provision_before ~now ~deadline ~path:store_path)
      )
      in
      let* location = stage "retained-pin-validate" (
        match G.validate ~path:store_path with
        | Ok x -> Ok x
        | Error error -> Error (location_error error)
      ) in
      let* pinned = stage "retained-pin-open" (
        match G.open_before ~now ~deadline location with
        | Ok x -> Ok x
        | Error error -> Error (location_error error)
      ) in
      pinned_store := Some pinned;
      let* () =
        stage "retained-pin-write"
          (match
             C.immediate pinned (fun () ->
                 Result.map ignore
                   (C.run pinned
                      "UPDATE recovery_clock SET high_water_us=high_water_us WHERE id=1"
                      []))
           with
          | Ok (Ok ()) -> Ok ()
          | Ok (Error _) | Error _ -> Error Unavailable)
      in
      let* store = capture_store store_path store_identity in
      owned_store := Some store;
      let outcome = stage "consumer-callback" (
        consumer
          {
            lanes;
            current;
            lane;
            issue;
            now;
            original_deadline = deadline;
            store = store_path;
          })
      in
      let retained_store =
        match !owned_store with Some owned -> Ok owned | None -> Error Unavailable
      in
      let inspection_result = stage "inspected-scan" (
        match (inspection, retained_store) with
        | None, _ -> Ok ()
        | Some (inputs, policy), Ok owned ->
            inspect_evidence ~clock:mono_clock ~deadline ~path:store_path ~owned
              inputs policy
        | Some _, Error error -> Error error)
      in
      match (outcome, inspection_result) with
      | Error primary, _ -> Ok (Error primary)
      | Ok (), Ok () -> Ok (Ok ())
      | Ok (), Error error -> Error error
    in
    let cleanup () =
      let deadline = cleanup_deadline () in
      let lane = Result.map_error online_error (A.close lanes ~deadline) in
      let pinned = stage "retained-pin-close" (
        match !pinned_store with
        | None -> Ok ()
        | Some connection ->
            pinned_store := None;
            Result.map_error (fun _ -> Unavailable) (C.close connection))
      in
      let store = stage "owned-store-cleanup" (cleanup_store store_path !owned_store) in
      match (lane, pinned, store) with
      | Ok (), Ok (), Ok () -> Ok ()
      | _ -> Error Unavailable
    in
    match run () with
    | Error primary -> (
        match cleanup () with
        | Ok () -> Error primary
        | Error error -> Error error)
    | Ok result -> (
        match (result, cleanup ()) with
        | Error primary, Ok () -> Error primary
        | Ok (), Ok () -> Ok ()
        | _, Error error -> Error error)
    | exception primary ->
        let trace = Printexc.get_raw_backtrace () in
        ignore (cleanup ());
        Printexc.raise_with_backtrace primary trace
  in
  result

let with_pty_before ~sw ~net ~mono_clock ~deadline ~input ~slot ~store_path
    consumer =
  with_pty_before_impl ~inspection:None ~sw ~net ~mono_clock ~deadline ~input
    ~slot ~store_path consumer

let with_pty_before_inspected ~sw ~net ~mono_clock ~deadline ~input ~slot
    ~store_path ~(evidence : evidence_inputs) ~policy consumer =
  with_pty_before_impl ~inspection:(Some (evidence, policy)) ~sw ~net
    ~mono_clock ~deadline ~input ~slot ~store_path consumer
