type purpose = Launch | Pty

type key = {
  digest : string;
  issuer : string;
  audience : string;
  runner : string;
  registration : string;
  purpose : purpose;
  resource : string;
  incarnation : string;
}

type owner = {
  generation : int64;
  digest : string;
  max_lanes : int;
  issuer : string;
  audience : string;
  runner : string;
}

type snapshot = { floor : int64; digest : string }
type error = Refused | Busy | Unavailable | Unknown | Sealed

type attempt = {
  id : string;
  key : key;
  generation : int64;
  snapshot : snapshot;
}

type retirement_frontier = { sequence : int64; frontier_digest : string }

type context = {
  location : Private_local_file.location;
  issuer : string;
  audience : string;
  runner : string;
  domain : Domain.id;
  uid : int;
  now : unit -> Mtime.t;
  custody : (Private_custody.t * string) option;
  retirement : retirement_frontier option;
  retirement_nonce : string option;
  live : bool Atomic.t;
  revision : int Atomic.t;
  mutable closed : bool;
}

type conversion_context = { context : context; converted : bool }

type pair_witness = {
  witness_context : context;
  witness_owner : owner;
  witness_identity : string;
  witness_frontier : retirement_frontier;
  witness_nonce : string;
  witness_deadline : Mtime.t;
  witness_now : unit -> Mtime.t;
}

type delivery_witness = {
  delivery_context : context;
  delivery_owner : owner;
  delivery_prepared : bool;
  delivery_identity : string;
  delivery_frontier : retirement_frontier;
  delivery_nonce : string;
  delivery_recipient : Domain.id;
  delivery_deadline : Mtime.t;
  delivery_revision : int;
  delivery_consumed : bool Atomic.t;
  delivery_custody : Private_custody.liveness;
  delivery_lease_revision : int;
}

type retirement_predecessor = { retained : bool; floor : int64; digest : string }
type retirement = {
  retirement_key : key;
  retirement_owner : owner;
  predecessor_frontier : retirement_frontier;
  local_predecessor : retirement_predecessor;
  checkpoint_predecessor : retirement_predecessor;
  nonce : string;
  operation : string;
  next_frontier : retirement_frontier;
}

let ( let* ) = Result.bind
let zero_digest = String.make 32 '\000'

let generator =
  Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let fresh_id () =
  try Ok (Mirage_crypto_rng.generate ~g:generator 16)
  with Unix.Unix_error _ | Mirage_crypto_rng.Unseeded_generator ->
    Error Unavailable

let purpose_name = function Launch -> "launch" | Pty -> "pty"

let bounded bound value =
  String.length value > 0
  && String.length value <= bound
  && Seuil_id_client.Tlv.printable value

let material domain values =
  domain ^ "\000"
  ^ Yojson.Safe.to_string (`List (List.map (fun value -> `String value) values))

let hash domain values =
  Digestif.SHA256.(to_raw_string (digest_string (material domain values)))

let bytes value =
  Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet value

let owner_digest ~issuer ~audience ~runner_id =
  hash "seuil-runner-lane-owner-key-v2" [ issuer; audience; runner_id ]

let key ~issuer ~audience ~runner_id ~registration_id ~purpose ~resource
    ~incarnation =
  if
    not
      (bounded 2048 issuer && bounded 2048 audience && bounded 128 runner_id
      && bounded 128 registration_id
      && bounded 128 resource && bounded 128 incarnation)
  then Error Refused
  else
    let digest =
      hash "seuil-runner-lane-key-v2"
        [
          issuer;
          audience;
          runner_id;
          registration_id;
          purpose_name purpose;
          resource;
          incarnation;
        ]
    in
    Ok
      {
        digest;
        issuer;
        audience;
        runner = runner_id;
        registration = registration_id;
        purpose;
        resource;
        incarnation;
      }

let key_digest (key : key) = key.digest

let retirement_commitment (key : key) ~(owner : owner)
    ~(frontier : retirement_frontier) ~(local : retirement_predecessor)
    ~(checkpoint : retirement_predecessor) ~nonce =
  let valid_predecessor (value : retirement_predecessor) =
    value.floor >= 0L && String.length value.digest = 32 &&
    (value.retained || (value.floor = 0L && value.digest = zero_digest)) in
  if String.length nonce <> 16 || owner.generation < 0L ||
     String.length owner.digest <> 32 || owner.max_lanes < 1 || owner.max_lanes > 256 ||
     owner.issuer <> key.issuer || owner.audience <> key.audience ||
     owner.runner <> key.runner || frontier.sequence < 0L ||
     frontier.sequence = Int64.max_int || String.length frontier.frontier_digest <> 32 ||
     not (valid_predecessor local && valid_predecessor checkpoint) ||
     not (local.retained || checkpoint.retained)
  then Error Refused
  else
    let predecessor (value : retirement_predecessor) =
      [ (if value.retained then "1" else "0"); Int64.to_string value.floor;
        bytes value.digest ] in
    (* Neither challenge nor process-local lease identity is durable operation
       identity. Explicit reconciliation uses this exact commitment with fresh
       leases, never reconstructs it from a new challenge. *)
    let operation = hash "seuil-runner-retirement-operation-v4"
      ([ bytes key.digest; Int64.to_string owner.generation; bytes owner.digest;
         string_of_int owner.max_lanes; Int64.to_string frontier.sequence;
         bytes frontier.frontier_digest; bytes nonce ]
       @ predecessor local @ predecessor checkpoint) in
    let frontier_digest = hash "seuil-runner-retirement-frontier-v4"
      [ Int64.to_string (Int64.succ frontier.sequence);
        bytes frontier.frontier_digest; bytes operation ] in
    Ok {retirement_key=key; retirement_owner=owner;
      predecessor_frontier=frontier; local_predecessor=local;
      checkpoint_predecessor=checkpoint; nonce; operation;
      next_frontier={sequence=Int64.succ frontier.sequence; frontier_digest}}

let retirement_facts retirement =
  retirement.operation, retirement.next_frontier

let retirement_predecessors retirement =
  retirement.local_predecessor, retirement.checkpoint_predecessor

let retirement_original retirement =
  retirement.retirement_owner,retirement.predecessor_frontier,
  retirement.local_predecessor,retirement.checkpoint_predecessor,retirement.nonce

let owner_commitment ~identity ~generation ~predecessor ~nonce ~max_lanes =
  if
    String.length identity <> 32
    || generation <= 0L
    || String.length predecessor <> 32
    || String.length nonce <> 16
    || max_lanes < 1 || max_lanes > 256
  then Error Refused
  else
    Ok
      (hash "seuil-runner-lane-owner-commitment-v2"
         [
           bytes identity;
           Int64.to_string generation;
           bytes predecessor;
           bytes nonce;
           string_of_int max_lanes;
         ])

let attempt_commitment (key : key) ~owner_generation ~epoch ~predecessor_digest
    ~attempt_id ~subject ~scopes ~jti_hash ~sid_hash =
  if
    owner_generation <= 0L || epoch <= 0L
    || String.length predecessor_digest <> 32
    || String.length attempt_id <> 16
    || String.length jti_hash <> 32
    || String.length sid_hash <> 32
    || (not (bounded 256 subject))
    || not
         (Runner_activation_ledger.valid_scopes
            (String.split_on_char ' ' scopes))
  then Error Refused
  else
    Ok
      (hash "seuil-runner-lane-attempt-commitment-v2"
         [
           bytes key.digest;
           Int64.to_string owner_generation;
           Int64.to_string epoch;
           bytes predecessor_digest;
           bytes attempt_id;
           subject;
           scopes;
           bytes jti_hash;
           bytes sid_hash;
         ])

let storage outcome = Result.map_error (fun _ -> Unavailable) outcome

let changed = function
  | Ok 1 -> Ok ()
  | Ok _ -> Error Sealed
  | Error _ -> Error Unavailable

let equal left right =
  String.length left = 32
  && String.length right = 32
  && Digestif.SHA256.equal
       (Digestif.SHA256.of_raw_string left)
       (Digestif.SHA256.of_raw_string right)

let read_owner connection ~issuer ~audience ~runner_id =
  let* rows =
    storage
      (Connection.select connection
         "SELECT generation,digest,max_lanes,state FROM runner_lane_owner \
          WHERE id=1 AND issuer=?1 AND audience=?2 AND runner_id=?3"
         [
           Connection.Text issuer;
           Connection.Text audience;
           Connection.Text runner_id;
         ])
  in
  match rows with
  | [ [ Some generation; Some digest; Some capacity; Some "active" ] ] -> (
      match (Int64.of_string_opt generation, int_of_string_opt capacity) with
      | Some generation, Some max_lanes
        when generation >= 0L
             && String.length digest = 32
             && max_lanes >= 1 && max_lanes <= 256 ->
          Ok
            {
              generation;
              digest;
              max_lanes;
              issuer;
              audience;
              runner = runner_id;
            }
      | _ -> Error Sealed)
  | _ -> Error Sealed

let lane_rows connection (key : key) =
  storage
    (Connection.select connection
       "SELECT registration_id,purpose,resource,incarnation,floor,digest,state \
        FROM runner_lane_keys WHERE lane_key=?1"
       [ Connection.Blob key.digest ])

let decode_lane (key : key) = function
  | [
      [
        Some registration;
        Some purpose;
        Some resource;
        Some incarnation;
        Some floor;
        Some digest;
        Some state;
      ];
    ]
    when registration = key.registration
         && purpose = purpose_name key.purpose
         && resource = key.resource
         && incarnation = key.incarnation
         && (state = "active" || state = "terminal") -> (
      match Int64.of_string_opt floor with
      | Some floor
        when floor >= 0L
             && String.length digest = 32
             && (floor <> 0L || equal digest zero_digest) ->
          Ok { floor; digest }
      | _ -> Error Sealed)
  | _ -> Error Sealed

let read_lane connection key =
  let* rows = lane_rows connection key in
  decode_lane key rows

let retain_lane_with ~retirement connection ~(owner : owner) (key : key) =
  let* ()=if not retirement then Ok() else
    let* rows=storage(Connection.select connection
      "SELECT 1 FROM runner_retired_keys WHERE lane_key=?1" [Connection.Blob key.digest]) in
    if rows=[] then Ok() else Error Sealed in
  let* current =
    read_owner connection ~issuer:key.issuer ~audience:key.audience
      ~runner_id:key.runner
  in
  if
    current.generation <> owner.generation
    || current.max_lanes <> owner.max_lanes
    || not (equal current.digest owner.digest)
  then Error Sealed
  else
    let* rows = lane_rows connection key in
    if rows <> [] then decode_lane key rows
    else
      let* count =
        storage
          (Connection.select connection (if retirement then
             "SELECT count(*) FROM runner_lane_keys AS k WHERE NOT EXISTS (SELECT 1 FROM runner_retired_keys AS r WHERE r.lane_key=k.lane_key)"
             else "SELECT count(*) FROM runner_lane_keys")
             [])
      in
      match count with
      | [ [ Some count ] ] -> (
          match int_of_string_opt count with
          | Some count when count >= 0 && count < owner.max_lanes ->
              let* () =
                changed
                  (Connection.run connection
                     "INSERT INTO \
                      runner_lane_keys(lane_key,registration_id,purpose,resource,incarnation,floor,digest,state) \
                      VALUES(?1,?2,?3,?4,?5,0,?6,'terminal')"
                     [
                       Connection.Blob key.digest;
                       Connection.Text key.registration;
                       Connection.Text (purpose_name key.purpose);
                       Connection.Text key.resource;
                       Connection.Text key.incarnation;
                       Connection.Blob zero_digest;
                     ])
              in
              Ok { floor = 0L; digest = zero_digest }
          | Some count when count >= owner.max_lanes -> Error Busy
          | _ -> Error Sealed)
      | _ -> Error Sealed

let retain_lane connection ~owner key = retain_lane_with ~retirement:false connection ~owner key

let prepare_owner_with ~retirement connection ~(expected : owner) ~digest =
  if expected.generation = Int64.max_int || String.length digest <> 32 then
    Error Sealed
  else
    let* current =
      read_owner connection ~issuer:expected.issuer ~audience:expected.audience
        ~runner_id:expected.runner
    in
    if
      current.generation <> expected.generation
      || current.max_lanes <> expected.max_lanes
      || not (equal current.digest expected.digest)
    then Error Sealed
    else
      let* unresolved =
        storage
          (Connection.select connection
             "SELECT 1 FROM runner_lane_attempts WHERE state='prepared' LIMIT 1"
             [])
      in
      if unresolved <> [] then Error Sealed
      else
        let generation = Int64.succ current.generation in
        let* () =
          changed
            (Connection.run connection
               "UPDATE runner_lane_owner SET \
                generation=?1,digest=?2,state='prepared' WHERE id=1 AND \
                generation=?3 AND digest=?4 AND state='active'"
               [
                 Connection.Text (Int64.to_string generation);
                 Connection.Blob digest;
                 Connection.Text (Int64.to_string current.generation);
                 Connection.Blob current.digest;
               ])
        in
        let* _ =
          storage
            (Connection.run connection
               (if retirement then
                  "UPDATE runner_lane_attempts SET state='terminal' WHERE state='active' AND NOT EXISTS (SELECT 1 FROM runner_retired_keys AS r WHERE r.lane_key=runner_lane_attempts.lane_key)"
                else "UPDATE runner_lane_attempts SET state='terminal' WHERE state='active'")
               [])
        in
        Ok { current with generation; digest }

let prepare_owner connection ~expected ~digest =
  prepare_owner_with ~retirement:false connection ~expected ~digest

let activate_owner connection ~(expected : owner) =
  changed
    (Connection.run connection
       "UPDATE runner_lane_owner SET state='active' WHERE id=1 AND \
        generation=?1 AND digest=?2 AND max_lanes=?3 AND state='prepared' AND \
        issuer=?4 AND audience=?5 AND runner_id=?6"
       [
         Connection.Text (Int64.to_string expected.generation);
         Connection.Blob expected.digest;
         Connection.Int expected.max_lanes;
         Connection.Text expected.issuer;
         Connection.Text expected.audience;
         Connection.Text expected.runner;
       ])

let seal_owner_with ~retirement connection ~issuer ~audience ~runner_id =
  let* () =
    changed
      (Connection.run connection
         "UPDATE runner_lane_owner SET state='sealed' WHERE id=1 AND issuer=?1 \
          AND audience=?2 AND runner_id=?3"
         [
           Connection.Text issuer;
           Connection.Text audience;
           Connection.Text runner_id;
         ])
  in
  let* _ =
    storage
      (Connection.run connection
         (if retirement then
            "UPDATE runner_lane_attempts SET state='sealed' WHERE state<>'terminal' AND NOT EXISTS (SELECT 1 FROM runner_retired_keys AS r WHERE r.lane_key=runner_lane_attempts.lane_key)"
          else "UPDATE runner_lane_attempts SET state='sealed' WHERE state<>'terminal'")
         [])
  in
  Ok ()

let seal_owner connection ~issuer ~audience ~runner_id =
  seal_owner_with ~retirement:false connection ~issuer ~audience ~runner_id

let seal_lane connection (key : key) =
  let* _ =
    read_owner connection ~issuer:key.issuer ~audience:key.audience
      ~runner_id:key.runner
  in
  let* () =
    changed
      (Connection.run connection
         "UPDATE runner_lane_keys SET state='sealed' WHERE lane_key=?1"
         [ Connection.Blob key.digest ])
  in
  let* _ =
    storage
      (Connection.run connection
         "UPDATE runner_lane_attempts SET state='sealed' WHERE lane_key=?1 AND \
          state<>'terminal'"
         [ Connection.Blob key.digest ])
  in
  Ok ()

let verify_owner connection (owner : owner) =
  let* actual =
    read_owner connection ~issuer:owner.issuer ~audience:owner.audience
      ~runner_id:owner.runner
  in
  if
    owner.generation <= 0L
    || actual.generation <> owner.generation
    || actual.max_lanes <> owner.max_lanes
    || not (equal actual.digest owner.digest)
  then Error Sealed
  else Ok ()

let prepare_lane_with ~retirement connection ~owner key ~(expected : snapshot) ~attempt_id
    ~subject ~scopes ~jti_hash ~sid_hash =
  let* () = verify_owner connection owner in
  let* before = retain_lane_with ~retirement connection ~owner key in
  if
    before.floor <> expected.floor
    || (not (equal before.digest expected.digest))
    || before.floor = Int64.max_int
  then Error Sealed
  else
    let* predecessor =
      storage
        (Connection.select connection
           "SELECT state FROM runner_lane_attempts WHERE lane_key=?1 AND \
            epoch=?2 AND digest=?3"
           [
             Connection.Blob key.digest;
             Connection.Text (Int64.to_string before.floor);
             Connection.Blob before.digest;
           ])
    in
    if
      (before.floor = 0L && predecessor <> [])
      || before.floor > 0L
         && predecessor <> [ [ Some "active" ] ]
         && predecessor <> [ [ Some "terminal" ] ]
    then Error Sealed
    else
      let floor = Int64.succ before.floor in
      let* digest =
        attempt_commitment key ~owner_generation:owner.generation ~epoch:floor
          ~predecessor_digest:before.digest ~attempt_id ~subject ~scopes
          ~jti_hash ~sid_hash
      in
      let* _ =
        storage
          (Connection.run connection
             "UPDATE runner_lane_attempts SET state='terminal' WHERE \
              lane_key=?1 AND state='active'"
             [ Connection.Blob key.digest ])
      in
      let* () =
        changed
          (Connection.run connection
             "UPDATE runner_lane_keys SET floor=?1,digest=?2,state='prepared' \
              WHERE lane_key=?3 AND floor=?4 AND digest=?5 AND state IN \
              ('active','terminal')"
             [
               Connection.Text (Int64.to_string floor);
               Connection.Blob digest;
               Connection.Blob key.digest;
               Connection.Text (Int64.to_string before.floor);
               Connection.Blob before.digest;
             ])
      in
      let* () =
        changed
          (Connection.run connection
             "INSERT INTO \
              runner_lane_attempts(attempt_id,lane_key,owner_generation,epoch,predecessor,predecessor_digest,digest,jti_hash,sid_hash,state) \
              VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'prepared')"
             [
               Connection.Blob attempt_id;
               Connection.Blob key.digest;
               Connection.Text (Int64.to_string owner.generation);
               Connection.Text (Int64.to_string floor);
               Connection.Text (Int64.to_string before.floor);
               Connection.Blob before.digest;
               Connection.Blob digest;
               Connection.Blob jti_hash;
               Connection.Blob sid_hash;
             ])
      in
      Ok
        {
          id = attempt_id;
          key;
          generation = owner.generation;
          snapshot = { floor; digest };
        }

let prepare_lane connection ~owner key ~expected ~attempt_id ~subject ~scopes ~jti_hash ~sid_hash =
  prepare_lane_with ~retirement:false connection ~owner key ~expected ~attempt_id
    ~subject ~scopes ~jti_hash ~sid_hash

let attempt_facts attempt = attempt.snapshot

let checkpoint_matches attempt (checkpoint : snapshot) =
  checkpoint.floor = attempt.snapshot.floor
  && equal checkpoint.digest attempt.snapshot.digest

let activate_lane connection ~owner attempt ~checkpoint =
  let* () = verify_owner connection owner in
  if
    owner.generation <> attempt.generation
    || not (checkpoint_matches attempt checkpoint)
  then Error Sealed
  else
    let* () =
      changed
        (Connection.run connection
           "UPDATE runner_lane_attempts SET state='active' WHERE attempt_id=?1 \
            AND lane_key=?2 AND owner_generation=?3 AND epoch=?4 AND digest=?5 \
            AND state='prepared'"
           [
             Connection.Blob attempt.id;
             Connection.Blob attempt.key.digest;
             Connection.Text (Int64.to_string attempt.generation);
             Connection.Text (Int64.to_string checkpoint.floor);
             Connection.Blob checkpoint.digest;
           ])
    in
    changed
      (Connection.run connection
         "UPDATE runner_lane_keys SET state='active' WHERE lane_key=?1 AND \
          floor=?2 AND digest=?3 AND state='prepared'"
         [
           Connection.Blob attempt.key.digest;
           Connection.Text (Int64.to_string checkpoint.floor);
           Connection.Blob checkpoint.digest;
         ])

let check_lane connection ~owner attempt ~checkpoint =
  let* () = verify_owner connection owner in
  if
    owner.generation <> attempt.generation
    || not (checkpoint_matches attempt checkpoint)
  then Error Sealed
  else
    let* current = read_lane connection attempt.key in
    if
      current.floor <> checkpoint.floor
      || not (equal current.digest checkpoint.digest)
    then Error Sealed
    else
      let* rows =
        storage
          (Connection.select connection
             "SELECT state FROM runner_lane_attempts WHERE attempt_id=?1 AND \
              lane_key=?2 AND owner_generation=?3 AND epoch=?4 AND digest=?5"
             [
               Connection.Blob attempt.id;
               Connection.Blob attempt.key.digest;
               Connection.Text (Int64.to_string attempt.generation);
               Connection.Text (Int64.to_string checkpoint.floor);
               Connection.Blob checkpoint.digest;
             ])
      in
      if rows = [ [ Some "active" ] ] then Ok () else Error Sealed

let terminalize_lane connection ~owner attempt =
  let* () = verify_owner connection owner in
  if owner.generation <> attempt.generation then Error Sealed
  else
    let* () =
      changed
        (Connection.run connection
           "UPDATE runner_lane_attempts SET state='terminal' WHERE \
            attempt_id=?1 AND lane_key=?2 AND owner_generation=?3 AND \
            state='active'"
           [
             Connection.Blob attempt.id;
             Connection.Blob attempt.key.digest;
             Connection.Text (Int64.to_string attempt.generation);
           ])
    in
    changed
      (Connection.run connection
         "UPDATE runner_lane_keys SET state='terminal' WHERE lane_key=?1 AND \
          floor=?2 AND digest=?3 AND state='active'"
         [
           Connection.Blob attempt.key.digest;
           Connection.Text (Int64.to_string attempt.snapshot.floor);
           Connection.Blob attempt.snapshot.digest;
         ])

let normalized sql =
  sql |> String.split_on_char '\n' |> String.concat " "
  |> String.split_on_char ' '
  |> List.filter (( <> ) "")
  |> String.concat " "

let exact_schema connection statements =
  let* rows =
    storage
      (Connection.select connection
         "SELECT sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER \
          BY name"
         [])
  in
  let actual =
    List.filter_map
      (function [ Some sql ] -> Some (normalized sql) | _ -> None)
      rows
  in
  let expected = List.map normalized statements in
  if
    List.length actual <> List.length rows
    || List.sort String.compare actual <> List.sort String.compare expected
  then Error Sealed
  else
    let version =
      if statements = Runner_activation_schema.runner_statements then "1"
      else if statements = Runner_activation_schema.lane_runner_statements then "2"
      else if statements = Runner_activation_schema.retirement_runner_statements then "4"
      else "3"
    in
    let* marker =
      storage
        (Connection.select connection
           "SELECT id,version FROM runner_activation_schema" [])
    in
    if marker = [ [ Some "1"; Some version ] ] then Ok () else Error Sealed

let cold_digest ~issuer ~audience ~runner_id (expected : snapshot) max_lanes =
  hash "seuil-runner-lane-cold-v2"
    [
      issuer;
      audience;
      runner_id;
      Int64.to_string expected.floor;
      bytes expected.digest;
      string_of_int max_lanes;
    ]

let with_owned context ~deadline statements operation =
  if
    context.closed
    || context.domain <> Domain.self ()
    || context.uid <> Unix.geteuid ()
  then Error Refused
  else
    let* ()=match context.custody with
      |None->Ok()
      |Some(custody,_)->Result.map_error(fun _->Refused)(Private_custody.advance_revision custody) in
    let revision = Atomic.get context.revision in
    if revision = max_int then (
      Atomic.set context.live false;
      Error Refused) else
    let () = Atomic.set context.revision (revision + 1) in
    let primary = ref None in
    let clock () =
      match !primary with
      | Some _ -> deadline
      | None -> (
          match Connection.Foreign_primary.capture context.now with
          | Ok value -> value
          | Error captured ->
            primary := Some captured;
            deadline)
    in
    let gate () =
      let expired = Mtime.compare (clock ()) deadline >= 0 in
      match !primary with
      | Some captured -> Connection.Foreign_primary.propagate captured
      | None -> if expired then Error Refused else
          let* () = match context.custody with
            | None -> Ok ()
            | Some (custody, _) -> Result.map_error (fun _ -> Refused)
                (Private_custody.check custody) in
          if context.custody = None then Ok () else
            let expired = Mtime.compare (clock ()) deadline >= 0 in
            match !primary with Some captured -> Connection.Foreign_primary.propagate captured
            | None -> if expired then Error Refused else Ok ()
    in
    let* () = gate () in
    let* _ =
      Result.map_error
        (fun _ -> Unavailable)
        (Private_local_file.revalidate ~profile:Private_local_file.Service
           context.location)
    in
    let* () =
      match
        Connection.inspect ~deadline:(clock, deadline) context.location.path
          (fun connection -> exact_schema connection statements)
      with
      | Ok result -> (
          match !primary with Some captured -> Connection.Foreign_primary.propagate captured | None -> result)
      | Error _ -> (
          match !primary with
          | Some captured -> Connection.Foreign_primary.propagate captured
          | None -> Error Unavailable)
    in
    let* connection =
      match
        Connection.open_ ~deadline:(clock, deadline) context.location.path
      with
      | Ok connection -> Ok connection
      | Error _ -> (
          match !primary with
          | Some captured -> Connection.Foreign_primary.propagate captured
          | None -> Error Unavailable)
    in
    let perform () =
          let* _ =
            Result.map_error
              (fun _ -> Unavailable)
              (Private_local_file.revalidate ~profile:Private_local_file.Service
                 context.location)
          in
          let* () = exact_schema connection statements in
          match
            Connection.immediate ~before_commit:gate connection (fun () ->
                let* () = gate () in
                operation connection)
          with
          | Ok result -> result
          | Error _ -> Error Unknown
    in
    let result =
      match Connection.Foreign_primary.capture perform with
      | Error captured -> Connection.Foreign_primary.after_cleanup captured
          (fun () -> ignore (Connection.close connection))
      | Ok result -> ignore (Connection.close connection); result
    in
    (match !primary with Some captured -> Connection.Foreign_primary.propagate captured | None -> ());
    match result with
    | Error _ -> result
    | Ok _ -> ( match gate () with Ok () -> result | Error _ -> Error Unknown)

let make_context ~database ~issuer ~audience ~runner_id ~now =
  if not (bounded 2048 issuer && bounded 2048 audience && bounded 128 runner_id)
  then Error Refused
  else
    let* location =
      Result.map_error
        (fun _ -> Unavailable)
        (Private_local_file.validate_existing
           ~profile:Private_local_file.Service ~path:database)
    in
    Ok
      {
        location;
        issuer;
        audience;
        runner = runner_id;
        domain = Domain.self ();
        uid = Unix.geteuid ();
        now;
        custody = None;
        retirement = None;
        retirement_nonce = None;
        live = Atomic.make true;
        revision = Atomic.make 0;
        closed = false;
      }

let legacy_floor connection context =
  let* rows =
    storage
      (Connection.select connection
         "SELECT floor,digest FROM runner_activation_floors WHERE issuer=?1 \
          AND audience=?2 AND runner_id=?3"
         [
           Connection.Text context.issuer;
           Connection.Text context.audience;
           Connection.Text context.runner;
         ])
  in
  match rows with
  | [] -> Ok { floor = 0L; digest = zero_digest }
  | [ [ Some floor; Some digest ] ] -> (
      match Int64.of_string_opt floor with
      | Some floor when floor > 0L && String.length digest = 32 ->
          Ok { floor; digest }
      | _ -> Error Sealed)
  | _ -> Error Sealed

let provision_empty_custodied ~database ~issuer ~audience ~runner_id ~max_lanes
    ~custody ~conversion ~now ~deadline =
  if not(bounded 2048 issuer && bounded 2048 audience && bounded 128 runner_id)
    || max_lanes<1 || max_lanes>256 || String.length conversion<>32 then Error Refused else
  let original_now=now and primary=ref None in
  let now()=match !primary with Some _->deadline|None->
    match Connection.Foreign_primary.capture original_now with
    |Ok value->value|Error captured->primary:=Some captured;deadline in
  let checked result=match !primary with None->result
    |Some captured->Connection.Foreign_primary.propagate captured in
  let* location=Result.map_error(fun _->Refused)
    (Private_local_file.validate_existing ~profile:Private_local_file.Service ~path:database) in
  let sidecars_absent ()=
    let rec loop=function []->Ok()|suffix::rest->
      match Unix.lstat(database^suffix) with
      |_->Error Refused
      |exception Unix.Unix_error(Unix.ENOENT,_,_)->loop rest
      |exception Unix.Unix_error _->Error Unavailable in
    loop["-journal";"-wal";"-shm"] in
  let gate ()=
    if Mtime.compare(now())deadline>=0 then checked(Error Refused) else
    let* ()=Result.map_error(fun _->Refused)(Private_custody.check custody) in
    let* _=Result.map_error(fun _->Refused)
      (Private_local_file.revalidate ~profile:Private_local_file.Service location) in
    checked(if Mtime.compare(now())deadline>=0 then Error Refused else Ok()) in
  let* ()=gate() in let* ()=sidecars_absent() in
  let* ()=Result.map_error(fun _->Refused)(Private_custody.advance_revision custody) in
  let* connection=Result.map_error(fun _->Unavailable)
    (checked(Connection.open_for_provision ~deadline:(now,deadline) database)) in
  let wrote=ref false in
  let body ()=
    let* ()=gate() in let* ()=sidecars_absent() in
    let result=Connection.immediate ~before_commit:gate connection(fun()->
      let* ()=gate() in
      let* empty=Result.map_error(fun _->Unavailable)(Connection.empty_for_provision connection) in
      if not empty then Error Refused else
      let rec create=function []->Ok()|sql::rest->wrote:=true;
        let* ()=storage(Connection.exec connection sql) in create rest in
      let* ()=create Runner_activation_schema.custody_runner_statements in
      let* ()=changed(Connection.run connection
        "INSERT INTO runner_activation_schema(id,version) VALUES(1,3)" []) in
      let* ()=changed(Connection.run connection
        "INSERT INTO runner_lane_owner(id,issuer,audience,runner_id,generation,digest,max_lanes,state) VALUES(1,?1,?2,?3,0,?4,?5,'active')"
        [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;
         Connection.Blob(cold_digest ~issuer ~audience ~runner_id {floor=0L;digest=zero_digest} max_lanes);
         Connection.Int max_lanes]) in
      changed(Connection.run connection
        "INSERT INTO runner_custody_profile(id,version,issuer,audience,runner_id,conversion) VALUES(1,3,?1,?2,?3,?4)"
        [Connection.Text issuer;Connection.Text audience;Connection.Text runner_id;Connection.Blob conversion])) in
    let* ()=checked(match result with Ok result->result|Error _->Error(if !wrote then Unknown else Unavailable)) in
    let* ()=Result.map_error(fun _->Unknown)(gate()) in
    let* ()=Result.map_error(fun _->Unknown)(checked(Connection.finish_provision connection)) in
    let* ()=Result.map_error(fun _->Unknown)(gate()) in
    let verify ()=
      let* ()=exact_schema connection Runner_activation_schema.custody_runner_statements in
      let* owner=read_owner connection ~issuer ~audience ~runner_id in
      let* rows=storage(Connection.select connection
        "SELECT id,version,issuer,audience,runner_id,conversion FROM runner_custody_profile" []) in
      let* count=storage(Connection.select connection "SELECT count(*) FROM runner_lane_owner" []) in
      let rec empty=function []->Ok()|table::rest->
        let* rows=storage(Connection.select connection ("SELECT count(*) FROM "^table) []) in
        if rows=[[Some "0"]] then empty rest else Error Sealed in
      let* ()=empty["runner_activation_floors";"runner_online_activation_attempts";
        "runner_online_activation_audit";"runner_activation_owners";"runner_lane_keys";"runner_lane_attempts"] in
      if count=[[Some "1"]] && owner.generation=0L && owner.max_lanes=max_lanes
        && owner.digest=cold_digest ~issuer ~audience ~runner_id {floor=0L;digest=zero_digest} max_lanes
        && rows=[[Some "1";Some "3";Some issuer;Some audience;Some runner_id;Some conversion]]
      then Ok() else Error Sealed in
    let* ()=Result.map_error(fun _->Unknown)(checked(verify())) in
    Result.map_error(fun _->Unknown)(gate()) in
  let outcome=Connection.Foreign_primary.capture body in
  let closed=try Connection.close connection with _->Error Connection.Closed in
  match outcome with Error captured->Connection.Foreign_primary.propagate captured
  |Ok result->checked(if Result.is_error closed then Error(if !wrote then Unknown else Unavailable) else result)

let migrate_cold ~database ~issuer ~audience ~runner_id ~(expected : snapshot)
    ~max_lanes ~now ~deadline =
  if
    max_lanes < 1 || max_lanes > 256 || expected.floor < 0L
    || String.length expected.digest <> 32
  then Error Refused
  else
    let* context = make_context ~database ~issuer ~audience ~runner_id ~now in
    with_owned context ~deadline Runner_activation_schema.runner_statements
      (fun connection ->
        let* marker =
          storage
            (Connection.select connection
               "SELECT version FROM runner_activation_schema WHERE id=1" [])
        in
        if marker <> [ [ Some "1" ] ] then Error Sealed
        else
          let* unresolved =
            storage
              (Connection.select connection
                 "SELECT 1 FROM runner_online_activation_attempts WHERE \
                  state<>'terminal' LIMIT 1"
                 [])
          in
          if unresolved <> [] then Error Sealed
          else
            let* predecessor = legacy_floor connection context in
            if
              predecessor.floor <> expected.floor
              || not (equal predecessor.digest expected.digest)
            then Error Sealed
            else
              let rec create = function
                | [] -> Ok ()
                | ddl :: rest ->
                    let* () = storage (Connection.exec connection ddl) in
                    create rest
              in
              let* () = create Runner_activation_schema.lane_statements in
              let* () =
                storage
                  (Connection.exec connection
                     "DROP TABLE runner_activation_schema")
              in
              let* () =
                storage
                  (Connection.exec connection
                     Runner_activation_schema.lane_marker_statement)
              in
              let* () =
                changed
                  (Connection.run connection
                     "INSERT INTO runner_activation_schema(id,version) \
                      VALUES(1,2)"
                     [])
              in
              changed
                (Connection.run connection
                   "INSERT INTO \
                    runner_lane_owner(id,issuer,audience,runner_id,generation,digest,max_lanes,state) \
                    VALUES(1,?1,?2,?3,0,?4,?5,'active')"
                   [
                     Connection.Text issuer;
                     Connection.Text audience;
                     Connection.Text runner_id;
                     Connection.Blob
                       (cold_digest ~issuer ~audience ~runner_id expected
                          max_lanes);
                     Connection.Int max_lanes;
                   ]))

let context_transaction context ~deadline operation =
  let statements = match context.retirement,context.custody with
    | Some _,Some _ -> Runner_activation_schema.retirement_runner_statements
    | None,None -> Runner_activation_schema.lane_runner_statements
    | _ -> Runner_activation_schema.custody_runner_statements in
  with_owned context ~deadline statements (fun connection ->
    let* () = match context.custody with
      | None -> Ok ()
      | Some (_, conversion) ->
          let* rows = storage (Connection.select connection
            "SELECT version,issuer,audience,runner_id,conversion FROM runner_custody_profile WHERE id=1" []) in
          let version=if context.retirement=None then "3" else "4" in
          if rows = [[Some version; Some context.issuer; Some context.audience;
              Some context.runner; Some conversion]] then Ok () else Error Sealed in
    let* ()=match context.retirement with
      |None->Ok()
      |Some expected->
        let* rows=storage(Connection.select connection
          "SELECT sequence,digest,paired FROM runner_retirement_frontier WHERE id=1" []) in
        if rows=[[Some(Int64.to_string expected.sequence);Some expected.frontier_digest;Some "1"]]
        then Ok() else Error Sealed in
    operation connection)

let context_owner context ~deadline =
  context_transaction context ~deadline (fun connection ->
      let* owner =
        read_owner connection ~issuer:context.issuer ~audience:context.audience
          ~runner_id:context.runner
      in
      if owner.generation <> 0L then Ok owner
      else
        let* predecessor = legacy_floor connection context in
        if
          equal owner.digest
            (cold_digest ~issuer:context.issuer ~audience:context.audience
               ~runner_id:context.runner predecessor owner.max_lanes)
        then Ok owner
        else Error Sealed)

let configure ~database ~issuer ~audience ~runner_id ~now ~deadline =
  let* context = make_context ~database ~issuer ~audience ~runner_id ~now in
  let* _ = context_owner context ~deadline in
  Ok context

let configure_custodied ~database ~issuer ~audience ~runner_id ~custody
    ~conversion ~now ~deadline =
  if String.length conversion <> 32 then Error Refused else
  let* () = Result.map_error (fun _ -> Refused) (Private_custody.check custody) in
  let* context = make_context ~database ~issuer ~audience ~runner_id ~now in
  let context = { context with custody = Some (custody, conversion) } in
  let* _ = context_owner context ~deadline in
  Ok context

let configure_retirement ~database ~issuer ~audience ~runner_id ~custody
    ~conversion ~(frontier:retirement_frontier) ~now ~deadline =
  if String.length conversion<>32 || frontier.sequence<0L ||
     String.length frontier.frontier_digest<>32 then Error Refused else
  let* ()=Result.map_error(fun _->Refused)(Private_custody.check custody) in
  let* context=make_context ~database ~issuer ~audience ~runner_id ~now in
  let* nonce=fresh_id() in
  let nonce=hash "seuil-activation-retirement-lease-v4"
    [bytes nonce;issuer;audience;runner_id;bytes conversion] in
  let context={context with custody=Some(custody,conversion);retirement=Some frontier;
    retirement_nonce=Some nonce} in
  let* _=context_owner context ~deadline in Ok context

let retirement_witness context ~deadline =
  match context.retirement,context.retirement_nonce,context.custody with
  |Some frontier,Some nonce,Some _ ->
    context_transaction context ~deadline(fun connection ->
      let* owner=read_owner connection ~issuer:context.issuer ~audience:context.audience
        ~runner_id:context.runner in
      Ok{witness_context=context;witness_owner=owner;
         witness_identity=owner_digest ~issuer:context.issuer ~audience:context.audience
          ~runner_id:context.runner;
         witness_frontier=frontier;witness_nonce=nonce;
         witness_deadline=deadline;witness_now=context.now})
  |_->Error Refused

let witness_facts witness ~deadline =
  if Mtime.compare deadline witness.witness_deadline<>0 ||
     Mtime.compare(witness.witness_now())deadline>=0 then Error Refused else
  context_transaction witness.witness_context ~deadline(fun connection ->
    let* owner=read_owner connection ~issuer:witness.witness_context.issuer
      ~audience:witness.witness_context.audience ~runner_id:witness.witness_context.runner in
    if owner<>witness.witness_owner then Error Sealed else
    Ok(witness.witness_identity,owner,witness.witness_frontier,witness.witness_nonce))

let retirement_delivery_witness context ~recipient ~prepared ~deadline =
  let* owner = match prepared with
    | None -> context_transaction context ~deadline(fun connection ->
        read_owner connection ~issuer:context.issuer ~audience:context.audience
          ~runner_id:context.runner)
    | Some (owner:owner) ->
      if owner.issuer<>context.issuer || owner.audience<>context.audience ||
         owner.runner<>context.runner || owner.generation<=0L ||
         owner.generation=Int64.max_int || String.length owner.digest<>32 ||
         owner.max_lanes<1 || owner.max_lanes>256 then Error Refused else
      context_transaction context ~deadline(fun connection ->
        let* rows=storage(Connection.select connection
          "SELECT generation,digest,max_lanes,state FROM runner_lane_owner WHERE id=1 AND issuer=?1 AND audience=?2 AND runner_id=?3"
          [Connection.Text context.issuer;Connection.Text context.audience;Connection.Text context.runner]) in
        if rows=[[Some(Int64.to_string owner.generation);Some owner.digest;
            Some(string_of_int owner.max_lanes);Some "prepared"]]
        then Ok owner else Error Sealed)
  in
  let* frontier,nonce=match context.retirement,context.retirement_nonce with
    |Some frontier,Some nonce->Ok(frontier,nonce) |_->Error Refused in
  let* custody=match context.custody with
    |None->Error Refused
    |Some(custody,_)->Result.map_error(fun _->Refused)(Private_custody.liveness custody) in
  Ok { delivery_context=context; delivery_owner=owner; delivery_prepared=Option.is_some prepared;
       delivery_identity=owner_digest ~issuer:context.issuer ~audience:context.audience ~runner_id:context.runner;
       delivery_frontier=frontier;
       delivery_nonce=nonce; delivery_recipient=recipient;
       delivery_deadline=deadline; delivery_revision=Atomic.get context.revision;
       delivery_consumed=Atomic.make false; delivery_custody=custody;
       delivery_lease_revision=Private_custody.revision custody }

let delivery_check witness ~now ~deadline =
  let context=witness.delivery_context in
  if Domain.self()<>witness.delivery_recipient || Unix.geteuid()<>context.uid ||
     Mtime.compare deadline witness.delivery_deadline<>0 ||
     not(Atomic.get context.live) ||
     not(Private_custody.still_live witness.delivery_custody) ||
     Private_custody.revision witness.delivery_custody<>witness.delivery_lease_revision ||
     Atomic.get context.revision<>witness.delivery_revision ||
     Mtime.compare now deadline>=0 then Error Refused else Ok()

let consume_delivery witness ~now ~deadline =
  if not(Atomic.compare_and_set witness.delivery_consumed false true)
  then Error Refused else
  let* ()=delivery_check witness ~now ~deadline in
  Ok(witness.delivery_identity,witness.delivery_owner,witness.delivery_prepared,
     witness.delivery_frontier,witness.delivery_nonce)

let delivery_matches_conversion witness ~conversion =
  match witness.delivery_context.custody with
  |Some(_,actual)->String.length conversion=32 && actual=conversion
  |None->false

let configure_conversion ~database ~issuer ~audience ~runner_id ~custody
    ~conversion ~now ~deadline =
  match configure_custodied ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline with
  |Ok context->Ok({context;converted=true},true)
  |Error Sealed->
      let* ()=Result.map_error(fun _->Refused)(Private_custody.check custody) in
      let* context=make_context ~database ~issuer ~audience ~runner_id ~now in
      let guarded={context with custody=Some(custody,conversion)} in
      let* _=with_owned guarded ~deadline Runner_activation_schema.lane_runner_statements
        (fun connection->read_owner connection ~issuer ~audience ~runner_id) in
      Ok({context=guarded;converted=false},false)
  |Error error->Error error

let conversion_owner conversion ~deadline =
  if conversion.converted then context_owner conversion.context ~deadline else
  with_owned conversion.context ~deadline Runner_activation_schema.lane_runner_statements
    (fun connection->read_owner connection ~issuer:conversion.context.issuer
      ~audience:conversion.context.audience ~runner_id:conversion.context.runner)

let dispose_conversion conversion =
  let context=conversion.context in
  if context.domain=Domain.self() && context.uid=Unix.geteuid() then (
    Atomic.set context.live false;
    context.closed<-true)

let convert_custodied ~database ~issuer ~audience ~runner_id ~custody
    ~conversion ~(expected:owner) ~now ~deadline =
  if String.length conversion <> 32 then Error Refused else
  let* () = Result.map_error (fun _ -> Refused) (Private_custody.check custody) in
  let* context = make_context ~database ~issuer ~audience ~runner_id ~now in
  let context = { context with custody = Some (custody, conversion) } in
  with_owned context ~deadline Runner_activation_schema.lane_runner_statements
    (fun connection ->
      let* current = read_owner connection ~issuer ~audience ~runner_id in
      if not (current = expected) then Error Sealed else
      let* () = storage (Connection.exec connection Runner_activation_schema.custody_statement) in
      let* () = changed (Connection.run connection
        "INSERT INTO runner_custody_profile(id,version,issuer,audience,runner_id,conversion) VALUES(1,3,?1,?2,?3,?4)"
        [Connection.Text issuer; Connection.Text audience; Connection.Text runner_id;
         Connection.Blob conversion]) in
      let* () = storage (Connection.exec connection "DROP TABLE runner_activation_schema") in
      let* () = storage (Connection.exec connection Runner_activation_schema.custody_marker_statement) in
      changed (Connection.run connection "INSERT INTO runner_activation_schema(id,version) VALUES(1,3)" []))

let prepare_context_owner context ~deadline ~(expected : owner) ~digest =
  context_transaction context ~deadline (fun connection ->
      if
        expected.issuer <> context.issuer
        || expected.audience <> context.audience
        || expected.runner <> context.runner
      then Error Refused
      else prepare_owner_with ~retirement:(Option.is_some context.retirement)
        connection ~expected ~digest)

let activate_context_owner context ~deadline ~(expected : owner) =
  context_transaction context ~deadline (fun connection ->
      if
        expected.issuer <> context.issuer
        || expected.audience <> context.audience
        || expected.runner <> context.runner
      then Error Refused
      else activate_owner connection ~expected)

let context_bound context (owner : owner) (key : key) =
  owner.issuer = context.issuer
  && owner.audience = context.audience
  && owner.runner = context.runner
  && key.issuer = context.issuer
  && key.audience = context.audience
  && key.runner = context.runner

let unretired context connection (key:key) = match context.retirement with
  |None->Ok()
  |Some _->let* rows=storage(Connection.select connection
    "SELECT 1 FROM runner_retired_keys WHERE lane_key=?1" [Connection.Blob key.digest]) in
    if rows=[] then Ok() else Error Sealed

let retain_context_lane context ~deadline ~owner key =
  context_transaction context ~deadline (fun connection ->
      if not (context_bound context owner key) then Error Refused
      else retain_lane_with ~retirement:(context.retirement<>None) connection ~owner key)

let prepare_context_lane context ~deadline ~owner key ~expected ~attempt_id
    ~subject ~scopes ~jti_hash ~sid_hash =
  context_transaction context ~deadline (fun connection ->
      if not (context_bound context owner key) then Error Refused
      else
        prepare_lane_with ~retirement:(context.retirement<>None) connection ~owner key ~expected ~attempt_id ~subject
          ~scopes ~jti_hash ~sid_hash)

let activate_context_lane context ~deadline ~owner attempt ~checkpoint =
  context_transaction context ~deadline (fun connection ->
      if not (context_bound context owner attempt.key) then Error Refused
      else let* ()=unretired context connection attempt.key in
        activate_lane connection ~owner attempt ~checkpoint)

let check_context_lane context ~deadline ~owner attempt ~checkpoint =
  context_transaction context ~deadline (fun connection ->
      if not (context_bound context owner attempt.key) then Error Refused
      else let* ()=unretired context connection attempt.key in
        check_lane connection ~owner attempt ~checkpoint)

let terminalize_context_lane context ~deadline ~owner attempt =
  context_transaction context ~deadline (fun connection ->
      if not (context_bound context owner attempt.key) then Error Refused
      else let* ()=unretired context connection attempt.key in
        terminalize_lane connection ~owner attempt)

let seal_context_lane context ~deadline (key : key) =
  context_transaction context ~deadline (fun connection ->
      if
        key.issuer <> context.issuer
        || key.audience <> context.audience
        || key.runner <> context.runner
      then Error Refused
      else let* ()=unretired context connection key in seal_lane connection key)

let close_context_owner context ~deadline =
  if context.domain <> Domain.self () || context.uid <> Unix.geteuid () then
    Error Refused
  else
    let () = Atomic.set context.live false in
    let outcome =
      context_transaction context ~deadline (fun connection ->
          seal_owner_with ~retirement:(Option.is_some context.retirement)
            connection ~issuer:context.issuer
            ~audience:context.audience ~runner_id:context.runner)
    in
    Atomic.set context.live false;
    context.closed <- true;
    outcome

let dispose_context context =
  if context.domain = Domain.self () && context.uid = Unix.geteuid () then (
    Atomic.set context.live false;
    context.closed <- true)

module ColdRetirement = struct
  type t = { context : context; conversion : string; lease_nonce:string }
  type witness={source:t;observed_owner:owner;observed_frontier:retirement_frontier;
    observed_paired:bool;original_deadline:Mtime.t}
  type delivery = Cold_delivery of delivery_witness * bool

  let marker context conversion version connection =
    let* rows = storage (Connection.select connection
      "SELECT version,issuer,audience,runner_id,conversion FROM runner_custody_profile WHERE id=1" []) in
    if rows = [[Some version; Some context.issuer; Some context.audience;
      Some context.runner; Some conversion]] then Ok () else Error Sealed

  let transaction t ~deadline operation =
    with_owned t.context ~deadline Runner_activation_schema.retirement_runner_statements
      (fun connection ->
        let* () = marker t.context t.conversion "4" connection in
        operation connection)

  let read_frontier connection =
    let* rows = storage (Connection.select connection
      "SELECT sequence,digest,paired FROM runner_retirement_frontier WHERE id=1" []) in
    match rows with
    | [[Some sequence; Some frontier_digest; Some ("0" | "1" as paired)]] ->
      (match Int64.of_string_opt sequence with
      | Some sequence when sequence >= 0L && String.length frontier_digest = 32 &&
        (sequence <> 0L || frontier_digest = zero_digest) ->
        Ok ({sequence; frontier_digest}, paired = "1")
      | _ -> Error Sealed)
    | _ -> Error Sealed

  let bound t (key:key) = key.issuer = t.context.issuer &&
    key.audience = t.context.audience && key.runner = t.context.runner

  let configure ~database ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline =
    if String.length conversion <> 32 then Error Refused else
    let* () = Result.map_error (fun _ -> Refused) (Private_custody.check custody) in
    let* context = make_context ~database ~issuer ~audience ~runner_id ~now in
    let* nonce=fresh_id() in
    let lease_nonce=hash "seuil-cold-retirement-lease-v4"
      [bytes nonce;issuer;audience;runner_id;bytes conversion] in
    let t = {context={context with custody=Some(custody,conversion)}; conversion;lease_nonce} in
    let* _ = transaction t ~deadline read_frontier in
    Ok t

  let upgrade ~database ~issuer ~audience ~runner_id ~custody ~conversion
      ~(expected:owner) ~now ~deadline =
    let* context = configure_custodied ~database ~issuer ~audience ~runner_id
      ~custody ~conversion ~now ~deadline in
    with_owned context ~deadline Runner_activation_schema.custody_runner_statements
      (fun connection ->
        let* () = marker context conversion "3" connection in
        let* actual = read_owner connection ~issuer ~audience ~runner_id in
        if actual <> expected then Error Sealed else
        let* prepared = storage (Connection.select connection
          "SELECT 1 FROM runner_lane_attempts WHERE state='prepared' LIMIT 1" []) in
        if prepared <> [] then Error Sealed else
        let* () = storage (Connection.exec connection "DROP TABLE runner_custody_profile") in
        let* () = storage (Connection.exec connection Runner_activation_schema.retirement_custody_statement) in
        let* () = changed (Connection.run connection
          "INSERT INTO runner_custody_profile VALUES(1,4,?1,?2,?3,?4)"
          [Connection.Text issuer; Connection.Text audience; Connection.Text runner_id;
           Connection.Blob conversion]) in
        let* () = storage (Connection.exec connection "DROP TABLE runner_activation_schema") in
        let* () = storage (Connection.exec connection Runner_activation_schema.retirement_marker_statement) in
        let* () = changed (Connection.run connection
          "INSERT INTO runner_activation_schema VALUES(1,4)" []) in
        let* () = storage (Connection.exec connection Runner_activation_schema.retirement_frontier_statement) in
        let* () = storage (Connection.exec connection Runner_activation_schema.retirement_statement) in
        changed (Connection.run connection
          "INSERT INTO runner_retirement_frontier VALUES(1,0,?1,0)"
          [Connection.Blob zero_digest]))

  let frontier t ~deadline = transaction t ~deadline read_frontier
  let owner t ~deadline = transaction t ~deadline (fun connection ->
    read_owner connection ~issuer:t.context.issuer ~audience:t.context.audience
      ~runner_id:t.context.runner)
  let witness t ~deadline = transaction t ~deadline(fun connection ->
    let* observed_owner=read_owner connection ~issuer:t.context.issuer
      ~audience:t.context.audience ~runner_id:t.context.runner in
    let* observed_frontier,observed_paired=read_frontier connection in
    Ok{source=t;observed_owner;observed_frontier;observed_paired;original_deadline=deadline})
  let witness_facts witness ~deadline =
    if Mtime.compare deadline witness.original_deadline<>0 then Error Refused else
    transaction witness.source ~deadline(fun connection ->
      let context=witness.source.context in
      let* owner=read_owner connection ~issuer:context.issuer ~audience:context.audience
        ~runner_id:context.runner in
      let* frontier,paired=read_frontier connection in
      if owner<>witness.observed_owner || frontier<>witness.observed_frontier ||
        paired<>witness.observed_paired then Error Sealed else
        Ok(owner_digest ~issuer:context.issuer ~audience:context.audience ~runner_id:context.runner,
          owner,frontier,paired,witness.source.lease_nonce))

  let delivery witness ~recipient ~deadline =
    let* identity,owner,frontier,paired,nonce=witness_facts witness ~deadline in
    let context=witness.source.context in
    let* custody=match context.custody with
      |None->Error Refused
      |Some(custody,_)->Result.map_error(fun _->Refused)(Private_custody.liveness custody) in
    Ok(Cold_delivery({delivery_context=context;delivery_owner=owner;delivery_prepared=false;
      delivery_identity=identity;delivery_frontier=frontier;delivery_nonce=nonce;
      delivery_recipient=recipient;delivery_deadline=deadline;
      delivery_revision=Atomic.get context.revision;delivery_consumed=Atomic.make false;
      delivery_custody=custody;delivery_lease_revision=Private_custody.revision custody},paired))
  let consume_delivery (Cold_delivery(witness,paired)) ~now ~deadline =
    let* identity,owner,_,frontier,nonce=consume_delivery witness ~now ~deadline in
    Ok(identity,owner,frontier,paired,nonce)
  let delivery_check (Cold_delivery(witness,_)) ~now ~deadline =
    delivery_check witness ~now ~deadline
  let delivery_matches_conversion (Cold_delivery(witness,_)) ~conversion =
    delivery_matches_conversion witness ~conversion

  let target connection (key:key) =
    let* retired=storage(Connection.select connection
      "SELECT 1 FROM runner_retired_keys WHERE lane_key=?1" [Connection.Blob key.digest]) in
    if retired<>[] then Error Sealed else
    let* prepared = storage (Connection.select connection
      "SELECT 1 FROM runner_lane_attempts WHERE lane_key=?1 AND state='prepared' LIMIT 1"
      [Connection.Blob key.digest]) in
    if prepared <> [] then Error Sealed else
    let* rows = lane_rows connection key in
    match rows with
    | [] -> Ok {retained=false; floor=0L; digest=zero_digest}
    | _ ->
      let* (snapshot:snapshot) = decode_lane key rows in
      Ok {retained=true; floor=snapshot.floor; digest=snapshot.digest}

  let predecessor t ~deadline key =
    if not (bound t key) then Error Refused else
    transaction t ~deadline (fun connection -> target connection key)

  let usable_capacity t ~deadline = transaction t ~deadline (fun connection ->
    let* rows = storage (Connection.select connection
      "SELECT count(*) FROM runner_lane_keys AS k WHERE NOT EXISTS (SELECT 1 FROM runner_retired_keys AS r WHERE r.lane_key=k.lane_key)" []) in
    match rows with [[Some count]] ->
      (match int_of_string_opt count with Some count when count>=0 -> Ok count | _ -> Error Sealed)
    | _ -> Error Sealed)

  let persisted (retirement:retirement) =
    let local=retirement.local_predecessor and checkpoint=retirement.checkpoint_predecessor in
    let int value=Some(Int64.to_string value) and blob value=Some value in
    [blob retirement.operation; int retirement.next_frontier.sequence;
     blob retirement.predecessor_frontier.frontier_digest;
     blob retirement.next_frontier.frontier_digest;
     int retirement.retirement_owner.generation; blob retirement.retirement_owner.digest;
     Some(string_of_int retirement.retirement_owner.max_lanes); blob retirement.nonce;
     Some(if local.retained then "1" else "0"); int local.floor; blob local.digest;
     Some(if checkpoint.retained then "1" else "0"); int checkpoint.floor; blob checkpoint.digest]

  let marker_rows connection (key:key) = storage(Connection.select connection
    "SELECT operation,sequence,predecessor,frontier,owner_generation,owner_digest,max_lanes,nonce,retained,floor,digest,checkpoint_retained,checkpoint_floor,checkpoint_digest FROM runner_retired_keys WHERE lane_key=?1"
    [Connection.Blob key.digest])

  let history t ~deadline key =
    if not(bound t key) then Error Refused else
    transaction t ~deadline (fun connection ->
      let* rows=marker_rows connection key in
      match rows with
      | [] -> Ok None
      | [[Some operation;Some sequence;Some prior;Some next;
          Some generation;Some owner_digest;Some capacity;Some nonce;
          Some retained;Some floor;Some digest;
          Some checkpoint_retained;Some checkpoint_floor;Some checkpoint_digest]] ->
        (match Int64.of_string_opt sequence,Int64.of_string_opt generation,
          int_of_string_opt capacity,Int64.of_string_opt floor,
          Int64.of_string_opt checkpoint_floor with
        |Some sequence,Some generation,Some max_lanes,Some floor,Some checkpoint_floor
          when sequence>0L && List.mem retained ["0";"1"] &&
            List.mem checkpoint_retained ["0";"1"] ->
          let owner={generation;digest=owner_digest;max_lanes;issuer=t.context.issuer;
            audience=t.context.audience;runner=t.context.runner} in
          let frontier={sequence=Int64.pred sequence;frontier_digest=prior} in
          let local={retained=retained="1";floor;digest} in
          let checkpoint={retained=checkpoint_retained="1";floor=checkpoint_floor;
            digest=checkpoint_digest} in
          let* retirement=retirement_commitment key ~owner ~frontier ~local ~checkpoint ~nonce in
          if retirement.operation<>operation || retirement.next_frontier.frontier_digest<>next ||
             rows<>[persisted retirement] then Error Sealed else Ok(Some retirement)
        |_->Error Sealed)
      |_->Error Sealed)

  let checked_operation t connection (retirement:retirement) =
    if not(bound t retirement.retirement_key) then Error Refused else
    let* owner=read_owner connection ~issuer:t.context.issuer ~audience:t.context.audience
      ~runner_id:t.context.runner in
    if owner<>retirement.retirement_owner then Error Sealed else
    let* recomputed=retirement_commitment retirement.retirement_key ~owner
      ~frontier:retirement.predecessor_frontier ~local:retirement.local_predecessor
      ~checkpoint:retirement.checkpoint_predecessor ~nonce:retirement.nonce in
    if persisted recomputed<>persisted retirement then Error Sealed else Ok ()

  let commit t ~deadline (retirement:retirement) = transaction t ~deadline (fun connection ->
    let* ()=checked_operation t connection retirement in
    let* rows=marker_rows connection retirement.retirement_key in
    match rows with
    | [row] when row=persisted retirement -> Ok retirement.next_frontier
    | [] ->
      let* frontier,paired=read_frontier connection in
      if frontier<>retirement.predecessor_frontier || not paired then Error Sealed else
      let* local=target connection retirement.retirement_key in
      if local<>retirement.local_predecessor then Error Sealed else
      let numeric value=Connection.Text(Int64.to_string value) in
      let local=retirement.local_predecessor and checkpoint=retirement.checkpoint_predecessor in
      let* ()=changed(Connection.run connection
        "INSERT INTO runner_retired_keys(lane_key,operation,sequence,predecessor,frontier,owner_generation,owner_digest,max_lanes,nonce,retained,floor,digest,checkpoint_retained,checkpoint_floor,checkpoint_digest) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"
        [Connection.Blob retirement.retirement_key.digest;
         Connection.Blob retirement.operation; numeric retirement.next_frontier.sequence;
         Connection.Blob frontier.frontier_digest; Connection.Blob retirement.next_frontier.frontier_digest;
         numeric retirement.retirement_owner.generation; Connection.Blob retirement.retirement_owner.digest;
         Connection.Int retirement.retirement_owner.max_lanes; Connection.Blob retirement.nonce;
         Connection.Int(if local.retained then 1 else 0); numeric local.floor; Connection.Blob local.digest;
         Connection.Int(if checkpoint.retained then 1 else 0); numeric checkpoint.floor; Connection.Blob checkpoint.digest]) in
      let* ()=changed(Connection.run connection
        "UPDATE runner_retirement_frontier SET sequence=?1,digest=?2,paired=0 WHERE id=1 AND sequence=?3 AND digest=?4 AND paired=1"
        [numeric retirement.next_frontier.sequence; Connection.Blob retirement.next_frontier.frontier_digest;
         numeric frontier.sequence; Connection.Blob frontier.frontier_digest]) in
      Ok retirement.next_frontier
    | _ -> Error Sealed)

  let complete t ~deadline (retirement:retirement) = transaction t ~deadline (fun connection ->
    let* ()=checked_operation t connection retirement in
    let* rows=marker_rows connection retirement.retirement_key in
    if rows<>[persisted retirement] then Error Sealed else
    let* frontier,paired=read_frontier connection in
    if frontier<>retirement.next_frontier then Error Sealed else
    if paired then Ok () else
    changed(Connection.run connection
      "UPDATE runner_retirement_frontier SET paired=1 WHERE id=1 AND sequence=?1 AND digest=?2 AND paired=0"
      [Connection.Text(Int64.to_string frontier.sequence);Connection.Blob frontier.frontier_digest]))

  let pair_empty t ~deadline ~(expected:owner) = transaction t ~deadline (fun connection ->
    let* owner=read_owner connection ~issuer:t.context.issuer ~audience:t.context.audience
      ~runner_id:t.context.runner in
    if owner<>expected then Error Sealed else
    let* frontier,paired=read_frontier connection in
    let* markers=storage(Connection.select connection "SELECT 1 FROM runner_retired_keys LIMIT 1" []) in
    if frontier.sequence<>0L || frontier.frontier_digest<>zero_digest || markers<>[] then Error Sealed else
    if paired then Ok () else
    changed(Connection.run connection
      "UPDATE runner_retirement_frontier SET paired=1 WHERE id=1 AND sequence=0 AND digest=?1 AND paired=0"
      [Connection.Blob zero_digest]))

  let dispose t = dispose_context t.context
end
