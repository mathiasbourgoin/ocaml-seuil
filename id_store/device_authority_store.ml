module D = Seuil_content_device.Device_authority
module C = Connection
module P = Private_local_file

type t = { location : P.location; domain : Domain.id }

type transaction = {
  db : C.t;
  clock : unit -> Mtime.t;
  deadline : Mtime.t;
  domain : Domain.id;
  mutable live : bool;
}

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error D.Deadline else Ok ()

let storage result =
  Result.map_error
    (function C.Deadline -> D.Deadline | _ -> D.Unavailable)
    result

let custody result = Result.map_error (fun _ -> D.Refused) result

let schema =
  [
    "CREATE TABLE device_authority_version (version INTEGER PRIMARY KEY \
     CHECK(version=1))";
    "CREATE TABLE device_authority_parents (subject TEXT NOT NULL, runner TEXT \
     NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL \
     CHECK(typeof(generation)='integer' AND generation BETWEEN 1 AND \
     9007199254740991), record BLOB NOT NULL CHECK(typeof(record)='blob' AND \
     length(record) BETWEEN 1 AND 65536), PRIMARY KEY(subject,runner,device))";
    "CREATE TABLE recovery_clock (id INTEGER PRIMARY KEY CHECK(id=1), \
     high_water_us INTEGER NOT NULL CHECK(typeof(high_water_us)='integer' AND \
     high_water_us>=0))";
    "CREATE TABLE device_authority_nonces (nonce_hash BLOB PRIMARY KEY \
     CHECK(typeof(nonce_hash)='blob' AND length(nonce_hash)=32), binding BLOB \
     NOT NULL CHECK(typeof(binding)='blob' AND length(binding)=32), issued_us \
     INTEGER NOT NULL CHECK(typeof(issued_us)='integer' AND issued_us>=0), \
     expires_us INTEGER NOT NULL CHECK(typeof(expires_us)='integer' AND \
     expires_us>issued_us AND expires_us-issued_us<=60000000), consumed_us \
     INTEGER CHECK(consumed_us IS NULL OR (typeof(consumed_us)='integer' AND \
     consumed_us>=issued_us AND consumed_us<expires_us)))";
  ]

let exact_schema db =
  let* rows =
    storage
      (C.select db
         "SELECT sql FROM sqlite_master WHERE name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER \
          BY sql"
         [])
  in
  let* () =
    if rows = List.map (fun s -> [ Some s ]) (List.sort compare schema) then
      Ok ()
    else Error D.Refused
  in
  let* version =
    storage (C.select db "SELECT version FROM device_authority_version" [])
  in
  if version = [ [ Some "1" ] ] then Ok () else Error D.Refused

let revalidate (t : t) =
  if t.domain <> Domain.self () || t.location.uid <> Unix.geteuid () then
    Error D.Refused
  else
    Result.map
      (fun _ -> ())
      (custody (P.revalidate ~profile:Content_grant t.location))

let with_pinned (t : t) action =
  let* () = revalidate t in
  let* pinned = custody (P.open_pinned ~profile:Content_grant t.location) in
  match C.Foreign_primary.capture (fun () -> action (P.pinned_path pinned)) with
  | Error primary ->
      C.Foreign_primary.after_cleanup primary (fun () -> P.close_pinned pinned)
  | Ok result ->
      P.close_pinned pinned;
      result

let with_connection ~now ~deadline ~provision t action =
  let* () = budget ~now ~deadline in
  with_pinned t (fun path ->
      let* () =
        if provision then Ok ()
        else
          let* inspected =
            storage (C.inspect ~deadline:(now, deadline) path exact_schema)
          in
          inspected
      in
      let* db =
        storage
          ((if provision then C.open_for_provision else C.open_)
             ~deadline:(now, deadline) path)
      in
      let operation () =
        let* () = revalidate t in
        let* () = budget ~now ~deadline in
        action db
      in
      match C.Foreign_primary.capture operation with
      | Error primary ->
          C.Foreign_primary.after_cleanup primary (fun () ->
              ignore (C.close db))
      | Ok result -> (
          let closed = C.close db in
          match (result, closed) with
          | Error e, _ -> Error e
          | Ok value, Ok () -> Ok value
          | Ok _, Error _ -> Error D.Indeterminate))

let pin ~path =
  let* location = custody (P.validate_existing ~profile:Content_grant ~path) in
  Ok { location; domain = Domain.self () }

(* Connection may classify an exception from its precommit callback as a SQL
   failure. Retain the first supplied-clock primary outside that catch, then
   restore it only after the connection/pinned-descriptor cleanup has run. *)
let with_clock_primary ~now operation =
  let retained = ref None in
  let clock () =
    match !retained with
    | Some primary -> C.Foreign_primary.propagate primary
    | None -> (
        match C.Foreign_primary.capture now with
        | Ok sampled -> sampled
        | Error primary ->
            retained := Some primary;
            C.Foreign_primary.propagate primary)
  in
  let outcome = C.Foreign_primary.capture (fun () -> operation clock) in
  match (!retained, outcome) with
  | Some primary, _ -> C.Foreign_primary.propagate primary
  | None, Error primary -> C.Foreign_primary.propagate primary
  | None, Ok result -> result

let provision_before ~now ~deadline ~path =
  with_clock_primary ~now (fun now ->
      let* t = pin ~path in
      with_connection ~now ~deadline ~provision:true t (fun db ->
          let result =
            C.immediate_classified
              ~before_commit:(fun () -> budget ~now ~deadline)
              db
              (fun () ->
                let* empty = storage (C.empty_for_provision db) in
                if not empty then Error D.Refused
                else
                  let* () =
                    List.fold_left
                      (fun acc sql ->
                        let* () = acc in
                        storage (C.exec db sql))
                      (Ok ()) schema
                  in
                  let* _ =
                    storage
                      (C.run db
                         "INSERT INTO device_authority_version VALUES (1)" [])
                  in
                  let* _ =
                    storage
                      (C.run db "INSERT INTO recovery_clock VALUES (1,0)" [])
                  in
                  Ok ())
          in
          match result with
          | Error (C.Before_begin e) -> storage (Error e)
          | Error (C.After_begin _) -> Error D.Indeterminate
          | Ok (Error e) -> Error e
          | Ok (Ok ()) -> (
              match C.finish_provision db with
              | Ok () -> Ok ()
              | Error _ -> Error D.Indeterminate)))

let configure_before ~now ~deadline ~path =
  let* t = pin ~path in
  let* () =
    with_connection ~now ~deadline ~provision:false t (fun _ -> Ok ())
  in
  Ok t

let with_transaction_before ~now ~deadline t callback =
  with_clock_primary ~now (fun now ->
      with_connection ~now ~deadline ~provision:false t (fun db ->
          let tx =
            { db; clock = now; deadline; domain = Domain.self (); live = false }
          in
          let primary = ref None in
          let callback_succeeded = ref false in
          let result =
            C.immediate_classified
              ~before_commit:(fun () ->
                match budget ~now ~deadline with
                | Error _ when !callback_succeeded -> Error D.Indeterminate
                | result -> result)
              db
              (fun () ->
                tx.live <- true;
                let outcome =
                  C.Foreign_primary.capture (fun () -> callback tx)
                in
                tx.live <- false;
                match outcome with
                | Ok result ->
                    callback_succeeded := Result.is_ok result;
                    result
                | Error captured ->
                    primary := Some captured;
                    Error D.Indeterminate)
          in
          tx.live <- false;
          match !primary with
          | Some captured -> C.Foreign_primary.propagate captured
          | None -> (
              match result with
              | Ok value -> value
              | Error (C.Before_begin e) -> storage (Error e)
              | Error (C.After_begin _) -> Error D.Indeterminate)))

let check ~now ~deadline tx =
  if (not tx.live) || tx.domain <> Domain.self () then Error D.Refused
  else
    let* () = budget ~now:tx.clock ~deadline:tx.deadline in
    budget ~now ~deadline

let values (key : D.key) =
  [ C.Text key.subject; C.Text key.runner; C.Text key.device ]

let lookup_before ~now ~deadline tx ~key =
  let* () = check ~now ~deadline tx in
  let* rows =
    storage
      (C.select tx.db
         "SELECT generation,record FROM device_authority_parents WHERE \
          subject=?1 AND runner=?2 AND device=?3"
         (values key))
  in
  match rows with
  | [] -> Ok None
  | [ [ Some generation; Some bytes ] ] ->
      let* snapshot = D.decode_snapshot bytes in
      if
        D.key snapshot.descriptor <> key
        || Int64.to_string snapshot.generation <> generation
      then Error D.Refused
      else Ok (Some snapshot)
  | _ -> Error D.Refused

let compare_and_set_before ~now ~deadline tx ~key ~expected ~replacement =
  let* () = check ~now ~deadline tx in
  if
    expected < 0L
    || expected >= 9007199254740991L
    || replacement.D.generation <> Int64.succ expected
    || D.key replacement.descriptor <> key
  then Error D.Invalid_input
  else
    let* bytes = D.encode_snapshot replacement in
    let* current = lookup_before ~now ~deadline tx ~key in
    if
      match current with
      | None -> expected <> 0L
      | Some s -> s.generation <> expected
    then Error D.Refused
    else
      let* () =
        if expected <> 0L then Ok ()
        else
          let* rows =
            storage
              (C.select tx.db "SELECT count(*) FROM device_authority_parents" [])
          in
          match rows with
          | [ [ Some count ] ] -> (
              match int_of_string_opt count with
              | Some n when n < 2048 -> Ok ()
              | _ -> Error D.Refused)
          | _ -> Error D.Refused
      in
      let* changed =
        if expected = 0L then
          storage
            (C.run tx.db
               "INSERT INTO \
                device_authority_parents(subject,runner,device,generation,record) \
                VALUES (?1,?2,?3,?4,?5)"
               (values key @ [ C.Int64 replacement.generation; C.Blob bytes ]))
        else
          storage
            (C.run tx.db
               "UPDATE device_authority_parents SET generation=?4,record=?5 \
                WHERE subject=?1 AND runner=?2 AND device=?3 AND generation=?6"
               (values key
               @ [
                   C.Int64 replacement.generation;
                   C.Blob bytes;
                   C.Int64 expected;
                 ]))
      in
      if changed = 1 then Ok () else Error D.Refused

(* Nonce transactions are deliberately independent of parent-engine locks.
   Both preflight and a definitive functional refusal retain their observed
   clock floor. Infrastructure failures remain uncertain and roll back. *)
let recovery result =
  match result with
  | Ok value -> Ok value
  | Error (Recovery_clock.Unavailable error) -> storage (Error error)
  | Error _ -> Error D.Refused

let with_nonce_transaction ~now ~deadline t action =
  with_clock_primary ~now (fun now ->
      let result =
        with_connection ~now ~deadline ~provision:false t (fun db ->
            let* () = recovery (Recovery_clock.preflight db) in
            let result =
              C.immediate_classified
                ~before_commit:(fun () -> budget ~now ~deadline)
                db
                (fun () ->
                  let* sampled = recovery (Recovery_clock.observe db) in
                  let* () = budget ~now ~deadline in
                  match action db sampled with
                  | (Ok _ | Error (D.Refused | D.Invalid_input)) as outcome ->
                      Ok outcome
                  | Error error -> Error error)
            in
            match result with
            | Ok (Ok value) -> value
            | Ok (Error error) -> Error error
            | Error (C.Before_begin error) -> storage (Error error)
            | Error (C.After_begin _) -> Error D.Indeterminate)
      in
      match result with
      | Ok _ when Mtime.compare (now ()) deadline >= 0 -> Error D.Indeterminate
      | other -> other)

let nonce_capacity = 2048
let max_challenge_ttl_seconds = 60

module Nonce_binding = struct
  type t = string

  let same = String.equal
end

let nonce_storage db ~sampled ~ttl_seconds ~fault ~primary =
  (module struct
    type binding = string
    type challenge_ref = string * int * int

    let seconds = float_of_int sampled /. 1_000_000.

    let mark error =
      if !fault = None then fault := Some error

    let failed_sql = function C.Deadline -> D.Deadline | _ -> D.Unavailable

    (* Challenge_checked intentionally totalizes its storage callbacks. Retain
       an interruption from these exact connection calls until the owning
       transaction and connection have both finished cleanup. *)
    let protected_sql call =
      match C.Foreign_primary.capture call with
      | Ok result -> result
      | Error captured ->
          if !primary = None then primary := Some captured;
          mark D.Unavailable;
          Error (C.Sqlite "nonce storage interrupted")

    let insert ~digest ~binding ~issued_at ~expiry =
      if
        ttl_seconds < 1
        || ttl_seconds > max_challenge_ttl_seconds
        || sampled > max_int - (ttl_seconds * 1_000_000)
        || (not (Float.is_finite issued_at && Float.is_finite expiry))
        || issued_at <> seconds
        || expiry <> seconds +. float_of_int ttl_seconds
      then (
        mark D.Unavailable;
        Error Seuil.Storage_unavailable)
      else
        let expires_us = sampled + (ttl_seconds * 1_000_000) in
        let result =
          let* _ =
            storage
              (protected_sql (fun () -> C.run db
                 "DELETE FROM device_authority_nonces WHERE expires_us<=?1 OR \
                  consumed_us IS NOT NULL"
                 [ C.Int sampled ]))
          in
          let* rows =
            storage
              (protected_sql (fun () -> C.select db "SELECT count(*) FROM device_authority_nonces" []))
          in
          let* () =
            match rows with
            | [ [ Some count ] ] -> (
                match int_of_string_opt count with
                | Some n when n < nonce_capacity -> Ok ()
                | _ -> Error D.Refused)
            | _ -> Error D.Refused
          in
          let hash = Adapters.digest_bytes digest in
          let* changed =
            storage
              (protected_sql (fun () -> C.run db
                 "INSERT INTO \
                  device_authority_nonces(nonce_hash,binding,issued_us,expires_us) \
                  VALUES (?1,?2,?3,?4)"
                 [
                   C.Blob hash; C.Blob binding; C.Int sampled; C.Int expires_us;
                 ]))
          in
          if changed = 1 then Ok (hash, sampled, expires_us)
          else Error D.Refused
        in
        Result.map_error
          (fun error ->
            (match error with D.Refused | D.Invalid_input -> () | _ -> mark error);
            Seuil.Storage_unavailable)
          result

    let find digest =
      let hash = Adapters.digest_bytes digest in
      match
        protected_sql (fun () -> C.select db
          "SELECT nonce_hash,binding,issued_us,expires_us FROM \
           device_authority_nonces WHERE nonce_hash=?1"
          [ C.Blob hash ])
      with
      | Ok [] -> None
      | Ok [ [ Some stored_hash; Some binding; Some issued; Some expires ] ]
        when String.length binding = 32
             && Seuil.token_digest_matches_stored_bytes digest ~stored_hash -> (
          match (int_of_string_opt issued, int_of_string_opt expires) with
          | Some issued, Some expires
            when issued >= 0 && expires > issued
                 && expires - issued <= 60_000_000
                 && sampled >= issued ->
              Some ((stored_hash, issued, expires), binding, digest)
          | _ -> mark D.Unavailable; None)
      | Ok _ -> mark D.Unavailable; None
      | Error error -> mark (failed_sql error); None

    let expiry (_, _, expires) = Some (float_of_int expires /. 1_000_000.)

    let consume_challenge (hash, _, _) =
      match
        protected_sql (fun () -> C.run db
          "UPDATE device_authority_nonces SET consumed_us=?2 WHERE \
           nonce_hash=?1 AND consumed_us IS NULL AND issued_us<=?2 AND \
           expires_us>?2"
          [ C.Blob hash; C.Int sampled ])
      with
      | Ok 1 -> Seuil.Consumed
      | Ok 0 -> Seuil.Not_consumed
      | Ok _ -> mark D.Unavailable; Seuil.Not_consumed
      | Error error -> mark (failed_sql error); Seuil.Not_consumed
  end : Seuil.CHECKED_CHALLENGE_ISSUANCE_STORAGE
    with type binding = string)

let issue_challenge_before ~now ~deadline t ~binding ~ttl_seconds =
  let* () = budget ~now ~deadline in
  if
    String.length binding <> 32
    || ttl_seconds < 1
    || ttl_seconds > max_challenge_ttl_seconds
  then Error D.Invalid_input
  else
    let primary = ref None in
    let outcome = with_nonce_transaction ~now ~deadline t (fun db sampled ->
        let fault = ref None in
        let module Store = (val nonce_storage db ~sampled ~ttl_seconds ~fault ~primary) in
        let module Challenge = Seuil.Challenge_checked (Nonce_binding) (Store)
        in
        let result = Challenge.issue
            ~now:(fun () -> float_of_int sampled /. 1_000_000.)
            ~binding ~ttl:(float_of_int ttl_seconds) in
        match !fault with
        | Some error -> Error error
        | None -> Result.map_error (fun _ -> D.Refused) result) in
    (match !primary with
    | Some captured -> C.Foreign_primary.propagate captured
    | None -> outcome)

let consume_challenge_before ~now ~deadline t ~binding nonce =
  let* () = budget ~now ~deadline in
  if
    String.length binding <> 32
    || String.length nonce <> 64
    || not
         (String.for_all
            (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false)
            nonce)
  then Error D.Invalid_input
  else
    let primary = ref None in
    let outcome = with_nonce_transaction ~now ~deadline t (fun db sampled ->
        let fault = ref None in
        let module Store = (val nonce_storage db ~sampled ~ttl_seconds:0 ~fault ~primary) in
        let module Challenge = Seuil.Challenge_checked (Nonce_binding) (Store)
        in
        let result = Challenge.consume
            ~now:(fun () -> float_of_int sampled /. 1_000_000.) ~binding nonce in
        match !fault with
        | Some error -> Error error
        | None -> Result.map_error (fun _ -> D.Refused) result) in
    (match !primary with
    | Some captured -> C.Foreign_primary.propagate captured
    | None -> outcome)
