(* Generated Quint paths replayed through the real public SQLite adapter. *)
open Ocaml_quint_connect

module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Single_use = Seuil_id_store.Single_use
module Adapters = Seuil_id_store.Adapters

let hash = String.make 32 'q'
let expiry = 10

let connection label = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" label (Connection.error_message error)

module Driver = struct
  type t = {
    c : Connection.t;
    dir : string;
    path : string;
    mutable clock : int;
    mutable accepted : int;
    mutable last_ok : bool;
  }

  let remove_files dir path =
    List.iter (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [ ""; "-wal"; "-shm"; "-journal" ];
    Sys.rmdir dir

  let cleanup t =
    ignore (Connection.close t.c);
    remove_files t.dir t.path

  let create () =
    let dir = Filename.temp_dir "seuil-id-api-trace-" "" in
    let path = Filename.concat dir "store.sqlite3" in
    let c = match Connection.open_ path with
      | Ok c -> c
      | Error error ->
          remove_files dir path;
          Alcotest.failf "open trace database: %s"
            (Connection.error_message error) in
    let t = { c; dir; path; clock = 0; accepted = 0; last_ok = false } in
    (match Schema.migrate c with
     | Ok _ -> t
     | Error refusal ->
         cleanup t;
         Alcotest.failf "migrate trace database: %s"
           (Schema.refusal_message refusal))

  let step t (transition : Itf.Step.t) =
    match transition.action_name with
    | Some "init" ->
        (match Single_use.issue_challenge t.c ~challenge_hash:hash
                 ~binding:"trace" ~issued_at:0 ~expires_at:expiry with
         | Ok () -> Ok ()
         | Error e -> Error ("challenge issue: " ^ Connection.error_message e))
    | Some "expire" ->
        t.clock <- expiry;
        t.last_ok <- false;
        Ok ()
    | Some ("consume" | "replay" | "late") ->
        let module Store =
          (val Adapters.Challenges.storage t.c ~now:(fun () -> t.clock)) in
        let accepted = Store.consume_challenge hash = Seuil.Consumed in
        t.last_ok <- accepted;
        if accepted then t.accepted <- t.accepted + 1;
        Ok ()
    | Some name -> Error ("unknown model action: " ^ name)
    | None -> Error "model action is unnamed"
end

module False_replay = struct
  include Driver
  let step t transition =
    match Driver.step t transition with
    | Ok () when transition.Itf.Step.action_name = Some "replay" ->
        t.accepted <- t.accepted + 1;
        t.last_ok <- true;
        Ok ()
    | result -> result
end

module False_expired = struct
  include Driver
  let step t transition =
    match Driver.step t transition with
    | Ok () when transition.Itf.Step.action_name = Some "late" ->
        (match Connection.run t.c
                 "UPDATE challenges SET consumed_at = ?1 WHERE challenge_hash = ?2"
                 [Connection.Int t.clock; Connection.Blob hash] with
         | Ok 1 -> Ok ()
         | Ok n -> Error (Printf.sprintf "late-stamp mutation changed %d rows" n)
         | Error e -> Error (Connection.error_message e))
    | result -> result
end

let projection = Projection.[ ("s", fields [
  ("status", whole); ("accepted", whole); ("lastOk", whole);
  ("rowConsumed", whole) ]) ]

let abstraction (t : Driver.t) =
  let rows = connection "read trace row"
      (Connection.select t.c
         "SELECT consumed_at FROM challenges WHERE challenge_hash = ?1"
         [ Connection.Blob hash ]) in
  let consumed = match rows with
    | [ [ consumed ] ] -> Option.is_some consumed
    | _ -> Alcotest.fail "trace challenge row is absent or malformed" in
  let status =
    if t.clock >= expiry then 2 else if consumed then 1 else 0 in
  [ ("s", Model_value.record [
      ("status", Model_value.int status);
      ("accepted", Model_value.int t.accepted);
      ("lastOk", Model_value.bool t.last_ok);
      ("rowConsumed", Model_value.bool consumed) ]) ]

let good = Any_check.projected_driver ~close:Driver.cleanup
    (module Driver) projection abstraction
let false_replay =
  Any_check.projected_driver ~close:Driver.cleanup
    (module False_replay) projection abstraction
let false_expired =
  Any_check.projected_driver ~close:Driver.cleanup
    (module False_expired) projection abstraction
let trace name =
  let directory = match Sys.getenv_opt "SEUIL_CHALLENGE_TRACE_DIR" with
    | Some path -> path
    | None -> "../../verification/challenge/traces" in
  Filename.concat directory (name ^ ".itf.json")

let replay name () =
  match Any_check.run_sources [ trace name ] good with
  | Conformance.Checked [ { outcome = Conformance.Conformant { steps = 4 }; _ } ] -> ()
  | _ -> Alcotest.failf "SQLite adapter diverged from %s" name

let catches_false_replay () =
  match Any_check.run_sources [ trace "api_replay" ] false_replay with
  | Conformance.Checked [ { outcome = Conformance.Failed { step = 2; message }; _ } ]
    when String.starts_with ~prefix:"projected state differs" message -> ()
  | _ -> Alcotest.fail "deliberately false replay result was not detected"

let catches_expired_stamp () =
  match Any_check.run_sources [ trace "api_expired" ] false_expired with
  | Conformance.Checked [ { outcome = Conformance.Failed { step = 2; message }; _ } ]
    when String.starts_with ~prefix:"projected state differs" message -> ()
  | _ -> Alcotest.fail "deliberate expired-row stamp was not detected"

let () = Alcotest.run "Seuil SQLite challenge API trace replay" [
  "generated traces", [
    Alcotest.test_case "expiry then denial" `Quick (replay "api_expired");
    Alcotest.test_case "consume then replay denial" `Quick (replay "api_replay");
    Alcotest.test_case "false replay diverges at step 2" `Quick
      catches_false_replay;
    Alcotest.test_case "expired-row stamp diverges at step 2" `Quick
      catches_expired_stamp;
  ]
]
