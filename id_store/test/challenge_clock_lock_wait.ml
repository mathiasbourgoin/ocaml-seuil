(* Two real SQLite handles cross the challenge-expiry boundary while one
   writer keeps BEGIN IMMEDIATE from completing on the other handle. *)
module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Single_use = Seuil_id_store.Single_use
module Adapters = Seuil_id_store.Adapters

let ok_connection what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Connection.error_message error)

let ok_schema what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Schema.refusal_message error)

let with_database f =
  let path = Filename.temp_file "seuil-id-lock-clock-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter
        (fun suffix ->
          let file = path ^ suffix in
          if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () -> f path)

let wait_for what condition =
  let deadline = Unix.gettimeofday () +. 5. in
  while not (condition ()) do
    if Unix.gettimeofday () >= deadline then
      Alcotest.failf "timed out waiting for %s" what;
    Domain.cpu_relax ()
  done

let before_expiry = 1_800_000_059
let expiry = before_expiry + 1
let hash = String.make 32 'h'
let expected_late_result = Seuil.Not_consumed

let lock_wait_crosses_expiry () =
  with_database (fun path ->
    let holder = ok_connection "open holder" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close holder)) (fun () ->
      ignore (ok_schema "migrate" (Schema.migrate holder));
      ok_connection "issue challenge"
        (Single_use.issue_challenge holder ~challenge_hash:hash ~binding:"fixture"
           ~issued_at:(before_expiry - 60) ~expires_at:expiry);
      let opened = Atomic.make false in
      let start = Atomic.make false in
      let begin_seen = Atomic.make false in
      let update_seen = Atomic.make false in
      let clock = Atomic.make before_expiry in
      let sampled = Atomic.make (-1) in
      let contender = Domain.spawn (fun () ->
        let c = ok_connection "open contender"
            (Connection.open_ ~busy_timeout_ms:5000 path) in
        Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
          ok_connection "observe" (Connection.observe c (fun sql ->
            if sql = "BEGIN IMMEDIATE" then Atomic.set begin_seen true;
            if String.starts_with ~prefix:"UPDATE challenges SET" sql then
              Atomic.set update_seen true));
          Atomic.set opened true;
          wait_for "holder's write lock" (fun () -> Atomic.get start);
          let now () =
            let value = Atomic.get clock in
            Atomic.set sampled value;
            value
          in
          let module Store =
            (val Adapters.Challenges.storage c ~now) in
          Store.consume_challenge hash)) in
      wait_for "contender handle" (fun () -> Atomic.get opened);
      let transaction = Connection.immediate holder (fun () ->
        Atomic.set start true;
        wait_for "contender BEGIN" (fun () -> Atomic.get begin_seen);
        Unix.sleepf 0.05;
        Alcotest.(check bool) "guarded update waits for the writer" false
          (Atomic.get update_seen);
        Atomic.set clock expiry;
        Ok ()) in
      (match transaction with
      | Ok (Ok ()) -> ()
      | Ok (Error error) | Error error ->
        Alcotest.failf "holder transaction: %s" (Connection.error_message error));
      let result = Domain.join contender in
      Alcotest.(check bool) "contender reached the guarded update" true
        (Atomic.get update_seen);
      Alcotest.(check bool) "result after lock release" true
        (result = expected_late_result);
      let expected_sample =
        if expected_late_result = Seuil.Consumed then before_expiry else expiry
      in
      Alcotest.(check int) "clock sample at the expected side of BEGIN"
        expected_sample (Atomic.get sampled)))

let () = Alcotest.run "Seuil challenge clock lock wait" [
  "expiry boundary", [
    Alcotest.test_case "writer lock spans expiry before contender UPDATE" `Quick
      lock_wait_crosses_expiry;
  ];
]
