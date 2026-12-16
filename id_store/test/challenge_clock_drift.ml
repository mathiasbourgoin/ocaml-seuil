(* A deterministic expiry boundary witness for the SQLite adapter. *)
module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Single_use = Seuil_id_store.Single_use
module Adapters = Seuil_id_store.Adapters

let ok_connection what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Connection.error_message error)

let ok_schema what = function
  | Ok value -> value
  | Error refusal -> Alcotest.failf "%s: %s" what (Schema.refusal_message refusal)

let with_database f =
  let path = Filename.temp_file "seuil-id-clock-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter (fun suffix ->
        let file = path ^ suffix in
        if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () -> f path)

let before_expiry = 1_800_000_059
let expiry = before_expiry + 1
let first_hash = String.make 32 'h'
let second_hash = String.make 32 'i'
let third_hash = String.make 32 'j'
let reentry_hash = String.make 32 'k'
let expected_late_result = Seuil.Not_consumed

let old_time_consumes_after_clock_advance () =
  with_database (fun path ->
    let c = ok_connection "open" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      ignore (ok_schema "migrate" (Schema.migrate c));
      List.iter (fun hash ->
        ok_connection "issue"
          (Single_use.issue_challenge c ~challenge_hash:hash ~binding:"fixture"
             ~issued_at:(before_expiry - 60) ~expires_at:expiry))
        [ first_hash; second_hash; third_hash ];
      let clock = ref before_expiry in
      let advanced = ref false in
      ok_connection "observe" (Connection.observe c (fun sql ->
        if sql = "BEGIN IMMEDIATE" && not !advanced then (
          advanced := true;
          clock := expiry)));
      let module Store =
        (val Adapters.Challenges.storage c ~now:(fun () -> !clock)) in
      Alcotest.(check bool) "clock advanced at BEGIN boundary" true
        (let first = Store.consume_challenge first_hash in
         !advanced && !clock = expiry && first = expected_late_result);
      ok_connection "clear observer" (Connection.observe c ignore);
      Alcotest.(check bool) "fresh time denies second challenge" true
        (Store.consume_challenge second_hash = Seuil.Not_consumed);
      clock := before_expiry;
      Alcotest.(check bool) "live challenge still consumes" true
        (Store.consume_challenge third_hash = Seuil.Consumed)))

let callbacks_cannot_change_an_expired_row () =
  with_database (fun path ->
    let c = ok_connection "open" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      ignore (ok_schema "migrate" (Schema.migrate c));
      ok_connection "issue"
        (Single_use.issue_challenge c ~challenge_hash:reentry_hash ~binding:"fixture"
           ~issued_at:(before_expiry - 60) ~expires_at:expiry);
      let attempts = ref [] in
      let extend () =
        let result = Connection.run c
          "UPDATE challenges SET expires_at = ?1 WHERE challenge_hash = ?2"
          [ Connection.Int (expiry + 60); Connection.Blob reentry_hash ] in
        attempts := result :: !attempts in
      ok_connection "observe" (Connection.observe c (fun sql ->
        if String.starts_with ~prefix:"UPDATE challenges SET consumed_at" sql then
          extend ()));
      let module Store =
        (val Adapters.Challenges.storage c ~now:(fun () ->
          extend ();
          expiry)) in
      Alcotest.(check bool) "expired challenge refused" true
        (Store.consume_challenge reentry_hash = Seuil.Not_consumed);
      Alcotest.(check bool) "clock and observer both attempted a write" true
        (List.length !attempts = 2);
      Alcotest.(check bool) "each same-connection write was refused" true
        (List.for_all (function Error Connection.Reentrant -> true | _ -> false)
           !attempts);
      Alcotest.(check bool) "expiry and consumption unchanged" true
        (ok_connection "read row"
           (Connection.select c
              "SELECT expires_at, consumed_at FROM challenges WHERE challenge_hash = ?1"
              [ Connection.Blob reentry_hash ])
         = [ [ Some (string_of_int expiry); None ] ])))

let clock_failure_rolls_back_and_connection_recovers () =
  with_database (fun path ->
    let c = ok_connection "open" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      ignore (ok_schema "migrate" (Schema.migrate c));
      ok_connection "issue"
        (Single_use.issue_challenge c ~challenge_hash:reentry_hash ~binding:"fixture"
           ~issued_at:(before_expiry - 60) ~expires_at:expiry);
      let module Broken =
        (val Adapters.Challenges.storage c ~now:(fun () -> raise Exit)) in
      Alcotest.(check bool) "clock failure denies" true
        (Broken.consume_challenge reentry_hash = Seuil.Not_consumed);
      Alcotest.(check bool) "row remains unconsumed" true
        (ok_connection "read row"
           (Connection.select c
              "SELECT consumed_at FROM challenges WHERE challenge_hash = ?1"
              [ Connection.Blob reentry_hash ]) = [ [ None ] ]);
      let module Live =
        (val Adapters.Challenges.storage c ~now:(fun () -> before_expiry)) in
      Alcotest.(check bool) "connection remains usable" true
        (Live.consume_challenge reentry_hash = Seuil.Consumed)))

let observer_failure_rolls_back_and_connection_recovers () =
  with_database (fun path ->
    let c = ok_connection "open" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      ignore (ok_schema "migrate" (Schema.migrate c));
      ok_connection "issue"
        (Single_use.issue_challenge c ~challenge_hash:reentry_hash ~binding:"fixture"
           ~issued_at:(before_expiry - 60) ~expires_at:expiry);
      ok_connection "observe" (Connection.observe c (fun sql ->
        if String.starts_with ~prefix:"UPDATE challenges SET consumed_at" sql
        then raise Exit));
      let module Store =
        (val Adapters.Challenges.storage c ~now:(fun () -> before_expiry)) in
      Alcotest.(check bool) "observer failure denies" true
        (Store.consume_challenge reentry_hash = Seuil.Not_consumed);
      ok_connection "clear observer" (Connection.observe c ignore);
      Alcotest.(check bool) "rollback leaves challenge live" true
        (Store.consume_challenge reentry_hash = Seuil.Consumed)))

let deadline_after_sample_refuses_without_consuming () =
  with_database (fun path ->
    let live_clock = Mtime.of_uint64_ns 10_000_000_000L in
    let deadline = Mtime.of_uint64_ns 60_000_000_000L in
    let current = ref live_clock in
    let c = ok_connection "open bounded"
      (Connection.open_ ~deadline:((fun () -> !current), deadline) path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      ignore (ok_schema "migrate" (Schema.migrate c));
      ok_connection "issue"
        (Single_use.issue_challenge c ~challenge_hash:reentry_hash ~binding:"fixture"
           ~issued_at:(before_expiry - 60) ~expires_at:expiry);
      let module Store =
        (val Adapters.Challenges.storage c ~now:(fun () ->
          current := deadline;
          before_expiry)) in
      Alcotest.(check bool) "expired budget after sample denies" true
        (Store.consume_challenge reentry_hash = Seuil.Not_consumed);
      let verifier = ok_connection "open verifier" (Connection.open_ path) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close verifier)) (fun () ->
        Alcotest.(check bool) "challenge was not consumed" true
          (ok_connection "read row"
             (Connection.select verifier
                "SELECT consumed_at FROM challenges WHERE challenge_hash = ?1"
                [ Connection.Blob reentry_hash ]) = [ [ None ] ]))))

let () = Alcotest.run "Seuil challenge clock drift" [
  "expiry boundary", [
    Alcotest.test_case "sample after begin refuses expired challenge" `Quick
      old_time_consumes_after_clock_advance;
    Alcotest.test_case "clock and observer cannot extend expired row" `Quick
      callbacks_cannot_change_an_expired_row;
    Alcotest.test_case "clock failure rolls back" `Quick
      clock_failure_rolls_back_and_connection_recovers;
    Alcotest.test_case "observer failure rolls back" `Quick
      observer_failure_rolls_back_and_connection_recovers;
    Alcotest.test_case "deadline after sample refuses" `Quick
      deadline_after_sample_refuses_without_consuming;
  ];
]
