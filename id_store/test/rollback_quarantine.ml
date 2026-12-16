module Connection = Seuil_id_store.Connection

let ok label = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" label (Connection.error_message error)

let with_database ?deadline f =
  let path = Filename.temp_file "seuil-rollback-quarantine-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter (fun suffix ->
        let file = path ^ suffix in
        if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
      let c = ok "open writer" (Connection.open_ ?deadline path) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () -> f c path))

let prepare_failed_commit c =
    let foreign_keys = ok "foreign key setting"
      (Connection.select c "PRAGMA foreign_keys" []) in
    Alcotest.(check (list (list (option string)))) "foreign keys enabled"
      [ [ Some "1" ] ] foreign_keys;
    ignore (ok "create parent"
      (Connection.exec c "CREATE TABLE parent (id INTEGER PRIMARY KEY)"));
    ignore (ok "create child"
      (Connection.exec c "CREATE TABLE child (parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"));
    let result = Connection.immediate c (fun () ->
      match Connection.exec c "INSERT INTO child(parent_id) VALUES (9)" with
      | Ok () -> Ok ()
      | Error error -> Alcotest.fail (Connection.error_message error)) in
    Alcotest.(check bool) "deferred COMMIT failed" true
      (match result with Error _ -> true | _ -> false)

let second_writer_progresses path =
  let reader = ok "open after quarantine"
    (Connection.open_ ~busy_timeout_ms:0 path) in
  Fun.protect ~finally:(fun () -> ignore (Connection.close reader)) (fun () ->
    ignore (ok "second writer proceeds"
      (Connection.exec reader "INSERT INTO parent(id) VALUES (9)"));
    let rows = ok "rolled back child count"
      (Connection.select reader "SELECT count(*) FROM child" []) in
    Alcotest.(check (list (list (option string))))
      "no uncommitted child escaped" [ [ Some "0" ] ] rows)

let failed_rollback_closes_writer () =
  with_database (fun c path ->
    prepare_failed_commit c;
    Alcotest.(check bool) "owner handle closed after rollback failure" true
      (match Connection.select c "SELECT 1" [] with
       | Error Connection.Closed -> true | _ -> false);
    second_writer_progresses path)

let failed_close_keeps_handle_quarantined () =
  with_database (fun c path ->
    prepare_failed_commit c;
    Alcotest.(check bool) "unsafe handle is quarantined after failed close"
      true (match Connection.select c "SELECT 1" [] with
        | Error (Connection.Sqlite reason) ->
          reason = "the connection is quarantined after failed rollback"
        | _ -> false);
    ignore (ok "retry close" (Connection.close c));
    Alcotest.(check bool) "closed after retry" true
      (match Connection.select c "SELECT 1" [] with
       | Error Connection.Closed -> true | _ -> false);
    second_writer_progresses path)

let auto_rollback_leaves_reusable_writer () =
  with_database (fun c path ->
    prepare_failed_commit c;
    Alcotest.(check bool) "safe handle remains usable" true
      (match Connection.select c "SELECT 1" [] with Ok _ -> true | Error _ -> false);
    second_writer_progresses path)

let false_success_closes_writer () =
  with_database (fun c path ->
    prepare_failed_commit c;
    Alcotest.(check bool) "false rollback success cannot retain a writer"
      true (match Connection.select c "SELECT 1" [] with
        | Error Connection.Closed -> true | _ -> false);
    second_writer_progresses path)

let uncertain_probe_closes_writer () =
  with_database (fun c path ->
    prepare_failed_commit c;
    Alcotest.(check bool) "unverified rollback cannot retain a writer"
      true (match Connection.select c "SELECT 1" [] with
        | Error Connection.Closed -> true | _ -> false);
    second_writer_progresses path)

let failed_probe_cleanup_closes_writer () =
  with_database (fun c path ->
    prepare_failed_commit c;
    Alcotest.(check bool) "probe cleanup failure cannot retain a writer"
      true (match Connection.select c "SELECT 1" [] with
        | Error Connection.Closed -> true | _ -> false);
    second_writer_progresses path)

let ordinary_primary_after_rollback_is_typed () =
  let armed = ref false in
  let clock () =
    if !armed then (
      prerr_endline "SEUIL_CLOCK_PRIMARY_TRIGGERED";
      failwith "injected budget clock")
    else Mtime_clock.now () in
  let limit = Option.get
    (Mtime.add_span (clock ()) (Mtime.Span.of_uint64_ns 60_000_000_000L)) in
  with_database ~deadline:(clock, limit) (fun c path ->
    ignore (ok "create parent"
      (Connection.exec c "CREATE TABLE parent (id INTEGER PRIMARY KEY)"));
    ignore (ok "create child"
      (Connection.exec c "CREATE TABLE child (parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"));
    let outcome =
      try Some (Connection.immediate c (fun () ->
        armed := true;
        ignore (Connection.exec c "SELECT 1");
        Ok ()))
      with _ -> None in
    Alcotest.(check bool) "ordinary primary remains typed" true
      (match outcome with Some (Error (Connection.Sqlite _)) -> true | _ -> false);
    Alcotest.(check bool) "ordinary primary closes writer" true
      (match Connection.select c "SELECT 1" [] with
      | Error Connection.Closed -> true | _ -> false);
    second_writer_progresses path)

let close_interrupt_propagates () =
  let previous = Sys.signal Sys.sigusr1
    (Sys.Signal_handle (fun _ -> raise Sys.Break)) in
  Fun.protect
    ~finally:(fun () -> ignore (Sys.signal Sys.sigusr1 previous))
    (fun () -> with_database (fun c path ->
      ignore (ok "create parent"
        (Connection.exec c "CREATE TABLE parent (id INTEGER PRIMARY KEY)"));
      ignore (ok "create child"
        (Connection.exec c "CREATE TABLE child (parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"));
      let outcome =
        try Some (Connection.immediate c (fun () ->
          match Connection.exec c "INSERT INTO child(parent_id) VALUES (9)" with
          | Ok () -> Ok ()
          | Error error -> Alcotest.fail (Connection.error_message error)))
        with Sys.Break -> None in
      Alcotest.(check bool) "close interrupt propagates" true
        (outcome = None);
      Alcotest.(check bool) "interrupted close leaves handle unusable" true
        (match Connection.select c "SELECT 1" [] with
        | Error Connection.Closed -> true
        | Error (Connection.Sqlite reason) ->
            reason = "the connection is quarantined after failed rollback"
        | _ -> false);
      second_writer_progresses path))

let () = Alcotest.run "Seuil rollback quarantine" [
  "rollback failure", [
    Alcotest.test_case "failed rollback closes writer" `Quick
      failed_rollback_closes_writer;
    Alcotest.test_case "failed close leaves a quarantined handle" `Quick
      failed_close_keeps_handle_quarantined;
    Alcotest.test_case "SQLite already rolled back before reporting failure" `Quick
      auto_rollback_leaves_reusable_writer;
    Alcotest.test_case "false rollback success retains transaction" `Quick
      false_success_closes_writer;
    Alcotest.test_case "transaction-end probe is inconclusive" `Quick
      uncertain_probe_closes_writer;
    Alcotest.test_case "probe cleanup rollback fails" `Quick
      failed_probe_cleanup_closes_writer;
    Alcotest.test_case "ordinary deadline exception during rollback" `Quick
      ordinary_primary_after_rollback_is_typed;
    Alcotest.test_case "close interrupt propagates" `Quick
      close_interrupt_propagates;
  ];
]
