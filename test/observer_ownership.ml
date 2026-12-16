(* Callback registration and connection ownership checks. *)
module Connection = Seuil_id_store.Connection

let ok what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Connection.error_message error)

let with_connection f =
  let path = Filename.temp_file "seuil-observer-owner-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () -> List.iter (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
      let c = ok "open" (Connection.open_ path) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () -> f c))

let foreign_thread_cannot_install_observer () =
  with_connection (fun c ->
    let installed = ref None in
    let invoked = ref false in
    let worker = Thread.create (fun () ->
      installed := Some (Connection.observe c (fun _ -> invoked := true))) () in
    Thread.join worker;
    Alcotest.(check bool) "foreign setter rejected" true
      (match !installed with Some (Error Connection.Foreign_thread) -> true | _ -> false);
    ignore (ok "owner query" (Connection.query c "SELECT 1"));
    Alcotest.(check bool) "foreign observer never invoked" false !invoked)

let reentrant_observer_cannot_replace_itself () =
  with_connection (fun c ->
    let replaced = ref None in
    let inner_invoked = ref false in
    ignore (ok "install" (Connection.observe c (fun _ ->
      replaced := Some (Connection.observe c (fun _ -> inner_invoked := true)))));
    ignore (ok "first query" (Connection.query c "SELECT 1"));
    Alcotest.(check bool) "reentrant setter rejected" true
      (match !replaced with Some (Error Connection.Reentrant) -> true | _ -> false);
    ignore (ok "second query" (Connection.query c "SELECT 2"));
    Alcotest.(check bool) "reentrant replacement never invoked" false !inner_invoked)

let startup_handle_transfer_clears_busy_state () =
  let path = Filename.temp_file "seuil-startup-transfer-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () -> List.iter (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
      let clock = Mtime_clock.now in
      let deadline = Option.get
        (Mtime.add_span (clock ()) (Mtime.Span.of_uint64_ns 60_000_000_000L)) in
      let original = ok "bounded open" (Connection.open_ ~deadline:(clock, deadline) path) in
      let service = ok "transfer" (Connection.release_startup_deadline original) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close service)) (fun () ->
        Alcotest.(check bool) "original invalidated" true
          (match Connection.query original "SELECT 1" with Error Connection.Closed -> true | _ -> false);
        Alcotest.(check bool) "service remains usable" true
          (match Connection.query service "SELECT 1" with Ok _ -> true | _ -> false)))

let () = Alcotest.run "Seuil observer ownership" [
  "connection", [
    Alcotest.test_case "foreign thread cannot install callback" `Quick
      foreign_thread_cannot_install_observer;
    Alcotest.test_case "observer cannot replace itself" `Quick
      reentrant_observer_cannot_replace_itself;
    Alcotest.test_case "startup transfer clears busy state" `Quick
      startup_handle_transfer_clears_busy_state;
  ];
]
