(* [connection.ml] is copied by Dune into this test-only executable so its
   private latched-primary state can be reached without a runtime test hook. *)

let with_database f =
  let path = Filename.temp_file "seuil-rollback-priority-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter (fun suffix ->
        let file = path ^ suffix in
        if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
      let c = match Connection.open_ path with
        | Ok c -> c
        | Error e -> Alcotest.fail (Connection.error_message e) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close c))
        (fun () -> f c))

let latch_clock_error c =
  c.Connection.clock_primary := Some {
    Connection.exception_ = Failure "captured clock error";
    backtrace = Printexc.get_callstack 1;
  }

let fatal_wins_over_captured_primary () =
  with_database (fun c ->
    latch_clock_error c;
    let outcome =
      try ignore (Connection.with_handle c (fun _ -> raise Sys.Break)); `Returned
      with Sys.Break -> `Fatal | Failure _ -> `Primary in
    Alcotest.(check bool) "fatal wins over captured clock primary" true
      (outcome = `Fatal))

let out_of_memory_wins_over_captured_primary () =
  with_database (fun c ->
    latch_clock_error c;
    let outcome =
      try ignore (Connection.with_handle c (fun _ -> raise Out_of_memory)); `Returned
      with Out_of_memory -> `Fatal | Failure _ -> `Primary in
    Alcotest.(check bool) "out of memory wins over captured clock primary" true
      (outcome = `Fatal))

let captured_primary_still_wins_over_ordinary_result () =
  with_database (fun c ->
    latch_clock_error c;
    let outcome =
      try ignore (Connection.with_handle c (fun _ -> Ok ())); `Returned
      with Failure _ -> `Primary | _ -> `Other in
    Alcotest.(check bool) "ordinary result retains captured primary" true
      (outcome = `Primary))

let () = Alcotest.run "Seuil rollback exception priority" [
  "priority", [
    Alcotest.test_case "fatal beats latched ordinary clock" `Quick
      fatal_wins_over_captured_primary;
    Alcotest.test_case "ordinary result retains latched clock" `Quick
      captured_primary_still_wins_over_ordinary_result;
    Alcotest.test_case "out of memory beats latched ordinary clock" `Quick
      out_of_memory_wins_over_captured_primary;
  ];
]
