module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Prelogin = Seuil_id_store.Prelogin

let ok_connection what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Connection.error_message error)

let ok_schema what = function
  | Ok value -> value
  | Error refusal -> Alcotest.failf "%s: %s" what (Schema.refusal_message refusal)

let with_database f =
  let path = Filename.temp_file "seuil-prelogin-refusal-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter
        (fun suffix ->
          let file = path ^ suffix in
          if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
      let c = ok_connection "open" (Connection.open_ path) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
        ignore (ok_schema "migrate" (Schema.migrate c));
        f c path))

let handle index = String.make 32 (Char.chr (index + 40))
let csrf = String.make 32 'z'
let create c index now = Prelogin.create c ~now ~handle:(handle index) ~csrf
let seed_digest index =
  String.make 30 'h' ^ String.make 1 (Char.chr (index / 256))
  ^ String.make 1 (Char.chr (index mod 256))

let seed c index ~created ~expires =
  let digest = seed_digest index in
  match Connection.run c
      "INSERT INTO prelogin_contexts (handle_hash,csrf_hash,created_at,expires_at) VALUES (?1,?2,?3,?4)"
      [ Connection.Blob digest; Connection.Blob (String.make 32 'c');
        Connection.Int created; Connection.Int expires ] with
  | Ok 1 -> ()
  | Ok changed -> Alcotest.failf "seed changed %d rows" changed
  | Error error -> Alcotest.failf "seed: %s" (Connection.error_message error)

let count c =
  match ok_connection "count" (Connection.select c
      "SELECT count(*) FROM prelogin_contexts" []) with
  | [ [ Some raw ] ] ->
    (match int_of_string_opt raw with
     | Some n -> n
     | None -> Alcotest.fail "invalid count")
  | _ -> Alcotest.fail "invalid count shape"

let has_seed c index =
  match ok_connection "seed lookup" (Connection.select c
      "SELECT count(*) FROM prelogin_contexts WHERE handle_hash=?1"
      [Connection.Blob (seed_digest index)]) with
  | [ [ Some "1" ] ] -> true
  | [ [ Some "0" ] ] -> false
  | _ -> Alcotest.fail "invalid seed lookup"

let observed c f =
  let seen = ref [] in
  ignore (ok_connection "observe" (Connection.observe c (fun sql ->
    seen := sql :: !seen)));
  let outcome = f () in
  ignore (ok_connection "clear observer" (Connection.observe c ignore));
  (outcome, List.rev !seen)

let reads_only statements =
  statements <> []
  && List.for_all (String.starts_with ~prefix:"SELECT ") statements

let rate_refusal_is_read_only () =
  with_database (fun c _ ->
    for index = 0 to 19 do
      Alcotest.(check bool) "admitted context" true
        (create c index 1_000 = Ok ())
    done;
    seed c 230 ~created:900 ~expires:901;
    let outcome, statements = observed c (fun () -> create c 20 1_000) in
    Alcotest.(check bool) "rate refusal" true
      (outcome = Error Prelogin.Rate_limited);
    Alcotest.(check bool) "only reads on rate refusal" true
      (reads_only statements);
    Alcotest.(check bool) "expired row retained" true (has_seed c 230);
    Alcotest.(check int) "no row changed" 21 (count c))

let capacity_refusal_is_read_only () =
  with_database (fun c _ ->
    for index = 0 to 255 do seed c index ~created:900 ~expires:1_100 done;
    seed c 256 ~created:800 ~expires:801;
    let outcome, statements = observed c (fun () -> create c 0 1_000) in
    Alcotest.(check bool) "capacity refusal" true
      (outcome = Error Prelogin.Capacity_exhausted);
    Alcotest.(check bool) "only reads on capacity refusal" true
      (reads_only statements);
    Alcotest.(check bool) "expired row retained" true (has_seed c 256);
    Alcotest.(check int) "no row changed" 257 (count c))

let clock_refusal_is_read_only () =
  with_database (fun c _ ->
    seed c 230 ~created:1_001 ~expires:1_301;
    let outcome, statements = observed c (fun () -> create c 0 1_000) in
    Alcotest.(check bool) "clock refusal" true
      (outcome = Error Prelogin.Clock_rewound);
    Alcotest.(check bool) "only reads on clock refusal" true
      (reads_only statements))

let accepted_path_cleans_expired_rows () =
  with_database (fun c _ ->
    seed c 230 ~created:900 ~expires:901;
    Alcotest.(check bool) "accepted" true (create c 0 1_000 = Ok ());
    Alcotest.(check bool) "expired row removed" false (has_seed c 230);
    Alcotest.(check int) "one live row" 1 (count c))

let race_refusal_rolls_back_without_cleanup () =
  with_database (fun c path ->
    for index = 0 to 18 do
      Alcotest.(check bool) "admitted context" true
        (create c index 1_000 = Ok ())
    done;
    let other = ok_connection "second connection" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close other)) (fun () ->
      let seen = ref [] and selects = ref 0 and injected = ref false in
      ignore (ok_connection "observe" (Connection.observe c (fun sql ->
        seen := sql :: !seen;
        if String.starts_with ~prefix:"SELECT " sql then (
          incr selects;
          if !selects = 2 then (
            injected := true;
            if create other 19 1_000 <> Ok () then
              Alcotest.fail "competing insertion refused";
            seed other 230 ~created:900 ~expires:901)))));
      let outcome = create c 20 1_000 in
      ignore (ok_connection "clear observer" (Connection.observe c ignore));
      Alcotest.(check bool) "race injected" true !injected;
      Alcotest.(check bool) "atomic rate recheck refused" true
        (outcome = Error Prelogin.Rate_limited);
      Alcotest.(check bool) "race reached writer" true
        (List.mem "BEGIN IMMEDIATE" !seen);
      Alcotest.(check bool) "no cleanup or insert on race refusal" true
        (not (List.exists (fun sql ->
          String.starts_with ~prefix:"DELETE " sql
          || String.starts_with ~prefix:"INSERT " sql) !seen));
      Alcotest.(check bool) "expired row retained" true (has_seed c 230);
      Alcotest.(check int) "only competitor inserted" 21 (count c)))

let () = Alcotest.run "prelogin refusal" [
  "quota refusal", [
    Alcotest.test_case "rate refusal uses reads only" `Quick rate_refusal_is_read_only;
    Alcotest.test_case "capacity refusal uses reads only" `Quick capacity_refusal_is_read_only;
    Alcotest.test_case "clock refusal uses reads only" `Quick clock_refusal_is_read_only;
    Alcotest.test_case "accepted path cleans expired rows" `Quick accepted_path_cleans_expired_rows;
    Alcotest.test_case "racing refusal rolls back" `Quick race_refusal_rolls_back_without_cleanup;
  ];
]
