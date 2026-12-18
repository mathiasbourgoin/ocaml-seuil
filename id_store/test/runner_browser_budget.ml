module Db = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Runner = Seuil_id_store.Runner_issuance

let ok label = function
  | Ok value -> value
  | Error _ -> Alcotest.fail (label ^ " failed")

let with_database run =
  let path = Filename.temp_file "runner-browser-budget-" ".sqlite3" in
  Sys.remove path;
  Fun.protect ~finally:(fun () ->
    List.iter (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [""; "-wal"; "-shm"]) (fun () ->
    let c = ok "open" (Db.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Db.close c)) (fun () -> run c))

let schema_has_browser_session_column () = with_database (fun c ->
  ignore (ok "migrate" (Schema.migrate c));
  ignore (ok "browser session audit column" (Db.select c
    "SELECT browser_session_hash FROM runner_issuance_audit LIMIT 1" [])))

let rolling_session_limit () = with_database (fun c ->
  ignore (ok "audit fixture" (Db.exec c
    "CREATE TABLE runner_issuance_audit (browser_session_hash BLOB, observed_at INTEGER)"));
  let first = String.make 32 'a' and second = String.make 32 'b' in
  let observed = 0 in
  let check label session time expected =
    Alcotest.(check bool) label expected
      (match Runner.browser_budget c ~session_hash:session ~observed:time with
      | Ok () -> true | Error _ -> false) in
  check "empty session" first observed true;
  for _ = 1 to 59 do
    ignore (ok "insert audit" (Db.run c
      "INSERT INTO runner_issuance_audit (browser_session_hash, observed_at) VALUES (?1, ?2)"
      [Db.Blob first; Db.Int observed]))
  done;
  check "59 recent credentials" first observed true;
  ignore (ok "sixtieth audit" (Db.run c
    "INSERT INTO runner_issuance_audit (browser_session_hash, observed_at) VALUES (?1, ?2)"
    [Db.Blob first; Db.Int observed]));
  check "60 recent credentials refused" first observed false;
  check "another session unaffected" second observed true;
  check "window expires" first (observed + 60_000_000) true)

let () = Alcotest.run "runner browser issuance budget" [
  "database", [
    Alcotest.test_case "migration column" `Quick schema_has_browser_session_column;
    Alcotest.test_case "per session rolling limit" `Quick rolling_session_limit;
  ]
]
