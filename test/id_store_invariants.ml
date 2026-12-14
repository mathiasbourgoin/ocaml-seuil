module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Single_use = Seuil_id_store.Single_use
module Refresh = Seuil_id_store.Refresh

let ok_connection what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Connection.error_message error)

let ok_schema what = function
  | Ok value -> value
  | Error refusal -> Alcotest.failf "%s: %s" what (Schema.refusal_message refusal)

let with_database f =
  let path = Filename.temp_file "seuil-id-test-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter
        (fun suffix ->
          let file = path ^ suffix in
          if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () -> f path)

let with_migrated f =
  with_database (fun path ->
    let c = ok_connection "open" (Connection.open_ path) in
    Fun.protect
      ~finally:(fun () -> ignore (Connection.close c))
      (fun () ->
        ignore (ok_schema "migrate" (Schema.migrate c));
        f path c))

let test_connection_policy () =
  with_migrated (fun path c ->
    let expected =
      [ "journal_mode", "wal"; "synchronous", "2";
        "busy_timeout", "5000"; "foreign_keys", "1";
        "secure_delete", "1" ]
    in
    Alcotest.(check (list (pair string string))) "all configured pragmas"
      expected
      (List.map (fun (p : Connection.pragma) -> p.name, p.expected)
         Connection.pragmas);
    List.iter
      (fun (name, value) ->
        Alcotest.(check string) name value
          (ok_connection name (Connection.read_pragma c name)))
      expected;
    let second = ok_connection "second connection" (Connection.open_ path) in
    Fun.protect
      ~finally:(fun () -> ignore (Connection.close second))
      (fun () ->
        List.iter
          (fun (name, value) ->
            Alcotest.(check string) ("second connection: " ^ name) value
              (ok_connection name (Connection.read_pragma second name)))
          expected))

let test_service_start_requires_migration () =
  with_database (fun path ->
    Alcotest.(check bool) "missing database" false (Sys.file_exists path);
    (match Schema.open_for_service path with
     | Error (Schema.Absent _) -> ()
     | _ -> Alcotest.fail "unmigrated service start was not refused");
    Alcotest.(check bool) "start created no database" false
      (Sys.file_exists path);
    let c = ok_connection "open for migration" (Connection.open_ path) in
    ignore (ok_schema "migrate" (Schema.migrate c));
    ok_connection "close" (Connection.close c);
    let ready = ok_schema "service start" (Schema.open_for_service path) in
    ok_connection "close service" (Connection.close ready))

let test_version_mismatch_is_read_only () =
  List.iter
    (fun (version, expect) ->
      with_migrated (fun path c ->
        ok_connection "set fixture version"
          (Connection.exec c
             (Printf.sprintf "UPDATE schema_version SET version = %d" version));
        ok_connection "close fixture" (Connection.close c);
        let before = Digest.file path in
        (match Schema.open_for_service path with
         | Error (Schema.Older _) when expect = `Older -> ()
         | Error (Schema.Newer _) when expect = `Newer -> ()
         | _ -> Alcotest.fail "version mismatch was not refused");
        Alcotest.(check string) "refused start did not rewrite the database"
          before (Digest.file path)))
    [ Schema.current_version - 1, `Older;
      Schema.current_version + 1, `Newer ]

let now = 1_800_000_000

let prepare_client c =
  ok_connection "register client"
    (Single_use.add_client c ~client_id:"client" ~redirect_uris:"https://example.test/cb"
       ~secret_hash:None);
  ok_connection "open refresh family"
    (Single_use.open_refresh_family c ~family_id:"family" ~client_id:"client"
       ~subject:"subject" ~scope:"openid" ~created_at:now)

let issue ?(generation = 0) c row hash expiry =
  match row with
  | Single_use.Authorization_code ->
    ok_connection "issue authorization code"
      (Single_use.issue_authorization_code c ~code_hash:hash ~client_id:"client"
         ~subject:"subject" ~redirect_uri:"https://example.test/cb"
         ~code_challenge:"challenge" ~scope:"openid" ~expires_at:expiry)
  | Single_use.Challenge ->
    ok_connection "issue challenge"
      (Single_use.issue_challenge c ~challenge_hash:hash ~binding:"binding"
         ~issued_at:now ~expires_at:expiry)
  | Single_use.Refresh_token ->
    ok_connection "issue refresh token"
      (Single_use.issue_refresh_token c ~token_hash:hash ~family_id:"family"
         ~generation ~expires_at:expiry)

let single_use_outcome =
  Alcotest.testable
    (fun ppf -> function
      | Single_use.Consumed -> Format.pp_print_string ppf "consumed"
      | Single_use.Already_consumed -> Format.pp_print_string ppf "already consumed"
      | Single_use.Revoked -> Format.pp_print_string ppf "revoked"
      | Single_use.Expired -> Format.pp_print_string ppf "expired"
      | Single_use.Unknown -> Format.pp_print_string ppf "unknown")
    ( = )

let test_single_use_rows () =
  with_migrated (fun _ c ->
    prepare_client c;
    List.iteri
      (fun i row ->
        let live = String.make 32 (Char.chr (65 + i)) in
        let expired = String.make 32 (Char.chr (68 + i)) in
        issue c row live (now + 1);
        issue ~generation:1 c row expired now;
        Alcotest.check single_use_outcome "first use" Single_use.Consumed
          (ok_connection "consume live" (Single_use.consume c row ~hash:live ~now));
        Alcotest.check single_use_outcome "replay" Single_use.Already_consumed
          (ok_connection "consume again" (Single_use.consume c row ~hash:live ~now));
        Alcotest.check single_use_outcome "expiry boundary" Single_use.Expired
          (ok_connection "consume expired" (Single_use.consume c row ~hash:expired ~now));
        Alcotest.check single_use_outcome "unknown hash" Single_use.Unknown
          (ok_connection "consume unknown"
             (Single_use.consume c row ~hash:(String.make 32 'z') ~now)))
      Single_use.rows)

let test_refresh_reuse_revokes_family () =
  with_migrated (fun _ c ->
    prepare_client c;
    let first = String.make 32 'a' and second = String.make 32 'b' in
    issue c Single_use.Refresh_token first (now + 60);
    Alcotest.(check bool) "first rotation succeeds" true
      (ok_connection "rotate"
         (Refresh.rotate c ~token_hash:first ~next_hash:second ~now
            ~expires_at:(now + 120)) = Refresh.Rotated);
    Alcotest.(check bool) "reuse is detected" true
      (ok_connection "replay rotation"
         (Refresh.rotate c ~token_hash:first ~next_hash:(String.make 32 'c')
            ~now ~expires_at:(now + 120)) = Refresh.Reuse_detected);
    Alcotest.(check (option bool)) "family revoked" (Some true)
      (ok_connection "read family" (Refresh.family_revoked c ~family_id:"family"));
    Alcotest.(check bool) "successor cannot rotate" true
      (ok_connection "rotate revoked family"
         (Refresh.rotate c ~token_hash:second ~next_hash:(String.make 32 'd')
            ~now ~expires_at:(now + 120)) = Refresh.Family_revoked))

let test_foreign_domain_cannot_use_connection () =
  with_migrated (fun _ c ->
    let result = Domain.join (Domain.spawn (fun () -> Connection.query c "SELECT 1")) in
    Alcotest.(check bool) "foreign domain refused" true
      (result = Error Connection.Foreign_domain))

let () =
  Alcotest.run "id store invariants"
    [
      "connection", [
        Alcotest.test_case "fixed pragmas on each connection" `Quick test_connection_policy;
        Alcotest.test_case "start requires migration" `Quick test_service_start_requires_migration;
        Alcotest.test_case "version mismatch is read only" `Quick test_version_mismatch_is_read_only;
        Alcotest.test_case "domain ownership" `Quick test_foreign_domain_cannot_use_connection;
      ];
      "single use", [
        Alcotest.test_case "consume, replay, expiry, unknown" `Quick test_single_use_rows;
        Alcotest.test_case "refresh reuse revokes family" `Quick test_refresh_reuse_revokes_family;
      ];
    ]
