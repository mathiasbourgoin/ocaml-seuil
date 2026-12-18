module Db = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema

let ok label = function
  | Ok value -> value
  | Error _ -> Alcotest.fail (label ^ " refused")

let wall = ref 1_000.
let mono = ref 1_000_000_000_000L
let mono_source = ref (fun () -> !mono)
let entropy_counter = ref 0
let entropy length =
  incr entropy_counter;
  Ok (String.init length (fun i -> Char.chr ((!entropy_counter + i) land 255)))
let session_counter = ref 0
let session () =
  incr session_counter;
  Ok (String.make 64 (Char.chr (97 + (!session_counter mod 26))))

module Dependencies = struct
  let now () = !wall
  let mono_ns () = (!mono_source) ()
  let fresh_bytes = entropy
  let fresh_session = session
  let audit _ = ()
end

module Login = Seuil_id_store.Local_login.Make (Dependencies)

let sha256 value = Digestif.SHA256.(to_raw_string (digest_string value))
let b64 value = Base64.encode_string ~pad:false
    ~alphabet:Base64.uri_safe_alphabet value
let rng = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let der_integer raw =
  let rec leading index =
    if index < String.length raw - 1 && raw.[index] = '\000' then
      leading (index + 1) else index in
  let body = String.sub raw (leading 0) (String.length raw - leading 0) in
  let body = if Char.code body.[0] >= 128 then "\000" ^ body else body in
  "\002" ^ String.make 1 (Char.chr (String.length body)) ^ body

let der (r, s) =
  let fields = der_integer r ^ der_integer s in
  "\048" ^ String.make 1 (Char.chr (String.length fields)) ^ fields

let assertion ~key ~challenge ~count =
  let client_data_json =
    {|{"type":"webauthn.get","challenge":"|} ^ b64 challenge ^
    {|","origin":"https://id.example"}|} in
  let counter = Bytes.create 4 in
  Bytes.set_int32_be counter 0 (Int32.of_int count);
  let authenticator_data =
    sha256 "id.example" ^ "\005" ^ Bytes.to_string counter in
  let signature = der (Mirage_crypto_ec.P256.Dsa.sign
      ~mask:(`Yes_with rng) ~key
      (sha256 (authenticator_data ^ sha256 client_data_json))) in
  Seuil.{ client_data_json; authenticator_data; signature }

let with_database run =
  let path = Filename.temp_file "sealed-login-" ".sqlite3" in
  Sys.remove path;
  Fun.protect ~finally:(fun () ->
    List.iter (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
      [ ""; "-wal"; "-shm" ]) (fun () ->
    let c = ok "open fixture database" (Db.open_ path) in
    let key, public = Mirage_crypto_ec.P256.Dsa.generate ~g:rng () in
    Fun.protect ~finally:(fun () -> ignore (Db.close c)) (fun () ->
      ignore (ok "migrate" (Schema.migrate c));
      ignore (ok "insert credential" (Db.run c
        "INSERT INTO credentials (credential_id, subject, method, public_key, sign_count, active) \
         VALUES (?1, ?2, 'passkey', ?3, 0, 1)"
        [ Db.Blob "credential-1"; Db.Text "subject-1";
          Db.Blob (Mirage_crypto_ec.P256.Dsa.pub_to_octets public) ])));
    run path key)

let count path table =
  let c = ok "open count" (Db.open_ path) in
  Fun.protect ~finally:(fun () -> ignore (Db.close c)) (fun () ->
    match Db.select c ("SELECT count(*) FROM " ^ table) [] with
    | Ok [ [ Some value ] ] -> int_of_string value
    | _ -> Alcotest.fail ("count " ^ table))

let check_empty path =
  List.iter (fun table ->
    Alcotest.(check int) (table ^ " empty") 0 (count path table))
    [ "webauthn_challenges";
      "consumed_prelogin_scopes" ]

let browser_flow () = with_database (fun path key ->
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () -> ignore (Login.close login)) (fun () ->
    let context, csrf = ok "context" (Login.create_browser_context login
        ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
    let first = ok "first begin" (Login.begin_browser_context login
        ~context ~csrf) in
    let second = ok "second begin" (Login.begin_browser_context login
        ~context ~csrf) in
    Alcotest.(check bool) "distinct challenges" true (first <> second);
    check_empty path;
    let a = assertion ~key ~challenge:second ~count:1 in
    ignore (ok "finish" (Login.finish_browser_context login
        ~context ~csrf ~credential_id:"credential-1" ~assertion:a
        ~fresh_csrf:(fun () -> Ok (String.make 64 'z'))));
    Alcotest.(check int) "one consumed scope" 1
      (count path "consumed_prelogin_scopes");
    let replay = assertion ~key ~challenge:first ~count:2 in
    Alcotest.(check bool) "second challenge cannot complete" true
      (match Login.finish_browser_context login ~context ~csrf
         ~credential_id:"credential-1" ~assertion:replay
         ~fresh_csrf:(fun () -> Ok (String.make 64 'y')) with
      | Error Login.Finish_error.Context_refused -> true | _ -> false);
    Alcotest.(check int) "replay added no session" 1
      (count path "sessions");
    Alcotest.(check bool) "consumed context cannot begin" true
      (match Login.begin_browser_context login ~context ~csrf with
      | Error Login.Begin_error.Context_refused -> true | _ -> false)))

let restart_and_standalone () = with_database (fun path key ->
  let start () = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  let login = start () in
  let context, csrf = ok "context" (Login.create_browser_context login
      ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
  ignore (ok "close" (Login.close login));
  let restarted = start () in
  Fun.protect ~finally:(fun () -> ignore (Login.close restarted)) (fun () ->
    Alcotest.(check bool) "restart refuses context" true
      (match Login.begin_browser_context restarted ~context ~csrf with
      | Error Login.Begin_error.Context_refused -> true | _ -> false);
    let challenge = ok "standalone begin" (Login.begin_assertion restarted) in
    check_empty path;
    let signed = assertion ~key ~challenge ~count:1 in
    ignore (ok "standalone finish" (Login.finish_assertion restarted
        ~credential_id:"credential-1" ~assertion:signed));
    Alcotest.(check bool) "standalone replay refused" true
      (match Login.finish_assertion restarted ~credential_id:"credential-1"
         ~assertion:signed with Error _ -> true | Ok _ -> false)))

let flooding_and_valid_recovery () = with_database (fun path key ->
  let attacker, _ = Mirage_crypto_ec.P256.Dsa.generate ~g:rng () in
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () -> ignore (Login.close login)) (fun () ->
    for _ = 1 to 100 do
      let context, csrf = ok "flood context" (Login.create_browser_context
          login ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
      ignore (ok "flood begin" (Login.begin_browser_context login
          ~context ~csrf))
    done;
    check_empty path;
    let challenge = ok "standalone begin" (Login.begin_assertion login) in
    let forged = assertion ~key:attacker ~challenge ~count:1 in
    for _ = 1 to 100 do
      Alcotest.(check bool) "unknown credential refuses" true
        (match Login.finish_assertion login ~credential_id:"unknown"
           ~assertion:forged with
        | Error Login.Finish_error.Credential_refused -> true | _ -> false)
    done;
    for _ = 1 to 7 do
      Alcotest.(check bool) "known forged signature refuses" true
        (match Login.finish_assertion login ~credential_id:"credential-1"
           ~assertion:forged with
        | Error (Login.Finish_error.Assertion_refused
                   Seuil.Signature_mismatch) -> true | _ -> false)
    done;
    let genuine = assertion ~key ~challenge ~count:1 in
    check_empty path;
    ignore (ok "valid signature after seven failures succeeds immediately"
      (Login.finish_assertion login ~credential_id:"credential-1"
         ~assertion:genuine));
    Alcotest.(check int) "one session issued" 1 (count path "sessions")))

let invalid_tokens_never_begin_writer () = with_database (fun path key ->
  mono := 1_000_000_000_000L;
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () -> ignore (Login.close login)) (fun () ->
    let begins = ref 0 and writes = ref 0 in
    ignore (ok "observe login SQL" (Login.observe_sql login (fun sql ->
      if sql = "BEGIN IMMEDIATE" then incr begins;
      if List.exists (fun prefix -> String.starts_with ~prefix sql)
          [ "INSERT "; "UPDATE "; "DELETE "; "REPLACE " ]
      then incr writes)));
    let expired, expired_csrf = ok "expired context" (Login.create_browser_context
        login ~fresh_csrf:(fun () -> Ok (String.make 64 'e'))) in
    mono := Int64.add !mono 301_000_000_000L;
    let context, csrf = ok "current context" (Login.create_browser_context
        login ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
    let expired_challenge = ok "soon-expired challenge" (Login.begin_browser_context login
        ~context ~csrf) in
    mono := Int64.add !mono 61_000_000_000L;
    let challenge = ok "current challenge" (Login.begin_browser_context login
        ~context ~csrf) in
    let other, other_csrf = ok "other context" (Login.create_browser_context
        login ~fresh_csrf:(fun () -> Ok (String.make 64 'o'))) in
    let foreign = ok "foreign challenge" (Login.begin_browser_context login
        ~context:other ~csrf:other_csrf) in
    let forged = String.mapi (fun index char ->
      if index = 10 then (if char = 'A' then 'B' else 'A') else char) context in
    let forged_mac = String.mapi (fun index char ->
      if index = 150 then (if char = 'A' then 'B' else 'A') else char) context in
    let forged_challenge = String.mapi (fun index char ->
      if index = 100 then (if char = 'A' then 'B' else 'A') else char) challenge in
    let deny label context csrf challenge expected =
      Alcotest.(check bool) label true
        (match Login.finish_browser_context login ~context ~csrf
           ~credential_id:"credential-1"
           ~assertion:(assertion ~key ~challenge ~count:1)
           ~fresh_csrf:(fun () -> Ok (String.make 64 'z')) with
        | Error Login.Finish_error.Context_refused -> expected = `Context
        | Error (Login.Finish_error.Assertion_refused Seuil.Challenge_not_issued) ->
          expected = `Challenge
        | Error _ | Ok _ -> false);
      Alcotest.(check int) (label ^ " took no writer lock") 0 !begins;
      Alcotest.(check int) (label ^ " made no SQL write") 0 !writes in
    deny "forged context" forged csrf challenge `Context;
    deny "forged context MAC" forged_mac csrf challenge `Context;
    deny "wrong CSRF" context (String.make 64 'W') challenge `Context;
    deny "expired context" expired expired_csrf challenge `Context;
    deny "malformed challenge" context csrf "bad" `Challenge;
    deny "forged challenge MAC" context csrf forged_challenge `Challenge;
    deny "expired challenge" context csrf expired_challenge `Challenge;
    deny "foreign challenge" context csrf foreign `Challenge;
    Alcotest.(check bool) "unknown credential with malformed challenge shares refusal" true
      (match Login.finish_browser_context login ~context ~csrf
         ~credential_id:"unknown"
         ~assertion:(assertion ~key ~challenge:"bad" ~count:1)
         ~fresh_csrf:(fun () -> Ok (String.make 64 'z')) with
       | Error (Login.Finish_error.Assertion_refused Seuil.Challenge_not_issued) -> true
       | _ -> false);
    Alcotest.(check int) "unknown malformed challenge took no writer lock" 0 !begins;
    Alcotest.(check int) "unknown malformed challenge made no SQL write" 0 !writes;
    ignore (ok "valid completion" (Login.finish_browser_context login
      ~context ~csrf ~credential_id:"credential-1"
      ~assertion:(assertion ~key ~challenge ~count:1)
      ~fresh_csrf:(fun () -> Ok (String.make 64 'z'))));
    Alcotest.(check int) "valid completion took the writer lock" 1 !begins;
    Alcotest.(check bool) "valid completion wrote" true (!writes > 0);
    begins := 0; writes := 0;
    deny "consumed context" context csrf challenge `Context;
    deny "consumed context with malformed challenge" context csrf "bad" `Context;
    deny "consumed context with foreign challenge" context csrf foreign `Context))

let consumed_race_rechecked_before_credential_lookup () = with_database (fun path key ->
  mono := 1_000_000_000_000L;
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  let other = ok "second connection" (Db.open_ path) in
  Fun.protect ~finally:(fun () ->
    ignore (Db.close other); ignore (Login.close login)) (fun () ->
    let context, csrf = ok "context" (Login.create_browser_context login
        ~fresh_csrf:(fun () -> Ok (String.make 64 'C'))) in
    let challenge = ok "challenge" (Login.begin_browser_context login
        ~context ~csrf) in
    let opened = ok "open context" (Login.open_browser_context login
        ~context ~csrf) in
    let expiry = Bytes.create 8 in
    Bytes.set_int64_be expiry 0
      (Seuil_id_store.Sealed_prelogin.context_expires_ns opened);
    let inject = ref true and looked_up = ref false in
    ignore (ok "observe login SQL" (Login.observe_sql login (fun sql ->
      if sql = "BEGIN IMMEDIATE" && !inject then (
        inject := false;
        ignore (ok "racing consumption" (Db.run other
          "INSERT INTO consumed_prelogin_scopes (scope_hash,key_id,expires_mono_ns) VALUES (?1,?2,?3)"
          [ Db.Blob (Seuil_id_store.Sealed_prelogin.context_hash opened);
            Db.Blob (Seuil_id_store.Sealed_prelogin.context_key_id opened);
            Db.Blob (Bytes.unsafe_to_string expiry) ])));
      if String.starts_with ~prefix:"SELECT subject, public_key, sign_count" sql
      then looked_up := true)));
    Alcotest.(check bool) "racing consumed context refuses" true
      (match Login.finish_browser_context login ~context ~csrf
         ~credential_id:"credential-1"
         ~assertion:(assertion ~key ~challenge ~count:1)
         ~fresh_csrf:(fun () -> Ok (String.make 64 'Z')) with
       | Error Login.Finish_error.Context_refused -> true | _ -> false);
    Alcotest.(check bool) "injected after preflight" false !inject;
    Alcotest.(check bool) "credential not read after racing consumption" false !looked_up;
    Alcotest.(check int) "no session on raced context" 0 (count path "sessions")))

let consumed_scope_cleanup () = with_database (fun path key ->
  mono := 1_000_000_000_000L;
  let first_entropy_counter = !entropy_counter in
  let separate_process_refused () =
    let executable = Sys.executable_name in
    let args = [|executable; "--custody-probe"; path;
                  string_of_int (first_entropy_counter + 100)|] in
    let pid = Unix.create_process executable args Unix.stdin Unix.stdout Unix.stderr in
    match Unix.waitpid [] pid with
    | _, Unix.WEXITED 0 -> true
    | _ -> false in
  let start () = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  let login = start () in
  let complete count =
    let context, csrf = ok "context" (Login.create_browser_context login
        ~fresh_csrf:(fun () -> Ok (String.make 64 'C'))) in
    let challenge = ok "challenge" (Login.begin_browser_context login
        ~context ~csrf) in
    let completed = Login.finish_browser_context login ~context ~csrf
      ~credential_id:"credential-1"
      ~assertion:(assertion ~key ~challenge ~count)
      ~fresh_csrf:(fun () -> Ok (String.make 64 'Z')) in
    (match completed with
     | Ok _ -> ()
     | Error Login.Finish_error.Context_refused -> Alcotest.fail "finish context refused"
     | Error Login.Finish_error.Credential_refused -> Alcotest.fail "finish credential refused"
     | Error (Login.Finish_error.Assertion_refused _) -> Alcotest.fail "finish assertion refused"
     | Error Login.Finish_error.Counter_refused -> Alcotest.fail "finish counter refused"
     | Error _ -> Alcotest.fail "finish unavailable");
    context, csrf, challenge in
  let first, first_csrf, first_challenge = complete 1 in
  Alcotest.(check bool) "second live instance refused" true
    (match Login.start ~database:path ~rp_id:"id.example"
       ~origin:"https://id.example" with
     | Error Login.Start_error.Unavailable -> true
     | Ok second -> ignore (Login.close second); false
     | Error _ -> false);
  let busy_deadline = Mtime.of_uint64_ns (Int64.add !mono 60_000_000_000L) in
  Alcotest.(check bool) "timed second live instance refused" true
    (match Login.start_before ~now:(fun () -> Mtime.of_uint64_ns !mono)
       ~deadline:busy_deadline ~database:path ~rp_id:"id.example"
       ~origin:"https://id.example" with
     | Error Login.Start_error.Unavailable -> true
     | Ok second -> ignore (Login.close second); false
     | Error _ -> false);
  Alcotest.(check bool) "separate process cannot clear live scopes" true
    (separate_process_refused ());
  Alcotest.(check int) "failed second startup retained live digest" 1
    (count path "consumed_prelogin_scopes");
  let _second = complete 2 in
  Alcotest.(check int) "two live digests kept" 2
    (count path "consumed_prelogin_scopes");
  Alcotest.(check bool) "live digest still blocks replay" true
    (match Login.finish_browser_context login ~context:first ~csrf:first_csrf
       ~credential_id:"credential-1"
       ~assertion:(assertion ~key ~challenge:first_challenge ~count:3)
       ~fresh_csrf:(fun () -> Ok (String.make 64 'Z')) with
     | Error Login.Finish_error.Context_refused -> true | _ -> false);
  mono := Int64.add !mono 301_000_000_000L;
  let rejected_context, rejected_csrf = ok "rejected context"
    (Login.create_browser_context login
       ~fresh_csrf:(fun () -> Ok (String.make 64 'C'))) in
  let rejected_challenge = ok "rejected challenge"
    (Login.begin_browser_context login ~context:rejected_context
       ~csrf:rejected_csrf) in
  Alcotest.(check bool) "failed completion rolls back expiry purge" true
    (match Login.finish_browser_context login ~context:rejected_context
       ~csrf:rejected_csrf ~credential_id:"credential-1"
       ~assertion:(assertion ~key ~challenge:rejected_challenge ~count:3)
       ~fresh_csrf:(fun () -> Error ()) with
     | Error Login.Finish_error.Unavailable -> true | _ -> false);
  Alcotest.(check int) "failed completion retained expired digests" 2
    (count path "consumed_prelogin_scopes");
  let last, last_csrf, _ = complete 3 in
  Alcotest.(check int) "expired digests removed by successful login" 1
    (count path "consumed_prelogin_scopes");
  Alcotest.(check bool) "new live digest still blocks replay" true
    (match Login.begin_browser_context login ~context:last ~csrf:last_csrf with
     | Error Login.Begin_error.Context_refused -> true | _ -> false);
  let standalone_challenge = ok "standalone challenge" (Login.begin_assertion login) in
  let standalone_signed = assertion ~key ~challenge:standalone_challenge ~count:4 in
  ignore (ok "standalone completion" (Login.finish_assertion login
    ~credential_id:"credential-1" ~assertion:standalone_signed));
  ignore (ok "close" (Login.close login));
  let fresh_entropy_counter = !entropy_counter in
  entropy_counter := first_entropy_counter;
  Alcotest.(check bool) "repeated key identifier refuses startup" true
    (match Login.start ~database:path ~rp_id:"id.example"
       ~origin:"https://id.example" with
     | Error Login.Start_error.Unavailable -> true
     | Ok repeated -> ignore (Login.close repeated); false
     | Error _ -> false);
  Alcotest.(check int) "collision retained prior digests" 2
    (count path "consumed_prelogin_scopes");
  entropy_counter := fresh_entropy_counter;
  let filler = ok "open bulk fixture" (Db.open_ path) in
  Fun.protect ~finally:(fun () -> ignore (Db.close filler)) (fun () ->
    ignore (ok "insert bulk fixture" (Db.immediate filler (fun () ->
      for index = 0 to 256 do
        let hash = Bytes.make 32 '\000' in
        Bytes.set_int64_be hash 24 (Int64.of_int index);
        ignore (ok "bulk digest" (Db.run filler
          "INSERT INTO consumed_prelogin_scopes (scope_hash,key_id,expires_mono_ns) VALUES (?1,?2,?3)"
          [ Db.Blob (Bytes.unsafe_to_string hash);
            Db.Blob (String.make 16 'F');
            Db.Blob (String.make 8 '\000') ]))
      done;
      Ok ()))));
  Alcotest.(check int) "bulk digests inserted" 259
    (count path "consumed_prelogin_scopes");
  let restarted = start () in
  Alcotest.(check int) "previous instance digests removed at startup" 0
    (count path "consumed_prelogin_scopes");
  Alcotest.(check bool) "old sealed context refused after restart" true
    (match Login.begin_browser_context restarted ~context:last ~csrf:last_csrf with
     | Error Login.Begin_error.Context_refused -> true | _ -> false);
  Alcotest.(check bool) "old standalone challenge refused after restart" true
    (match Login.finish_assertion restarted ~credential_id:"credential-1"
       ~assertion:standalone_signed with Error _ -> true | Ok _ -> false);
  Alcotest.(check int) "old challenge made no session" 4 (count path "sessions");
  let context, csrf = ok "fresh context" (Login.create_browser_context restarted
      ~fresh_csrf:(fun () -> Ok (String.make 64 'C'))) in
  let challenge = ok "fresh challenge" (Login.begin_browser_context restarted
      ~context ~csrf) in
  ignore (ok "fresh completion" (Login.finish_browser_context restarted
    ~context ~csrf ~credential_id:"credential-1"
    ~assertion:(assertion ~key ~challenge ~count:5)
    ~fresh_csrf:(fun () -> Ok (String.make 64 'Z'))));
  Alcotest.(check int) "new instance recorded a digest" 1
    (count path "consumed_prelogin_scopes");
  ignore (ok "close restarted" (Login.close restarted));
  let deadline = Mtime.of_uint64_ns (Int64.add !mono 60_000_000_000L) in
  let timed = ok "start before deadline" (Login.start_before
      ~now:(fun () -> Mtime.of_uint64_ns !mono) ~deadline
      ~database:path ~rp_id:"id.example" ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () -> ignore (Login.close timed)) (fun () ->
    Alcotest.(check int) "timed startup removes previous digests" 0
      (count path "consumed_prelogin_scopes");
    Alcotest.(check bool) "timed startup refuses prior context" true
      (match Login.begin_browser_context timed ~context ~csrf with
       | Error Login.Begin_error.Context_refused -> true | _ -> false)))

let context_free_replay_at_expiry_stays_consumed () = with_database (fun path key ->
  mono := 1_000_000_000_000L;
  mono_source := (fun () -> !mono);
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () ->
    mono_source := (fun () -> !mono); ignore (Login.close login)) (fun () ->
    let challenge = ok "challenge" (Login.begin_assertion login) in
    let signed = assertion ~key ~challenge ~count:0 in
    ignore (ok "first completion" (Login.finish_assertion login
      ~credential_id:"credential-1" ~assertion:signed));
    let near_expiry = Int64.add !mono 59_999_999_999L in
    let expiry = Int64.add !mono 60_000_000_000L in
    let calls = ref 0 in
    mono_source := (fun () -> incr calls; near_expiry);
    Alcotest.(check bool) "replay before expiry refused" true
      (match Login.finish_assertion login ~credential_id:"credential-1"
         ~assertion:signed with Error _ -> true | Ok _ -> false);
    let samples_to_insert = !calls in
    Alcotest.(check bool) "consume path sampled clock" true
      (samples_to_insert >= 4);
    calls := 0;
    mono_source := (fun () ->
      incr calls;
      if !calls >= samples_to_insert then expiry else near_expiry);
    Alcotest.(check bool) "replay crossing expiry refused" true
      (match Login.finish_assertion login ~credential_id:"credential-1"
         ~assertion:signed with Error _ -> true | Ok _ -> false);
    Alcotest.(check int) "no replay session at boundary" 1 (count path "sessions");
    Alcotest.(check int) "digest still records consumption" 1
      (count path "consumed_prelogin_scopes")))

let migration_and_unique_scope () = with_database (fun path _ ->
  let c = ok "open fixture" (Db.open_ path) in
  Fun.protect ~finally:(fun () -> ignore (Db.close c)) (fun () ->
    (* Reconstruct the v16 table before replaying migrations 17–19. *)
    ignore (ok "restore v16 context table" (Db.run c
      "CREATE TABLE prelogin_contexts (\
       handle_hash BLOB PRIMARY KEY CHECK(length(handle_hash)=32),\
       csrf_hash BLOB NOT NULL CHECK(length(csrf_hash)=32),\
       created_at INTEGER NOT NULL,\
       expires_at INTEGER NOT NULL CHECK(expires_at > created_at),\
       challenge_hash BLOB CHECK(challenge_hash IS NULL OR length(challenge_hash)=32),\
       consumed_at INTEGER) STRICT" []));
    ignore (ok "remove v17 table" (Db.run c
      "DROP TABLE consumed_prelogin_scopes" []));
    ignore (ok "remove v18 column" (Db.run c
      "ALTER TABLE enrolment_contexts DROP COLUMN browser_scope_hash" []));
    ignore (ok "remove v18 runner index" (Db.run c
      "DROP INDEX runner_issuance_browser_session_time" []));
    ignore (ok "remove v18 runner column" (Db.run c
      "ALTER TABLE runner_issuance_audit DROP COLUMN browser_session_hash" []));
    ignore (ok "restore v16 marker" (Db.run c
      "UPDATE schema_version SET version = 16" []));
    let change = ok "upgrade v16" (Schema.migrate c) in
    Alcotest.(check bool) "v16 to current" true
      (change.from_version = Some 16 && change.to_version = Schema.current_version);
    Alcotest.(check bool) "layout validates" true
      (Schema.check_layout c = Ok ());
    Alcotest.(check bool) "legacy context table removed" true
      (match Db.select c
        "SELECT name FROM sqlite_master WHERE type='table' AND name='prelogin_contexts'" [] with
       | Ok [] -> true | _ -> false);
    let hash = String.make 32 'h' and id = String.make 16 'i' in
    let insert c = Db.immediate c (fun () ->
      Db.run c
        "INSERT INTO consumed_prelogin_scopes (scope_hash, key_id, expires_mono_ns) \
         VALUES (?1, ?2, ?3)"
        [ Db.Blob hash; Db.Blob id; Db.Blob (String.make 8 '\001') ]) in
    Alcotest.(check bool) "first scope accepted" true
      (insert c = Ok (Ok 1));
    let other = ok "second connection" (Db.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Db.close other)) (fun () ->
      Alcotest.(check bool) "duplicate refuses across connections" true
        (match insert other with Ok (Error _) -> true | _ -> false));
    Alcotest.(check int) "one scope persisted" 1
      (count path "consumed_prelogin_scopes")))

let post_signature_failure_rolls_back () = with_database (fun path key ->
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () -> ignore (Login.close login)) (fun () ->
    let context, csrf = ok "context" (Login.create_browser_context login
        ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
    let challenge = ok "begin" (Login.begin_browser_context login
        ~context ~csrf) in
    let signed = assertion ~key ~challenge ~count:1 in
    Alcotest.(check bool) "CSRF draw failure refuses" true
      (match Login.finish_browser_context login ~context ~csrf
         ~credential_id:"credential-1" ~assertion:signed
         ~fresh_csrf:(fun () -> Error ()) with Error _ -> true | _ -> false);
    Alcotest.(check int) "scope rolled back" 0
      (count path "consumed_prelogin_scopes");
    Alcotest.(check int) "session rolled back" 0 (count path "sessions");
    ignore (ok "retry after rollback" (Login.finish_browser_context login
      ~context ~csrf ~credential_id:"credential-1" ~assertion:signed
      ~fresh_csrf:(fun () -> Ok (String.make 64 'z'))));
    Alcotest.(check int) "one scope after retry" 1
      (count path "consumed_prelogin_scopes")))

let expiry_at_consumption_rolls_back () = with_database (fun path key ->
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  Fun.protect ~finally:(fun () ->
      mono_source := (fun () -> !mono);
      ignore (Login.close login)) (fun () ->
    let context, csrf = ok "context" (Login.create_browser_context login
        ~fresh_csrf:(fun () -> Ok (String.make 64 'c'))) in
    let challenge = ok "begin" (Login.begin_browser_context login
        ~context ~csrf) in
    let signed = assertion ~key ~challenge ~count:1 in
    let calls = ref 0 in
    let base = !mono in
    (* The eighth sample reaches challenge consumption after the read-only
       token preflight and the ceremony's earlier expiry checks. *)
    mono_source := (fun () ->
      incr calls;
      if !calls >= 8 then Int64.add base 60_000_000_000L else base);
    Alcotest.(check bool) "expiry at consume refuses" true
      (match Login.finish_browser_context login ~context ~csrf
         ~credential_id:"credential-1" ~assertion:signed
         ~fresh_csrf:(fun () -> Ok (String.make 64 'z')) with
      | Error _ -> true | Ok _ -> false);
    Alcotest.(check bool) "clock sampled at consume" true (!calls >= 8);
    Alcotest.(check int) "expired completion inserted no scope" 0
      (count path "consumed_prelogin_scopes");
    Alcotest.(check int) "expired completion inserted no session" 0
      (count path "sessions");
    mono_source := (fun () -> !mono);
    ignore (ok "retry after rejected clock sample"
      (Login.finish_browser_context login ~context ~csrf
         ~credential_id:"credential-1" ~assertion:signed
         ~fresh_csrf:(fun () -> Ok (String.make 64 'z'))))))

let fcntl_probe_offset = 2_147_483_648

let same_process_refusal_preserves_fcntl_lock () = with_database (fun path _ ->
  let login = ok "start" (Login.start ~database:path ~rp_id:"id.example"
      ~origin:"https://id.example") in
  let descriptor = Unix.openfile path [Unix.O_RDWR] 0 in
  Fun.protect ~finally:(fun () ->
    ignore (Login.close login);
    Unix.close descriptor) (fun () ->
    ignore (Unix.lseek descriptor fcntl_probe_offset Unix.SEEK_SET);
    Unix.lockf descriptor Unix.F_TLOCK 1;
    let another_process_blocked () =
      let executable = Sys.executable_name in
      let pid = Unix.create_process executable
        [|executable; "--fcntl-probe"; path|]
        Unix.stdin Unix.stdout Unix.stderr in
      match Unix.waitpid [] pid with
      | _, Unix.WEXITED 0 -> true
      | _ -> false in
    Alcotest.(check bool) "control fcntl lock held" true
      (another_process_blocked ());
    Alcotest.(check bool) "second start refused" true
      (match Login.start ~database:path ~rp_id:"id.example"
         ~origin:"https://id.example" with
       | Error Login.Start_error.Unavailable -> true
       | Ok second -> ignore (Login.close second); false
       | Error _ -> false);
    Alcotest.(check bool) "second start preserved fcntl lock" true
      (another_process_blocked ());
    let deadline = Mtime.of_uint64_ns (Int64.add !mono 60_000_000_000L) in
    Alcotest.(check bool) "timed second start refused" true
      (match Login.start_before ~now:(fun () -> Mtime.of_uint64_ns !mono)
         ~deadline ~database:path ~rp_id:"id.example"
         ~origin:"https://id.example" with
       | Error Login.Start_error.Unavailable -> true
       | Ok second -> ignore (Login.close second); false
       | Error _ -> false);
    Alcotest.(check bool) "timed second start preserved fcntl lock" true
      (another_process_blocked ())))

let () =
  if Array.length Sys.argv = 3 && Sys.argv.(1) = "--fcntl-probe" then (
    let descriptor = Unix.openfile Sys.argv.(2) [Unix.O_RDWR] 0 in
    ignore (Unix.lseek descriptor fcntl_probe_offset Unix.SEEK_SET);
    let blocked = try Unix.lockf descriptor Unix.F_TLOCK 1; false with
      | Unix.Unix_error ((Unix.EAGAIN | Unix.EACCES), _, _) -> true in
    Unix.close descriptor;
    exit (if blocked then 0 else 2));
  if Array.length Sys.argv = 4 && Sys.argv.(1) = "--custody-probe" then (
    entropy_counter := int_of_string Sys.argv.(3);
    match Login.start ~database:Sys.argv.(2) ~rp_id:"id.example"
        ~origin:"https://id.example" with
    | Error Login.Start_error.Unavailable -> exit 0
    | Ok second -> ignore (Login.close second); exit 2
    | Error _ -> exit 3);
  Alcotest.run "sealed login" [
  "login", [
    Alcotest.test_case "browser single use" `Quick browser_flow;
    Alcotest.test_case "restart and standalone" `Quick restart_and_standalone;
    Alcotest.test_case "flooding and valid recovery" `Quick
      flooding_and_valid_recovery;
    Alcotest.test_case "migration and unique scope" `Quick
      migration_and_unique_scope;
    Alcotest.test_case "post-signature rollback" `Quick
      post_signature_failure_rolls_back;
    Alcotest.test_case "expiry at consumption" `Quick
      expiry_at_consumption_rolls_back;
    Alcotest.test_case "invalid tokens never begin writer" `Quick
      invalid_tokens_never_begin_writer;
    Alcotest.test_case "racing consumption rechecked" `Quick
      consumed_race_rechecked_before_credential_lookup;
    Alcotest.test_case "consumed scope cleanup" `Quick
      consumed_scope_cleanup;
    Alcotest.test_case "context-free replay at expiry" `Quick
      context_free_replay_at_expiry_stays_consumed;
    Alcotest.test_case "second start preserves fcntl lock" `Quick
      same_process_refusal_preserves_fcntl_lock;
  ];
]
