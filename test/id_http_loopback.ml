module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema

let fail message = failwith message
let expect label ok = if not ok then fail label

let remove_database path =
  List.iter
    (fun suffix ->
      let file = path ^ suffix in
      if Sys.file_exists file then Sys.remove file)
    [ ""; "-wal"; "-shm"; "-journal" ]

let migrate path =
  let c =
    match Connection.open_ path with
    | Ok c -> c
    | Error e -> fail (Connection.error_message e)
  in
  (match Schema.migrate c with
   | Ok _ -> ()
   | Error e -> fail (Schema.refusal_message e));
  (match Connection.close c with
   | Ok () -> ()
   | Error e -> fail (Connection.error_message e))

let with_database f =
  let path = Filename.temp_file "seuil-id-http-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () -> remove_database path)
    (fun () ->
      migrate path;
      f path)

let with_private_database f =
  let source_root = Option.value ~default:(Sys.getcwd ())
    (Sys.getenv_opt "DUNE_SOURCEROOT") in
  let parent = Filename.temp_file ~temp_dir:source_root "s" "" in
  Sys.remove parent;
  Unix.mkdir parent 0o700;
  let path = Filename.concat parent "id.sqlite3" in
  Fun.protect
    ~finally:(fun () -> remove_database path; Unix.rmdir parent)
    (fun () ->
      let old_umask = Unix.umask 0o077 in
      Fun.protect ~finally:(fun () -> ignore (Unix.umask old_umask))
        (fun () -> migrate path);
      (match Seuil_id_store.Local_db.validate_existing ~path with
       | Ok _ -> ()
       | Error error -> fail (Seuil_id_store.Local_db.error_message error ^ ": " ^ path));
      f path)

let seed_replacement database =
  let c =
    match Connection.open_ database with
    | Ok c -> c
    | Error e -> fail (Connection.error_message e)
  in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    List.iter
      (fun sql ->
        match Connection.exec c sql with
        | Ok () -> ()
        | Error e -> fail (Connection.error_message e))
      [
        "INSERT INTO owner_bootstrap_state " ^
        "(id,subject,rp_id,origin,closed_at,close_reason) VALUES " ^
        "(1,'owner','id.proof.example','https://id.proof.example',1,'registered')";
        "INSERT INTO credentials " ^
        "(credential_id,subject,method,public_key,sign_count,active) VALUES " ^
        "(CAST('test-key' AS BLOB),'owner','passkey'," ^
        "CAST('synthetic-public-key' AS BLOB),0,1)";
      ])

let unused_port () =
  let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
    Unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
    match Unix.getsockname socket with
    | Unix.ADDR_INET (_, port) -> port
    | _ -> fail "loopback port allocation")

let wait_ready port pid =
  let deadline = Unix.gettimeofday () +. 10. in
  let rec loop () =
    if Unix.gettimeofday () >= deadline then fail "loopback readiness timeout";
    (match Unix.waitpid [ Unix.WNOHANG ] pid with
     | 0, _ -> ()
     | _ -> fail "loopback exited before readiness");
    let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
    let listening =
      try
        Unix.connect socket (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
        true
      with Unix.Unix_error (Unix.ECONNREFUSED, _, _) -> false
    in
    Unix.close socket;
    if not listening then (
      ignore (Unix.select [] [] [] 0.05);
      loop ())
  in
  loop ()

let wait_socket path =
  let deadline = Unix.gettimeofday () +. 5. in
  let rec loop () =
    if Sys.file_exists path then ()
    else if Unix.gettimeofday () >= deadline then fail "replacement socket readiness timeout"
    else (
      ignore (Unix.select [] [] [] 0.05);
      loop ())
  in
  loop ()

let read_journal path =
  let input = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in input) (fun () ->
    really_input_string input (in_channel_length input))

let request port ?(host = "") ?(method_ = "GET") ?(headers = []) ?(body = "") path =
  let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
    Unix.connect socket (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
    Unix.setsockopt_float socket Unix.SO_RCVTIMEO 5.;
    let host = if host = "" then Printf.sprintf "127.0.0.1:%d" port else host in
    let extra =
      String.concat "" (List.map (fun (key, value) -> key ^ ": " ^ value ^ "\r\n") headers)
    in
    let length =
      if method_ = "POST" then Printf.sprintf "Content-Length: %d\r\n" (String.length body)
      else ""
    in
    let wire = Printf.sprintf
      "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s%s\r\n%s"
      method_ path host extra length body in
    let bytes = Bytes.of_string wire in
    let rec send offset =
      if offset < Bytes.length bytes then
        let count = Unix.write socket bytes offset (Bytes.length bytes - offset) in
        if count = 0 then fail "loopback request write" else send (offset + count)
    in
    send 0;
    let response = Buffer.create 512 in
    let chunk = Bytes.create 4096 in
    let rec read () =
      let count = Unix.read socket chunk 0 (Bytes.length chunk) in
      if count <> 0 then (Buffer.add_subbytes response chunk 0 count; read ())
    in
    read ();
    Buffer.contents response)

let request_replacement ?(route = "/replacement/status") ?(body = "{}") path =
  let socket = Unix.socket Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
    Unix.connect socket (Unix.ADDR_UNIX path);
    Unix.setsockopt_float socket Unix.SO_RCVTIMEO 5.;
    let wire = Printf.sprintf
      "POST %s HTTP/1.1\r\nHost: seuil-replacement\r\n\
       Content-Type: application/json\r\nContent-Length: %d\r\n\
       Connection: close\r\n\r\n%s"
      route (String.length body) body in
    let bytes = Bytes.of_string wire in
    let rec send offset =
      if offset < Bytes.length bytes then
        let count = Unix.write socket bytes offset (Bytes.length bytes - offset) in
        if count = 0 then fail "replacement request write" else send (offset + count)
    in
    send 0;
    let response = Buffer.create 256 in
    let chunk = Bytes.create 1024 in
    let rec read () =
      let count = Unix.read socket chunk 0 (Bytes.length chunk) in
      if count <> 0 then (Buffer.add_subbytes response chunk 0 count; read ())
    in
    read ();
    Buffer.contents response)

let response_json response =
  let marker = "\r\n\r\n" in
  let rec locate i =
    if i + String.length marker > String.length response then
      fail "HTTP response has no body separator"
    else if String.sub response i (String.length marker) = marker then
      i + String.length marker
    else locate (i + 1)
  in
  let offset = locate 0 in
  Yojson.Safe.from_string
    (String.sub response offset (String.length response - offset))

let response_body response =
  let marker = "\r\n\r\n" in
  let rec locate i =
    if i + String.length marker > String.length response then
      fail "HTTP response has no body separator"
    else if String.sub response i (String.length marker) = marker then
      i + String.length marker
    else locate (i + 1) in
  let offset = locate 0 in
  String.sub response offset (String.length response - offset)

let response_header name response =
  let prefix = String.lowercase_ascii name ^ ": " in
  let lines = String.split_on_char '\n' response in
  match List.filter_map (fun line ->
    let line = String.trim line in
    if String.starts_with ~prefix
         (String.lowercase_ascii line) then
      Some (String.sub line (String.length prefix)
              (String.length line - String.length prefix))
    else None) lines with
  | [ value ] -> value
  | _ -> fail ("expected one " ^ name ^ " header")

let between source ~prefix ~suffix =
  let rec find index =
    if index + String.length prefix > String.length source then
      fail "missing prefix"
    else if String.sub source index (String.length prefix) = prefix then
      index + String.length prefix
    else find (index + 1) in
  let start = find 0 in
  let stop = match String.index_from_opt source start suffix with
    | Some index -> index | None -> fail "missing suffix" in
  String.sub source start (stop - start)

let count_rows database table =
  let c = match Connection.open_ database with
    | Ok value -> value | Error _ -> fail "open count connection" in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    match Connection.select c ("SELECT count(*) FROM " ^ table) [] with
    | Ok [ [ Some value ] ] -> int_of_string value
    | _ -> fail ("count " ^ table))

let clock_floor database =
  let c = match Connection.open_ database with
    | Ok value -> value | Error _ -> fail "open clock connection" in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    match Connection.select c
      "SELECT high_water_us FROM recovery_clock WHERE id=1" [] with
    | Ok [] -> None
    | Ok [ [ Some value ] ] -> Some value
    | _ -> fail "read clock floor")

let b64 value = Base64.encode_string ~pad:false
    ~alphabet:Base64.uri_safe_alphabet value

let cbor_head major n =
  if n < 24 then String.make 1 (Char.chr ((major lsl 5) lor n))
  else if n < 256 then
    String.init 2 (function 0 -> Char.chr ((major lsl 5) lor 24)
      | _ -> Char.chr n)
  else fail "CBOR fixture length"

let cbor_int n = if n >= 0 then cbor_head 0 n else cbor_head 1 (-1 - n)
let cbor_bytes value = cbor_head 2 (String.length value) ^ value
let cbor_text value = cbor_head 3 (String.length value) ^ value
let cbor_map entries = cbor_head 5 (List.length entries) ^
    String.concat "" (List.map (fun (key, value) -> key ^ value) entries)

let registration_response ?(credential_id = "credential-id-0001") ~challenge () =
  let rng = Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy) in
  let _, public = Mirage_crypto_ec.P256.Dsa.generate ~g:rng () in
  let point = Mirage_crypto_ec.P256.Dsa.pub_to_octets public in
  let cose = cbor_map
      [cbor_int 1, cbor_int 2; cbor_int 3, cbor_int (-7);
       cbor_int (-1), cbor_int 1;
       cbor_int (-2), cbor_bytes (String.sub point 1 32);
       cbor_int (-3), cbor_bytes (String.sub point 33 32)] in
  let rp_hash = Digestif.SHA256.(to_raw_string (digest_string "id.proof.example")) in
  let auth_data = rp_hash ^ "\x45\000\000\000\000" ^ String.make 16 '\000' ^
      "\000\018" ^ credential_id ^ cose in
  let client_data_json =
    {|{"type":"webauthn.create","challenge":"|} ^ challenge ^
    {|","origin":"https://id.proof.example"}|} in
  let attestation_object = cbor_map
      [cbor_text "fmt", cbor_text "none";
       cbor_text "attStmt", cbor_map [];
       cbor_text "authData", cbor_bytes auth_data] in
  b64 client_data_json, b64 attestation_object

let synthetic_context () =
  let counter = ref 0 in
  let fresh length =
    incr counter;
    Ok (String.init length (fun index ->
      Char.chr ((!counter + index) land 255))) in
  let keyring = match Seuil_id_store.Sealed_prelogin.create_keyring ~fresh with
    | Ok value -> value | Error _ -> fail "create synthetic context key" in
  let rp = Seuil.{ rp_id = "id.proof.example";
    origin = "https://id.proof.example"; require_user_verification = true } in
  let csrf = String.make 32 'q' in
  let context = match Seuil_id_store.Sealed_prelogin.seal_context keyring
      ~now_ns:100_000_000_000L ~fresh ~relying_party:rp ~csrf with
    | Ok value -> value | Error _ -> fail "seal synthetic context" in
  let opened = match Seuil_id_store.Sealed_prelogin.open_context keyring
      ~now_ns:100_000_000_000L ~relying_party:rp ~csrf context with
    | Ok value -> value | Error _ -> fail "open synthetic context" in
  opened, csrf

let json_field body name =
  try Yojson.Safe.Util.(to_string (member name (Yojson.Safe.from_string body)))
  with _ -> fail ("missing JSON field " ^ name)

let deadline_after seconds =
  match Mtime.add_span (Mtime_clock.now ())
    (Mtime.Span.of_uint64_ns (Int64.mul (Int64.of_int seconds) 1_000_000_000L)) with
  | Some value -> value
  | None -> fail "deadline overflow"

let seed_grant database ~grant ~subject =
  let c = match Connection.open_ database with
    | Ok value -> value | Error _ -> fail "open grant seed connection" in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    let digest = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token grant) in
    let issued = int_of_float (Unix.gettimeofday ()) in
    let expires = issued + Seuil_id_store.Local_recovery.ttl_seconds in
    let run sql values = match Connection.run c sql values with
      | Ok 1 -> () | _ -> fail "seed grant row" in
    run "INSERT INTO enrolment_grants \
      (grant_hash,subject,method,expires_at) VALUES (?1,?2,'passkey',?3)"
      [Connection.Blob digest; Connection.Text subject;
       Connection.Text (string_of_int expires)];
    run "INSERT INTO recovery_audit \
      (grant_hash,actor,subject,method,issued_at,expires_at) \
      VALUES (?1,'host-operator',?2,'passkey',?3,?4)"
      [Connection.Blob digest; Connection.Text subject;
       Connection.Int issued; Connection.Int expires])

let seed_browser_session database ~session ~csrf ~subject =
  let c = match Connection.open_ database with
    | Ok value -> value | Error _ -> fail "open session seed connection" in
  Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
    let digest value = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token value) in
    let now = int_of_float (Unix.gettimeofday ()) in
    match Connection.run c
      "INSERT INTO sessions \
       (session_hash,subject,created_at,last_seen_at,absolute_expiry,csrf_hash) \
       VALUES (?1,?2,?3,?3,?4,?5)"
      [Connection.Blob (digest session); Connection.Text subject;
       Connection.Int now; Connection.Int (now + 43_200);
       Connection.Blob (digest csrf)] with
    | Ok 1 -> () | _ -> fail "seed browser session")

let with_server ?(mode = []) executable database f =
  let port = unused_port () in
  let journal = Filename.temp_file "seuil-id-journal-" ".log" in
  let journal_fd = Unix.openfile journal [ Unix.O_WRONLY; Unix.O_TRUNC ] 0o600 in
  let null_fd = Unix.openfile "/dev/null" [ Unix.O_WRONLY ] 0 in
  let argv = Array.of_list
    ([ executable; database; "https://id.proof.example"; "id.proof.example";
       "127.0.0.1"; string_of_int port ] @ mode) in
  let pid =
    try Unix.create_process executable argv Unix.stdin null_fd journal_fd
    with error ->
      Unix.close journal_fd;
      Unix.close null_fd;
      Sys.remove journal;
      raise error
  in
  Unix.close journal_fd;
  Unix.close null_fd;
  let rec reap deadline =
    match Unix.waitpid [ Unix.WNOHANG ] pid with
    | _, _ when Unix.gettimeofday () > deadline ->
        (try Unix.kill pid Sys.sigkill with Unix.Unix_error _ -> ());
        ignore (Unix.waitpid [] pid)
    | 0, _ ->
        ignore (Unix.select [] [] [] 0.05);
        reap deadline
    | _, _ -> ()
  in
  let recorded_journal = ref "" in
  let result = Fun.protect
    ~finally:(fun () ->
      (try Unix.kill pid Sys.sigterm with Unix.Unix_error _ -> ());
      (try reap (Unix.gettimeofday () +. 2.)
       with Unix.Unix_error (Unix.ECHILD, _, _) -> ());
      recorded_journal := read_journal journal;
      Sys.remove journal)
    (fun () ->
      (try wait_ready port pid
       with Failure message ->
         fail (message ^ " [" ^ database ^ "]: " ^ read_journal journal));
      f port)
  in
  let lines = String.split_on_char '\n' !recorded_journal in
  expect ("ready journal: " ^ !recorded_journal)
    (List.mem "seuil-id-loopback: ready" lines);
  expect ("stop journal: " ^ !recorded_journal)
    (List.mem "seuil-id-loopback: stop" lines);
  result

let expect_startup_refusal ?(mode = []) ?(issuer = "https://id.proof.example")
    executable database =
  let port = unused_port () in
  let journal = Filename.temp_file "seuil-id-refusal-" ".log" in
  let journal_fd = Unix.openfile journal [ Unix.O_WRONLY; Unix.O_TRUNC ] 0o600 in
  let null_fd = Unix.openfile "/dev/null" [ Unix.O_WRONLY ] 0 in
  let argv = Array.of_list
    ([ executable; database; issuer; "id.proof.example"; "127.0.0.1";
       string_of_int port ] @ mode) in
  let pid = Unix.create_process executable argv Unix.stdin null_fd journal_fd in
  Unix.close journal_fd;
  Unix.close null_fd;
  Fun.protect ~finally:(fun () -> Sys.remove journal) (fun () ->
    let deadline = Unix.gettimeofday () +. 5. in
    let rec finished () =
      match Unix.waitpid [ Unix.WNOHANG ] pid with
      | 0, _ when Unix.gettimeofday () < deadline ->
          ignore (Unix.select [] [] [] 0.05);
          finished ()
      | 0, _ ->
          Unix.kill pid Sys.sigkill;
          ignore (Unix.waitpid [] pid);
          fail "startup refusal timeout"
      | _, status -> status
    in
    expect "startup exits 2" (finished () = Unix.WEXITED 2);
    let lines = String.split_on_char '\n' (read_journal journal) in
    expect "startup refusal journal"
      (List.mem "seuil-id-loopback: startup-refused" lines);
    expect "no ready journal on refusal"
      (not (List.mem "seuil-id-loopback: ready" lines));
    let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
    Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
      let refused =
        try
          Unix.connect socket (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
          false
        with Unix.Unix_error (Unix.ECONNREFUSED, _, _) -> true
      in
      expect "refused startup did not listen" refused))

let () =
  if Array.length Sys.argv <> 2 then fail "loopback executable argument";
  let private_profile_tests =
    Sys.getenv_opt "SEUIL_ID_SKIP_PRIVATE_PROFILE" <> Some "opam-sandbox" in
  with_database (fun database ->
    with_server Sys.argv.(1) database (fun port ->
      let check path expected =
        expect (path ^ " status")
          (String.starts_with ~prefix:expected (request port path))
      in
      check "/login" "HTTP/1.1 200";
      let login_page = request port "/login" in
      let set_cookie = response_header "Set-Cookie" login_page in
      expect "sealed prelogin cookie attributes"
        (String.ends_with
           ~suffix:"; Secure; HttpOnly; Path=/; SameSite=Lax"
           set_cookie);
      let context = between set_cookie
          ~prefix:"__Host-id_prelogin=" ~suffix:';' in
      expect "sealed context cookie length" (String.length context = 162);
      let csrf = between (response_body login_page)
          ~prefix:"name=csrf value=\"" ~suffix:'"' in
      let begin_response = request port ~method_:"POST"
          ~headers:[ "Cookie", "__Host-id_prelogin=" ^ context;
                     "Origin", "https://id.proof.example";
                     "Content-Type", "application/x-www-form-urlencoded" ]
          ~body:("csrf=" ^ csrf) "/assertion/begin" in
      let begin_body = response_body begin_response in
      if not (String.starts_with ~prefix:"HTTP/1.1 200" begin_response
              && String.length begin_body = 122) then
        fail (Printf.sprintf "sealed browser challenge response: status=%s len=%d"
          (String.sub begin_response 0 (min 12 (String.length begin_response)))
          (String.length begin_body));
      let begin_with cookie csrf = request port ~method_:"POST"
          ~headers:[ "Cookie", "__Host-id_prelogin=" ^ cookie;
                     "Origin", "https://id.proof.example";
                     "Content-Type", "application/x-www-form-urlencoded" ]
          ~body:("csrf=" ^ csrf) "/assertion/begin" in
      let forged_context =
        String.sub context 0 (String.length context - 1) ^
        (if context.[String.length context - 1] = 'A' then "B" else "A") in
      let wrong_cookie = begin_with forged_context csrf in
      let wrong_csrf = begin_with context (String.make 64 'w') in
      expect "forged context and wrong CSRF have the same refusal"
        (String.starts_with ~prefix:"HTTP/1.1 403" wrong_cookie
         && String.starts_with ~prefix:"HTTP/1.1 403" wrong_csrf
         && response_body wrong_cookie = response_body wrong_csrf);
      List.iter (fun table ->
        expect ("anonymous login wrote no " ^ table)
          (count_rows database table = 0))
        [ "prelogin_contexts"; "webauthn_challenges";
          "consumed_prelogin_scopes" ];
      check "/whoami" "HTTP/1.1 401";
      check "/onboarding" "HTTP/1.1 404";
      check "/enrolment" "HTTP/1.1 404";
      check "/enrolment.js" "HTTP/1.1 404";
      expect "passkey-add default disabled"
        (String.starts_with ~prefix:"HTTP/1.1 404"
           (request port ~method_:"POST" "/passkeys/add/begin"));
      expect "runner issue default disabled"
        (String.starts_with ~prefix:"HTTP/1.1 404"
           (request port ~method_:"POST" "/runner/issue"));
      expect "duplicate Host refused"
        (String.starts_with ~prefix:"HTTP/1.1 400"
           (request port
              ~headers:[ "Host", Printf.sprintf "127.0.0.1:%d" port ]
              "/login"));
      expect "GET with Content-Length refused"
        (String.starts_with ~prefix:"HTTP/1.1 400"
           (request port ~headers:[ "Content-Length", "0" ] "/login"));
      expect "malformed form encoding refused"
        (String.starts_with ~prefix:"HTTP/1.1 400"
           (request port ~method_:"POST"
              ~headers:[ "Content-Type", "application/x-www-form-urlencoded" ]
              ~body:"csrf=%GG" "/assertion/begin"));
      expect "wrong Host is rejected"
        (String.starts_with ~prefix:"HTTP/1.1 400"
           (request port ~host:"outside.example" "/login"))));
  (* The opam build sandbox remaps ownership of its source ancestors. A
     private-path test there would correctly refuse that fixture. CI runs
     this block in the checkout, where the path has its real owner. *)
  if private_profile_tests then
  with_private_database (fun database ->
    with_server ~mode:[ "--enrolment" ] Sys.argv.(1) database (fun port ->
      let before = List.map (count_rows database)
        [ "prelogin_contexts"; "enrolment_contexts";
          "webauthn_challenges"; "consumed_prelogin_scopes" ] in
      let clock_before = clock_floor database in
      for _ = 1 to 40 do
        expect "anonymous enrolment page remains available"
          (String.starts_with ~prefix:"HTTP/1.1 200"
             (request port "/enrolment"))
      done;
      let page = request port "/enrolment" in
      let context = between (response_header "Set-Cookie" page)
          ~prefix:"__Host-id_enrolment=" ~suffix:';' in
      let csrf = between (response_body page)
          ~prefix:"name=csrf value=\"" ~suffix:'"' in
      let invalid_grant = Yojson.Safe.to_string (`Assoc
        [ "csrf", `String csrf; "grant", `String (String.make 64 '0') ]) in
      expect "unknown enrolment grant refused"
        (String.starts_with ~prefix:"HTTP/1.1 403"
          (request port ~method_:"POST" "/enrolment/begin"
             ~headers:["Origin", "https://id.proof.example";
                       "Content-Type", "application/json";
                       "Cookie", "__Host-id_enrolment=" ^ context]
             ~body:invalid_grant));
      expect "anonymous enrolment flood commits no rows"
        (before = List.map (count_rows database)
          [ "prelogin_contexts"; "enrolment_contexts";
            "webauthn_challenges"; "consumed_prelogin_scopes" ]);
      expect "unknown enrolment grant does not advance durable clock"
        (clock_before = clock_floor database);
      let grant = String.make 64 'a' in
      seed_grant database ~grant ~subject:"enrolment-subject";
      let browser () =
        let page = request port "/enrolment" in
        let context = between (response_header "Set-Cookie" page)
            ~prefix:"__Host-id_enrolment=" ~suffix:';' in
        let csrf = between (response_body page)
            ~prefix:"name=csrf value=\"" ~suffix:'"' in
        let headers = ["Origin", "https://id.proof.example";
          "Content-Type", "application/json";
          "Cookie", "__Host-id_enrolment=" ^ context] in
        csrf, headers in
      let post path csrf headers fields = request port ~method_:"POST"
          path ~headers ~body:(Yojson.Safe.to_string (`Assoc
            (("csrf", `String csrf) ::
             List.map (fun (key, value) -> key, `String value) fields))) in
      let csrf, headers = browser () in
      let begun = post "/enrolment/begin" csrf headers ["grant", grant] in
      expect "valid grant begins scoped enrolment"
        (String.starts_with ~prefix:"HTTP/1.1 200" begun);
      let begun = response_body begun in
      let context = json_field begun "context" in
      let challenge = json_field begun "challenge" in
      let client_data_json, attestation_object =
        registration_response ~challenge () in
      let finish csrf headers = post "/enrolment/finish" csrf headers
          ["grant", grant; "context", context;
           "clientDataJSON", client_data_json;
           "attestationObject", attestation_object] in
      let other_csrf, other_headers = browser () in
      expect "another sealed browser cannot finish this enrolment"
        (String.starts_with ~prefix:"HTTP/1.1 403"
          (finish other_csrf other_headers));
      let consumed_before = count_rows database "consumed_prelogin_scopes" in
      expect "bound browser completes grant redemption"
        (String.starts_with ~prefix:"HTTP/1.1 200" (finish csrf headers));
      expect "enrolment consumes exactly one browser scope"
        (count_rows database "consumed_prelogin_scopes" = consumed_before + 1);
      expect "enrolment replay refuses"
        (String.starts_with ~prefix:"HTTP/1.1 403" (finish csrf headers));
      let expired_grant = String.make 64 'b' in
      seed_grant database ~grant:expired_grant ~subject:"enrolment-expired";
      let location = match Seuil_id_store.Local_db.validate_existing ~path:database with
        | Ok value -> value | Error _ -> fail "validate enrolment location" in
      let coordinator = match Seuil_id_store.Local_enrolment.configure location
          ~rp_id:"id.proof.example" ~origin:"https://id.proof.example" with
        | Ok value -> value | Error _ -> fail "configure enrolment coordinator" in
      let expired_scope, _ = synthetic_context () in
      let contexts_before = count_rows database "enrolment_contexts" in
      let clock_before = clock_floor database in
      expect "expired scope refuses under the enrolment writer lock"
        (Seuil_id_store.Local_enrolment.begin_browser coordinator
           ~grant_secret:expired_grant ~browser:expired_scope
           ~mono_ns:(fun () -> 401_000_000_000L)
         = Error Seuil_id_store.Local_enrolment.Refused);
      expect "expired scope leaves grant and clock untouched"
        (count_rows database "enrolment_contexts" = contexts_before
         && clock_floor database = clock_before);
      expect "enrolment page enabled"
        (String.starts_with ~prefix:"HTTP/1.1 200" (request port "/enrolment"));
      expect "enrolment script enabled"
        (String.starts_with ~prefix:"HTTP/1.1 200" (request port "/enrolment.js"));
      expect "onboarding not enabled by enrolment"
        (String.starts_with ~prefix:"HTTP/1.1 404" (request port "/onboarding"));
      expect "enrolment POST without origin refused"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/enrolment/begin")));
    with_server ~mode:[ "--onboarding" ] Sys.argv.(1) database (fun port ->
      let before = List.map (count_rows database)
        [ "prelogin_contexts"; "onboarding_operations";
          "webauthn_challenges"; "consumed_prelogin_scopes" ] in
      let clock_before = clock_floor database in
      for _ = 1 to 40 do
        expect "anonymous onboarding page remains available"
          (String.starts_with ~prefix:"HTTP/1.1 200"
             (request port "/onboarding"))
      done;
      let page = request port "/onboarding" in
      let context = between (response_header "Set-Cookie" page)
          ~prefix:"__Host-id_onboarding=" ~suffix:';' in
      let csrf = between (response_body page)
          ~prefix:"name=csrf value=\"" ~suffix:'"' in
      let headers = ["Origin", "https://id.proof.example";
        "Content-Type", "application/json"; "X-ID-Onboarding", "1";
        "Cookie", "__Host-id_onboarding=" ^ context] in
      let invalid_invitation = Yojson.Safe.to_string (`Assoc
        ["csrf", `String csrf; "invitation", `String (String.make 64 '0')]) in
      expect "unknown invitation refused"
        (String.starts_with ~prefix:"HTTP/1.1 403"
          (request port ~method_:"POST" "/onboarding/begin"
            ~headers ~body:invalid_invitation));
      let unknown_operation = Yojson.Safe.to_string (`Assoc
        ["csrf", `String csrf; "operation", `String (String.make 32 'o');
         "binding", `String (String.make 32 'b')]) in
      expect "unknown onboarding status is read only"
        (String.starts_with ~prefix:"HTTP/1.1 200"
          (request port ~method_:"POST" "/onboarding/status"
            ~headers ~body:unknown_operation));
      expect "anonymous onboarding flood commits no rows"
        (before = List.map (count_rows database)
          [ "prelogin_contexts"; "onboarding_operations";
            "webauthn_challenges"; "consumed_prelogin_scopes" ]);
      expect "unknown onboarding paths do not advance durable clock"
        (clock_before = clock_floor database);
      let location = match Seuil_id_store.Local_db.validate_existing ~path:database with
        | Ok value -> value | Error _ -> fail "validate onboarding location" in
      let coordinator = match Seuil_id_store.Local_onboarding.configure location
          ~rp_id:"id.proof.example" ~origin:"https://id.proof.example"
          ~now:Unix.gettimeofday ~mono_clock:Mtime_clock.now with
        | Ok value -> value | Error _ -> fail "configure invitation issuer" in
      let issue subject = match Seuil_id_store.Local_onboarding.issue
          ~deadline:(deadline_after 10) coordinator ~subject with
        | Ok value -> value | Error _ -> fail "issue invitation" in
      let browser () =
        let page = request port "/onboarding" in
        expect "browser context issued"
          (String.starts_with ~prefix:"HTTP/1.1 200" page);
        let context = between (response_header "Set-Cookie" page)
            ~prefix:"__Host-id_onboarding=" ~suffix:';' in
        let csrf = between (response_body page)
            ~prefix:"name=csrf value=\"" ~suffix:'"' in
        let headers = ["Origin", "https://id.proof.example";
          "Content-Type", "application/json"; "X-ID-Onboarding", "1";
          "Cookie", "__Host-id_onboarding=" ^ context] in
        csrf, headers in
      let post path csrf headers fields =
        request port ~method_:"POST" path ~headers
          ~body:(Yojson.Safe.to_string (`Assoc
            (("csrf", `String csrf) ::
             List.map (fun (key, value) -> key, `String value) fields))) in
      let invitation = issue "onboarding-subject-one" in
      let csrf, headers = browser () in
      let begun = post "/onboarding/begin" csrf headers
          ["invitation", invitation] in
      expect "valid invitation begins registration"
        (String.starts_with ~prefix:"HTTP/1.1 200" begun);
      let begun = response_body begun in
      let operation = json_field begun "operation"
      and binding = json_field begun "binding"
      and challenge = json_field begun "challenge" in
      let client_data_json, attestation_object =
        registration_response ~credential_id:"credential-id-0002" ~challenge () in
      let finish () = post "/onboarding/finish" csrf headers
          ["operation", operation; "binding", binding;
           "clientDataJSON", client_data_json;
           "attestationObject", attestation_object] in
      let other_csrf, other_headers = browser () in
      expect "another sealed browser cannot finish this invitation"
        (String.starts_with ~prefix:"HTTP/1.1 403"
          (post "/onboarding/finish" other_csrf other_headers
            ["operation", operation; "binding", binding;
             "clientDataJSON", client_data_json;
             "attestationObject", attestation_object]));
      let consumed_before = count_rows database "consumed_prelogin_scopes" in
      let completed = finish () in
      expect ("verified invitation registration completes: " ^ completed)
        (String.starts_with ~prefix:"HTTP/1.1 200" completed);
      expect "registration consumes exactly one browser scope"
        (count_rows database "consumed_prelogin_scopes" = consumed_before + 1);
      expect "replayed registration refuses"
        (String.starts_with ~prefix:"HTTP/1.1 403" (finish ()));
      let bounded_invitation = issue "onboarding-subject-two" in
      for _ = 1 to 3 do
        let csrf, headers = browser () in
        let begun = post "/onboarding/begin" csrf headers
            ["invitation", bounded_invitation] in
        expect "invitation permits bounded attempt"
          (String.starts_with ~prefix:"HTTP/1.1 200" begun);
        let begun = response_body begun in
        expect "pending invitation attempt cancels"
          (String.starts_with ~prefix:"HTTP/1.1 200"
            (post "/onboarding/cancel" csrf headers
              ["operation", json_field begun "operation";
               "binding", json_field begun "binding"]))
      done;
      let csrf, headers = browser () in
      expect "fourth attempt on one invitation is rate limited"
        (String.starts_with ~prefix:"HTTP/1.1 429"
          (post "/onboarding/begin" csrf headers
            ["invitation", bounded_invitation]));
      let scope, synthetic_csrf = synthetic_context () in
      let simulated_mono = ref (Mtime.of_uint64_ns 100_000_000_000L) in
      let simulated = match Seuil_id_store.Local_onboarding.configure location
          ~rp_id:"id.proof.example" ~origin:"https://id.proof.example"
          ~now:Unix.gettimeofday ~mono_clock:(fun () -> !simulated_mono) with
        | Ok value -> value | Error _ -> fail "configure synthetic coordinator" in
      let invitation = match Seuil_id_store.Local_onboarding.issue
          ~deadline:(Mtime.of_uint64_ns 110_000_000_000L) simulated
          ~subject:"onboarding-subject-expiry" with
        | Ok value -> value | Error _ -> fail "issue synthetic invitation" in
      let operations_before = count_rows database "onboarding_operations" in
      let clock_before = clock_floor database in
      simulated_mono := Mtime.of_uint64_ns 401_000_000_000L;
      expect "context expired during custody wait refuses under writer lock"
        (Seuil_id_store.Local_onboarding.begin_
           ~deadline:(Mtime.of_uint64_ns 410_000_000_000L) simulated
           ~browser:scope ~csrf:synthetic_csrf ~invitation
         = Error Seuil_id_store.Local_onboarding.Refused);
      expect "expired scope cannot commit an onboarding operation"
        (count_rows database "onboarding_operations" = operations_before
         && clock_floor database = clock_before);
      expect "onboarding page enabled"
        (String.starts_with ~prefix:"HTTP/1.1 200" (request port "/onboarding"));
      expect "onboarding script enabled"
        (String.starts_with ~prefix:"HTTP/1.1 200" (request port "/onboarding.js"));
      expect "enrolment not enabled by onboarding"
        (String.starts_with ~prefix:"HTTP/1.1 404" (request port "/enrolment"));
      expect "onboarding POST without origin refused"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/onboarding/begin")));
    seed_replacement database;
    with_server ~mode:[ "--passkey-add"; "owner" ] Sys.argv.(1) database (fun port ->
      expect "passkey-add route enabled but gated"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/passkeys/add/begin"));
      expect "session-context enabled but gated"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/session/context"));
      expect "onboarding not enabled by passkey-add"
        (String.starts_with ~prefix:"HTTP/1.1 404" (request port "/onboarding"));
      let first_session = String.make 64 's' and first_csrf = String.make 64 'c' in
      let second_session = String.make 64 't' and second_csrf = String.make 64 'd' in
      seed_browser_session database ~session:first_session ~csrf:first_csrf
        ~subject:"owner";
      seed_browser_session database ~session:second_session ~csrf:second_csrf
        ~subject:"owner";
      let post session csrf path fields =
        request port ~method_:"POST" path
          ~headers:["Origin", "https://id.proof.example";
                    "Content-Type", "application/json";
                    "Cookie", "__Host-id_session=" ^ session ^
                      "; __Host-id_csrf=" ^ csrf]
          ~body:(Yojson.Safe.to_string (`Assoc
            (("csrf", `String csrf) ::
             List.map (fun (key, value) -> key, `String value) fields))) in
      let anonymous_clock = clock_floor database in
      expect "unknown session cannot begin passkey addition"
        (String.starts_with ~prefix:"HTTP/1.1 403"
          (post (String.make 64 'z') first_csrf "/passkeys/add/begin" []));
      expect "unknown session leaves durable clock unchanged"
        (anonymous_clock = clock_floor database);
      for _ = 1 to 20 do
        let begun = post first_session first_csrf "/passkeys/add/begin" [] in
        expect "session permits bounded passkey attempt"
          (String.starts_with ~prefix:"HTTP/1.1 200" begun);
        let begun = response_body begun in
        expect "session can cancel pending passkey attempt"
          (String.starts_with ~prefix:"HTTP/1.1 200"
            (post first_session first_csrf "/passkeys/add/cancel"
              ["operation", json_field begun "operation";
               "binding", json_field begun "binding"]))
      done;
      expect "twenty-first attempt of first session is rate limited"
        (String.starts_with ~prefix:"HTTP/1.1 429"
          (post first_session first_csrf "/passkeys/add/begin" []));
      expect "second session has an independent limit"
        (String.starts_with ~prefix:"HTTP/1.1 200"
          (post second_session second_csrf "/passkeys/add/begin" [])));
    let socket = Filename.concat (Filename.dirname database) "r" in
    let uid = string_of_int (Unix.geteuid ()) in
    let other_uid = string_of_int (Unix.geteuid () + 1) in
    let prepared = ref None in
    with_server
      ~mode:[ "--replacement-socket"; "owner"; socket; uid; other_uid ]
      Sys.argv.(1) database (fun port ->
        wait_socket socket;
        expect "replacement listener created"
          (Sys.file_exists socket);
        expect "replacement socket mode is private"
          ((Unix.stat socket).Unix.st_perm = 0o600);
        expect "replacement status without operation refused"
          (String.starts_with ~prefix:"HTTP/1.1 403"
             (request_replacement socket));
        let response = request_replacement
          ~route:"/replacement/prepare" socket in
        expect "operator can prepare replacement"
          (String.starts_with ~prefix:"HTTP/1.1 200" response);
        prepared :=
          (match Yojson.Safe.Util.member "operationId" (response_json response) with
           | `String id -> Some id
           | _ -> fail "replacement prepare returned no operation ID");
        expect "replacement does not expose enrolment"
          (String.starts_with ~prefix:"HTTP/1.1 404"
             (request port "/enrolment")));
    expect "replacement socket removed on shutdown" (not (Sys.file_exists socket));
    with_server
      ~mode:[ "--replacement-socket"; "owner"; socket; other_uid; uid ]
      Sys.argv.(1) database (fun _ ->
        wait_socket socket;
        expect "browser peer cannot prepare replacement"
          (String.starts_with ~prefix:"HTTP/1.1 403"
             (request_replacement ~route:"/replacement/prepare" socket)));
    with_server
      ~mode:[ "--replacement-socket"; "owner"; socket; uid; other_uid ]
      Sys.argv.(1) database (fun _ ->
        wait_socket socket;
        let id = match !prepared with
          | Some id -> id | None -> fail "missing prepared replacement" in
        let response = request_replacement
          ~body:(Yojson.Safe.to_string (`Assoc ["operationId", `String id]))
          socket in
        expect "prepared replacement has terminal status after restart"
          (String.starts_with ~prefix:"HTTP/1.1 200" response);
        let json = response_json response in
        expect "shutdown invalidates prepared replacement"
          (Yojson.Safe.Util.member "status" json = `String "terminal"
           && Yojson.Safe.Util.member "reason" json = `String "cancelled"));
    let before = Digest.file database in
    expect_startup_refusal ~issuer:"http://id.proof.example" Sys.argv.(1) database;
    expect_startup_refusal ~mode:[ "--runner-profile"; database ^ ".missing" ]
      Sys.argv.(1) database;
    expect_startup_refusal
      ~mode:[ "--replacement-socket"; "owner"; socket; "bad-uid"; uid ]
      Sys.argv.(1) database;
    expect_startup_refusal ~mode:[ "--enrolment" ] Sys.argv.(1)
      (database ^ ".absent");
    expect "refused startups did not rewrite the database"
      (Digest.file database = before));
  with_database (fun database ->
    expect_startup_refusal ~mode:[ "--enrolment" ] Sys.argv.(1) database);
  print_endline
    (if private_profile_tests then
       "loopback HTTP boundary: profile and refusal checks passed"
     else
       "loopback HTTP boundary: default and refusal checks passed; private profiles run in checkout CI")
