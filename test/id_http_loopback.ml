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
      expect "onboarding page enabled"
        (String.starts_with ~prefix:"HTTP/1.1 200" (request port "/onboarding"));
      expect "onboarding script enabled"
        (String.starts_with ~prefix:"HTTP/1.1 200" (request port "/onboarding.js"));
      expect "enrolment not enabled by onboarding"
        (String.starts_with ~prefix:"HTTP/1.1 404" (request port "/enrolment"));
      expect "onboarding POST without origin refused"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/onboarding/begin")));
    with_server ~mode:[ "--passkey-add"; "owner" ] Sys.argv.(1) database (fun port ->
      expect "passkey-add route enabled but gated"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/passkeys/add/begin"));
      expect "session-context enabled but gated"
        (String.starts_with ~prefix:"HTTP/1.1 403"
           (request port ~method_:"POST" "/session/context"));
      expect "onboarding not enabled by passkey-add"
        (String.starts_with ~prefix:"HTTP/1.1 404" (request port "/onboarding")));
    let socket = Filename.concat (Filename.dirname database) "r" in
    let uid = string_of_int (Unix.geteuid ()) in
    let other_uid = string_of_int (Unix.geteuid () + 1) in
    seed_replacement database;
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
