module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema

let fail message = failwith message
let expect label ok = if not ok then fail label

let with_database f =
  let path = Filename.temp_file "seuil-id-http-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter
        (fun suffix ->
          let file = path ^ suffix in
          if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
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
       | Error e -> fail (Connection.error_message e));
      f path)

let unused_port () =
  let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
    Unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
    match Unix.getsockname socket with
    | Unix.ADDR_INET (_, port) -> port
    | _ -> fail "loopback port allocation")

let wait_ready fd pid =
  let deadline = Unix.gettimeofday () +. 10. in
  let buffer = Buffer.create 128 in
  let chunk = Bytes.create 256 in
  let rec loop () =
    let remaining = deadline -. Unix.gettimeofday () in
    if remaining <= 0. then fail "loopback readiness timeout";
    (match Unix.waitpid [ Unix.WNOHANG ] pid with
     | 0, _ -> ()
     | _ -> fail "loopback exited before readiness");
    let readable, _, _ = Unix.select [ fd ] [] [] remaining in
    if readable = [] then loop ()
    else
      let count = Unix.read fd chunk 0 (Bytes.length chunk) in
      if count = 0 then fail "loopback closed readiness stream"
      else (
        Buffer.add_subbytes buffer chunk 0 count;
        if String.contains (Buffer.contents buffer) '\n' then
          expect "loopback readiness record"
            (String.starts_with ~prefix:"seuil-id-loopback: ready\n"
               (Buffer.contents buffer))
        else loop ())
  in
  loop ()

let request port ?(host = "") path =
  let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
    Unix.connect socket (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
    Unix.setsockopt_float socket Unix.SO_RCVTIMEO 5.;
    let host = if host = "" then Printf.sprintf "127.0.0.1:%d" port else host in
    let wire = Printf.sprintf
      "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
      path host in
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

let with_server executable database f =
  let port = unused_port () in
  let read_fd, write_fd = Unix.pipe () in
  let null_fd = Unix.openfile "/dev/null" [ Unix.O_WRONLY ] 0 in
  let argv =
    [| executable; database; "https://id.proof.example"; "id.proof.example";
       "127.0.0.1"; string_of_int port |]
  in
  let pid =
    try Unix.create_process executable argv Unix.stdin null_fd write_fd
    with error ->
      Unix.close read_fd;
      Unix.close write_fd;
      Unix.close null_fd;
      raise error
  in
  Unix.close write_fd;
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
  Fun.protect
    ~finally:(fun () ->
      (try Unix.kill pid Sys.sigterm with Unix.Unix_error _ -> ());
      (try reap (Unix.gettimeofday () +. 2.)
       with Unix.Unix_error (Unix.ECHILD, _, _) -> ());
      Unix.close read_fd)
    (fun () -> wait_ready read_fd pid; f port)

let () =
  if Array.length Sys.argv <> 2 then fail "loopback executable argument";
  with_database (fun database ->
    with_server Sys.argv.(1) database (fun port ->
      let check path expected =
        expect (path ^ " status")
          (String.starts_with ~prefix:expected (request port path))
      in
      check "/login" "HTTP/1.1 200";
      check "/whoami" "HTTP/1.1 401";
      check "/onboarding" "HTTP/1.1 404";
      expect "wrong Host is rejected"
        (String.starts_with ~prefix:"HTTP/1.1 400"
           (request port ~host:"outside.example" "/login"))));
  print_endline "loopback HTTP boundary: 4 checks passed"
