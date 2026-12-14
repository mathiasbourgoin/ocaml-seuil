let fail message = failwith ("mutation CLI output: " ^ message)

let rec remove_tree path =
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ()
  | { Unix.st_kind = Unix.S_DIR; _ } ->
      Array.iter (fun name -> remove_tree (Filename.concat path name))
        (Sys.readdir path);
      Unix.rmdir path
  | _ -> Unix.unlink path

let full_nonblocking_pipe () =
  let reader, writer = Unix.pipe () in
  Unix.set_nonblock writer;
  let chunk = Bytes.make 4096 'x' in
  let rec fill () =
    match Unix.write writer chunk 0 (Bytes.length chunk) with
    | 0 -> fail "pipe did not accept a write"
    | _ -> fill ()
    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> ()
  in
  fill ();
  (reader, writer)

let read_available fd =
  Unix.set_nonblock fd;
  let output = Buffer.create 64 in
  let chunk = Bytes.create 128 in
  let rec read () =
    match Unix.read fd chunk 0 (Bytes.length chunk) with
    | 0 -> Buffer.contents output
    | count -> Buffer.add_subbytes output chunk 0 count; read ()
    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) ->
        Buffer.contents output
  in
  read ()

let waitpid_bounded pid =
  let deadline = Unix.gettimeofday () +. 30. in
  let rec poll () =
    match Unix.waitpid [ Unix.WNOHANG ] pid with
    | 0, _ when Unix.gettimeofday () < deadline ->
        ignore (Unix.select [] [] [] 0.05);
        poll ()
    | 0, _ ->
        (try Unix.kill pid Sys.sigkill with Unix.Unix_error (Unix.ESRCH, _, _) -> ());
        ignore (Unix.waitpid [] pid);
        fail "self-check timed out"
    | _, status -> status
  in
  poll ()

let () =
  let scratch = Filename.temp_dir "seuil-mutation-cli-output-" "" in
  Fun.protect
    ~finally:(fun () -> remove_tree scratch)
    (fun () ->
      let reader, writer = full_nonblocking_pipe () in
      let stderr_reader, stderr_writer = Unix.pipe () in
      Unix.set_close_on_exec reader;
      Unix.set_close_on_exec stderr_reader;
      Unix.set_close_on_exec writer;
      Unix.set_close_on_exec stderr_writer;
      let executable =
        Filename.concat (Filename.dirname Sys.executable_name) "check_mutation.exe"
      in
      let environment =
        Array.to_list (Unix.environment ())
        |> List.filter (fun entry ->
             not (String.starts_with ~prefix:"TMPDIR=" entry))
        |> fun entries -> Array.of_list (("TMPDIR=" ^ scratch) :: entries)
      in
      let pid =
        Unix.create_process_env executable
          [| executable; "--self-check" |] environment Unix.stdin writer
          stderr_writer
      in
      Unix.close writer;
      Unix.close stderr_writer;
      let status = waitpid_bounded pid in
      let stderr = read_available stderr_reader in
      Unix.close stderr_reader;
      Unix.close reader;
      if status <> Unix.WEXITED 1 then fail "full stdout did not exit 1";
      if stderr <> "mutation output unavailable\n" then
        fail "full stdout did not report its fixed error";
      if Sys.readdir scratch <> [||] then
        fail "self-check left a temporary project after output failure")
