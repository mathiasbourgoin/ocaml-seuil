let fail message = failwith ("CLI output: " ^ message)

let read_all fd =
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
    let output = Buffer.create 64 in
    let chunk = Bytes.create 128 in
    let rec read () =
      match Unix.read fd chunk 0 (Bytes.length chunk) with
      | 0 -> ()
      | count -> Buffer.add_subbytes output chunk 0 count; read ()
    in
    read ();
    Buffer.contents output)

let fill_nonblocking_pipe writer =
  Unix.set_nonblock writer;
  let chunk = Bytes.make 4096 'x' in
  let rec fill () =
    match Unix.write writer chunk 0 (Bytes.length chunk) with
    | 0 -> fail "pipe did not accept a write"
    | _ -> fill ()
    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> ()
  in
  fill ()

let check_failure ?(blocked_stderr = false) ~case ~nonblocking () =
  let reader, writer = Unix.pipe () in
  if not nonblocking then Unix.close reader;
  let stderr_reader, stderr_writer = Unix.pipe () in
  let pid = Unix.fork () in
  if pid = 0 then (
    Unix.close stderr_reader;
    if nonblocking then Unix.close reader;
    if blocked_stderr then fill_nonblocking_pipe stderr_writer;
    Unix.dup2 stderr_writer Unix.stderr;
    Unix.close stderr_writer;
    if nonblocking then fill_nonblocking_pipe writer;
    Unix.dup2 writer Unix.stdout;
    Unix.close writer;
    (* A mutant that removes deliver's ignore must die from SIGPIPE in the
       closed-reader case. The full pipe exercises nonblocking output. *)
    Sys.set_signal Sys.sigpipe Sys.Signal_default;
    exit (Seuil_id_store.Cli_output.deliver_secret "synthetic-test-secret"));
  Unix.close writer;
  Unix.close stderr_writer;
  let stderr, status =
    if blocked_stderr then (
      let status = snd (Unix.waitpid [] pid) in
      Unix.close stderr_reader;
      ("", status))
    else
      let stderr = read_all stderr_reader in
      let status = snd (Unix.waitpid [] pid) in
      (stderr, status)
  in
  if nonblocking then Unix.close reader;
  if not blocked_stderr && stderr <> "Issue indeterminate\n" then
    fail (case ^ ": write failure was not reported as indeterminate");
  match status with
  | Unix.WEXITED 1 -> ()
  | Unix.WEXITED code ->
      fail (Printf.sprintf "%s: exit %d, expected 1" case code)
  | Unix.WSIGNALED signal ->
      fail (Printf.sprintf "%s: signal %d, expected exit 1" case signal)
  | Unix.WSTOPPED signal ->
      fail (Printf.sprintf "%s: stopped by signal %d" case signal)

let check_success () =
  let reader, writer = Unix.pipe () in
  let pid = Unix.fork () in
  if pid = 0 then (
    Unix.close reader;
    Unix.dup2 writer Unix.stdout;
    Unix.close writer;
    exit (Seuil_id_store.Cli_output.deliver_secret "synthetic-test-secret"));
  Unix.close writer;
  let output = read_all reader in
  let status = snd (Unix.waitpid [] pid) in
  if output <> "synthetic-test-secret\n" then
    fail "successful delivery did not write the synthetic secret";
  match status with
  | Unix.WEXITED 0 -> ()
  | _ -> fail "successful delivery did not exit 0"

let check_status ~full_stdout =
  let reader, writer = Unix.pipe () in
  let stderr_reader, stderr_writer = Unix.pipe () in
  let pid = Unix.fork () in
  if pid = 0 then (
    Unix.close reader;
    Unix.close stderr_reader;
    Unix.dup2 stderr_writer Unix.stderr;
    Unix.close stderr_writer;
    if full_stdout then fill_nonblocking_pipe writer;
    Unix.dup2 writer Unix.stdout;
    Unix.close writer;
    exit (Seuil_id_store.Cli_output.success "synthetic-status"));
  Unix.close writer;
  Unix.close stderr_writer;
  let output = if full_stdout then "" else read_all reader in
  let stderr = read_all stderr_reader in
  let status = snd (Unix.waitpid [] pid) in
  if full_stdout then Unix.close reader;
  if full_stdout then (
    if stderr <> "Output indeterminate\n" || status <> Unix.WEXITED 1 then
      fail "status write failure did not exit 1")
  else if output <> "synthetic-status\n" || stderr <> ""
          || status <> Unix.WEXITED 0 then
    fail "successful status did not write its line and exit 0"

let () =
  check_success ();
  check_failure ~case:"closed stdout" ~nonblocking:false ();
  check_failure ~case:"full nonblocking stdout" ~nonblocking:true ();
  check_failure ~case:"full stdout and stderr" ~nonblocking:true
    ~blocked_stderr:true ();
  check_status ~full_stdout:false;
  check_status ~full_stdout:true
