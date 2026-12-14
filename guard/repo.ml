let run_capture prog args =
  let argv = Array.of_list (prog :: args) in
  match Unix.open_process_args_in prog argv with
  | exception Unix.Unix_error (err, _, _) ->
    Error (Printf.sprintf "cannot run %s: %s" prog (Unix.error_message err))
  | ic ->
    let buffer = Buffer.create 256 in
    let rec drain () =
      match input_line ic with
      | line ->
        if Buffer.length buffer > 0 then Buffer.add_char buffer '\n';
        Buffer.add_string buffer line;
        drain ()
      | exception End_of_file -> ()
    in
    drain ();
    (match Unix.close_process_in ic with
     | Unix.WEXITED 0 -> Ok (String.trim (Buffer.contents buffer))
     | Unix.WEXITED code ->
       Error (Printf.sprintf "%s exited with code %d" prog code)
     | Unix.WSIGNALED n | Unix.WSTOPPED n ->
       Error (Printf.sprintf "%s was interrupted by signal %d" prog n))

let rec ancestors directory =
  let parent = Filename.dirname directory in
  if parent = directory then [ directory ] else directory :: ancestors parent

(* The suite may run from a build sandbox, whose own marker files stop git's
   upward walk short. Asking from each ancestor in turn, nearest first, gets
   the answer from the first directory that really is inside the repository. *)
let git args =
  let start = match Sys.getcwd () with dir -> dir | exception Sys_error _ -> "." in
  let rec attempt last_error = function
    | [] -> Error (Option.value last_error ~default:"no directory to ask from")
    | directory :: rest -> (
      match run_capture "git" (("-C" :: directory :: args)) with
      | Ok answer -> Ok answer
      | Error msg -> attempt (Some msg) rest)
  in
  attempt None (ancestors start)

let root () =
  match git [ "rev-parse"; "--path-format=absolute"; "--git-common-dir" ] with
  | Error msg -> Error ("cannot locate the repository root: " ^ msg)
  | Ok git_dir -> Ok (Filename.dirname git_dir)

let worktree_root () =
  match git [ "rev-parse"; "--show-toplevel" ] with
  | Error msg -> Error ("cannot locate the working tree root: " ^ msg)
  | Ok path -> Ok path

let current_branch () =
  match git [ "rev-parse"; "--abbrev-ref"; "HEAD" ] with
  | Error msg -> Error ("cannot determine the current branch: " ^ msg)
  | Ok name -> Ok name

let current_commit () =
  match git [ "rev-parse"; "HEAD" ] with
  | Error msg -> Error ("cannot determine the current commit: " ^ msg)
  | Ok sha -> Ok sha

let branch_exists name =
  match git [ "rev-parse"; "--verify"; "--quiet"; "refs/heads/" ^ name ] with
  | Ok _ -> true
  | Error _ -> false

let commit_of_branch name = git [ "rev-parse"; "--verify"; "--quiet"; "refs/heads/" ^ name ]

(* Opening a directory succeeds on Linux and its length reads as zero, so a
   plain [open_in_bin] would answer [Ok ""] for one — an empty file and a
   directory would be indistinguishable, and every check that looks for the
   absence of a needle would pass on a path it never read. The kind is
   therefore established first, and the read itself reports rather than raises
   (Law #5), naming the path that triggered it. *)
let read_file path =
  match Unix.stat path with
  | exception Unix.Unix_error (err, _, _) ->
    Error (Printf.sprintf "cannot read %s: %s" path (Unix.error_message err))
  | { Unix.st_kind = Unix.S_REG; _ } -> (
    match open_in_bin path with
    | exception Sys_error msg -> Error msg
    | ic ->
      Fun.protect
        ~finally:(fun () -> try close_in ic with Sys_error _ -> ())
        (fun () ->
          match really_input_string ic (in_channel_length ic) with
          | content -> Ok content
          | exception (Sys_error _ | End_of_file) ->
            Error (Printf.sprintf "cannot read %s: unreadable content" path)))
  | { Unix.st_kind = kind; _ } ->
    let what =
      match kind with
      | Unix.S_DIR -> "a directory"
      | Unix.S_LNK -> "a broken symbolic link"
      | Unix.S_CHR | Unix.S_BLK -> "a device"
      | Unix.S_FIFO -> "a named pipe"
      | Unix.S_SOCK -> "a socket"
      | Unix.S_REG -> "a regular file"
    in
    Error (Printf.sprintf "cannot read %s: it is %s, not a regular file" path what)
