(* A compile-fail fixture, its control and the judgement of a compiler's
   output — the reading half of the compile-fail rules, kept apart from the
   driver so the suite can put it to fixtures planted to be unreadable, to
   outputs missing one element or the other, and to the real thing. *)

let marker = "(* forbidden: "

type forbidden = { line : int; identifier : string; text : string }

type unreadable =
  | No_forbidden_line of { file : string }
  | Several_forbidden_lines of { file : string; lines : int list }
  | Unnamed_forbidden_line of { file : string; line : int }

let find_sub haystack needle =
  let n = String.length needle and h = String.length haystack in
  let rec go i =
    if i + n > h then None
    else if String.sub haystack i n = needle then Some i
    else go (i + 1)
  in
  go 0

(* The identifier between the marker and the comment's close, trimmed, or
   [None] when the marker does not occur on the line. *)
let marked line =
  match find_sub line marker with
  | None -> None
  | Some at ->
    let after = String.sub line (at + String.length marker)
        (String.length line - at - String.length marker) in
    let named =
      match find_sub after "*)" with
      | Some close -> String.sub after 0 close
      | None -> after
    in
    Some (String.trim named)

let forbidden ~file text =
  let lines = String.split_on_char '\n' text in
  let marked_lines =
    List.concat
      (List.mapi
         (fun i line ->
           match marked line with
           | None -> []
           | Some identifier -> [ (i + 1, identifier, line) ])
         lines)
  in
  match marked_lines with
  | [] -> Error (No_forbidden_line { file })
  | [ (line, "", _) ] -> Error (Unnamed_forbidden_line { file; line })
  | [ (line, identifier, text) ] -> Ok { line; identifier; text }
  | several ->
    Error
      (Several_forbidden_lines
         { file; lines = List.map (fun (line, _, _) -> line) several })

let unreadable_message = function
  | No_forbidden_line { file } ->
    Printf.sprintf
      "%s carries no line marked %s<identifier> *): a fixture that forbids \
       nothing has nothing to be refused for and no control to derive"
      file marker
  | Several_forbidden_lines { file; lines } ->
    Printf.sprintf
      "%s carries %d forbidden lines (%s): a fixture forbids exactly one line, \
       so that its control differs from it by that line alone"
      file (List.length lines)
      (String.concat ", " (List.map string_of_int lines))
  | Unnamed_forbidden_line { file; line } ->
    Printf.sprintf
      "%s line %d is marked forbidden but names no identifier: the marker must \
       say what the compiler's refusal has to mention"
      file line

let control forbidden text =
  String.split_on_char '\n' text
  |> List.filteri (fun i _ -> i + 1 <> forbidden.line)
  |> String.concat "\n"

type location = { path : string; first : int; last : int }

(* [File "<path>", line <n>...] or [File "<path>", lines <n>-<m>...], and
   nothing that does not start that way. *)
let location_of_line line =
  let prefix = "File \"" in
  match find_sub line prefix with
  | Some 0 -> (
    let rest = String.sub line 6 (String.length line - 6) in
    match String.index_opt rest '"' with
    | None -> None
    | Some close -> (
      let path = String.sub rest 0 close in
      let after = String.sub rest (close + 1) (String.length rest - close - 1) in
      (* A run of digits and what follows it — or nothing, when there is no
         run or it does not fit an [int]: a header the reader cannot number
         is not a header, not an exception. *)
      let digits s =
        let rec go i = if i < String.length s && s.[i] >= '0' && s.[i] <= '9' then go (i + 1) else i in
        let stop = go 0 in
        match int_of_string_opt (String.sub s 0 stop) with
        | Some n when stop > 0 -> Some (n, String.sub s stop (String.length s - stop))
        | _ -> None
      in
      let starts s p =
        String.length s >= String.length p && String.sub s 0 (String.length p) = p
      in
      let strip s p = String.sub s (String.length p) (String.length s - String.length p) in
      if starts after ", lines " then
        match digits (strip after ", lines ") with
        | Some (first, tail) when starts tail "-" -> (
          match digits (strip tail "-") with
          | Some (last, _) -> Some { path; first; last }
          | None -> None)
        | _ -> None
      else if starts after ", line " then
        match digits (strip after ", line ") with
        | Some (n, _) -> Some { path; first = n; last = n }
        | None -> None
      else None))
  | _ -> None

let locations output =
  String.split_on_char '\n' output |> List.filter_map location_of_line

(* What continues an identifier on either side. A dot does not: it is the
   module path before a name, so [granted_to] is bounded inside
   [Proof.granted_to] exactly as it is on its own. *)
let is_word_char c =
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
  || c = '_' || c = '\''

let names output ~identifier =
  let n = String.length identifier and h = String.length output in
  let bounded i =
    (i = 0 || not (is_word_char output.[i - 1]))
    && (i + n = h || not (is_word_char output.[i + n]))
  in
  let rec go i =
    if n = 0 || i + n > h then false
    else if String.sub output i n = identifier && bounded i then true
    else go (i + 1)
  in
  go 0

type verdict =
  | Refused_as_expected
  | Compiled
  | Refused_for_another_reason of string list

let judge ~file forbidden ~compiled output =
  if compiled then Compiled
  else
    let located =
      List.exists
        (fun location ->
          Filename.basename location.path = Filename.basename file
          && location.first <= forbidden.line
          && forbidden.line <= location.last)
        (locations output)
    in
    let reasons =
      (if names output ~identifier:forbidden.identifier then []
       else
         [
           Printf.sprintf "the output does not name the identifier %s"
             forbidden.identifier;
         ])
      @
      if located then []
      else
        [
          Printf.sprintf "the output does not locate the refusal at %s line %d"
            (Filename.basename file) forbidden.line;
        ]
    in
    match reasons with [] -> Refused_as_expected | reasons -> Refused_for_another_reason reasons

let verdict_message ~file = function
  | Refused_as_expected ->
    Printf.sprintf
      "%s: refused, naming the forbidden identifier at the forbidden line" file
  | Compiled ->
    Printf.sprintf
      "%s: the fixture compiled, so the guarantee it asserts is gone — the \
       forbidden line type-checks against the library as built"
      file
  | Refused_for_another_reason reasons ->
    Printf.sprintf
      "%s: refused, but not for the forbidden line: %s" file
      (String.concat "; " reasons)

let exit_compiled = 0
let exit_refused = 1
let exit_unusable = 2

type termination = Exited of int | Signaled of int

(* The signal by the name a reader knows it under, since the runtime numbers
   the portable ones negatively and [-7] says nothing to anyone. *)
let signal_name signal =
  let known =
    [ (Sys.sigkill, "SIGKILL"); (Sys.sigsegv, "SIGSEGV"); (Sys.sigabrt, "SIGABRT");
      (Sys.sigterm, "SIGTERM"); (Sys.sigint, "SIGINT"); (Sys.sigbus, "SIGBUS");
      (Sys.sigill, "SIGILL"); (Sys.sigfpe, "SIGFPE"); (Sys.sigpipe, "SIGPIPE");
      (Sys.sighup, "SIGHUP"); (Sys.sigquit, "SIGQUIT"); (Sys.sigalrm, "SIGALRM");
      (Sys.sigxcpu, "SIGXCPU"); (Sys.sigxfsz, "SIGXFSZ") ]
  in
  match List.assoc_opt signal known with
  | Some name -> name
  | None -> Printf.sprintf "signal %d" signal

(* Everything below touches the file system or a process, and each of those
   calls has a failure the runtime reports by raising. This is the one place
   they are turned back into values: a [Sys_error] carries the path and the
   cause already, a [Unix_error] is spelled out the same way, and a file that
   ends before its declared length is said to have. Nothing else is caught —
   an exception that is not one of these is not a system failure and would be
   wrong to report as one. *)
let attempt f =
  match f () with
  | value -> Ok value
  | exception Sys_error message -> Error message
  | exception Unix.Unix_error (error, call, argument) ->
    Error
      (Printf.sprintf "%s%s: %s" call
         (if argument = "" then "" else " " ^ argument)
         (Unix.error_message error))
  | exception End_of_file -> Error "the file ended before its declared length"

(* Best-effort, and deliberately so: the directory is scratch space whose
   removal can change nothing about the judgement already made, so a removal
   that fails leaves the directory behind rather than turning a verdict into
   an error. *)
let rec remove_tree path =
  match Unix.lstat path with
  | exception Unix.Unix_error _ -> ()
  | { Unix.st_kind = Unix.S_DIR; _ } -> (
    (match Sys.readdir path with
    | entries -> Array.iter (fun entry -> remove_tree (Filename.concat path entry)) entries
    | exception Sys_error _ -> ());
    match Unix.rmdir path with () -> () | exception Unix.Unix_error _ -> ())
  | _ -> ( match Unix.unlink path with () -> () | exception Unix.Unix_error _ -> ())

(* Every error names the path. The runtime's own messages do when the file
   could not be opened and do not when it was opened and then could not be
   read — a directory opens and then has no length — so the name is put in
   front of the ones that lack it rather than in front of all of them. *)
let read path =
  attempt (fun () ->
      (match Unix.stat path with
      | { Unix.st_kind = Unix.S_DIR; _ } ->
        raise (Sys_error (path ^ ": is a directory, not a file"))
      | _ -> ());
      let ic = open_in_bin path in
      Fun.protect
        ~finally:(fun () -> close_in_noerr ic)
        (fun () -> really_input_string ic (in_channel_length ic)))
  |> Result.map_error (fun message ->
         if String.starts_with ~prefix:path message then message
         else path ^ ": " ^ message)

(* [waitpid] interrupted by a signal delivered to this process is retried;
   the child is still there to be waited for. *)
let rec wait pid =
  match Unix.waitpid [] pid with
  | _, status -> status
  | exception Unix.Unix_error (Unix.EINTR, _, _) -> wait pid

let termination_of = function
  | Unix.WEXITED code -> Exited code
  | Unix.WSIGNALED signal | Unix.WSTOPPED signal -> Signaled signal

(* Run [program] to completion with both streams captured together into a
   file under [scratch]. Dune's own markers are dropped from the environment
   so the compiler runs as a compiler and not as a step of the build that
   spawned it. Three things can fail and each is an [Error] of its own: the
   capture file cannot be opened, the program cannot be started — named,
   since that is the compiler the caller asked for — and what it wrote cannot
   be read back. *)
let run ~scratch program arguments =
  let environment =
    Unix.environment () |> Array.to_list
    |> List.filter (fun binding ->
           let name =
             match String.index_opt binding '=' with
             | Some i -> String.sub binding 0 i
             | None -> binding
           in
           not
             (name = "INSIDE_DUNE" || name = "DUNE_SANDBOX"
            || name = "DUNE_BUILD_DIR"))
    |> Array.of_list
  in
  let output = Filename.concat scratch "output.log" in
  let opened =
    attempt (fun () ->
        Unix.openfile output [ Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC ] 0o600)
  in
  Result.bind opened (fun fd ->
      let ended =
        Fun.protect
          ~finally:(fun () -> try Unix.close fd with Unix.Unix_error _ -> ())
          (fun () ->
            attempt (fun () ->
                wait
                  (Unix.create_process_env program
                     (Array.of_list (program :: arguments))
                     environment Unix.stdin fd fd)))
        |> Result.map_error (fun message -> program ^ ": " ^ message)
      in
      Result.bind ended (fun status ->
          Result.map (fun captured -> (termination_of status, captured)) (read output)))

let compile ?scratch ~compiler ~against source =
  let scratch =
    match scratch with Some directory -> directory | None -> Filename.get_temp_dir_name ()
  in
  match
    attempt (fun () ->
        let directory = Filename.temp_file ~temp_dir:scratch "seuil-compile-fail" "" in
        Sys.remove directory;
        Unix.mkdir directory 0o700;
        directory)
  with
  | Error message -> Error ("no working directory for the compiler: " ^ message)
  | Ok directory ->
    Fun.protect
      ~finally:(fun () -> remove_tree directory)
      (fun () ->
        let object_file =
          Filename.concat directory
            (Filename.remove_extension (Filename.basename source) ^ ".cmo")
        in
        run ~scratch:directory compiler
          [ "-c"; "-w"; "-a"; "-I"; against; "-o"; object_file; source ])
