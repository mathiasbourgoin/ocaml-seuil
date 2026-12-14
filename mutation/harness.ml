type phase = Build | Test

let phase_to_string = function Build -> "build" | Test -> "test"

type runner = phase -> string -> int

let evaluate ~runner mutant =
  let build_exit = runner Build mutant in
  let test_exit = if build_exit = 0 then Some (runner Test mutant) else None in
  { Outcome.mutant; build_exit; test_exit }

let evaluate_all ~runner mutants = List.map (evaluate ~runner) mutants

type deadline = { started : float; expires : float; ceiling : float }

type execution_error =
  | Deadline_expired of {
      phase : phase;
      mutant : string;
      elapsed : float;
      ceiling : float;
    }
  | Execution_failed of { phase : phase; mutant : string; message : string }

type bounded_runner = phase -> string -> (int, execution_error) result

let deadline_after ~seconds =
  let started = Unix.gettimeofday () in
  let expires = started +. seconds in
  if not (Float.is_finite seconds && seconds >= 0. && Float.is_finite expires)
  then Error "a mutation deadline must be finite and non-negative"
  else Ok { started; expires; ceiling = seconds }

let execution_error_message = function
  | Deadline_expired { phase; mutant; elapsed; ceiling } ->
    Printf.sprintf
      "Undecided: %s for %s exceeded the shared deadline (%.3fs, ceiling %.3fs). \
       The incomplete invocation is not a mutant outcome: narrow the mutated \
       surface, or speed up the suite."
      (phase_to_string phase)
      (if mutant = "" then "initial instrumentation" else mutant) elapsed ceiling
  | Execution_failed { phase; mutant; message } ->
    Printf.sprintf "Undecided: %s for %s could not complete: %s"
      (phase_to_string phase)
      (if mutant = "" then "initial instrumentation" else mutant) message

let evaluate_bounded ~runner mutant =
  match runner Build mutant with
  | Error error -> Error error
  | Ok build_exit when build_exit <> 0 ->
    Ok { Outcome.mutant; build_exit; test_exit = None }
  | Ok build_exit -> (
    match runner Test mutant with
    | Error error -> Error error
    | Ok test_exit ->
      Ok { Outcome.mutant; build_exit; test_exit = Some test_exit })

let evaluate_all_bounded ~runner mutants =
  let rec collect reversed = function
    | [] -> Ok (List.rev reversed)
    | mutant :: rest -> (
      match evaluate_bounded ~runner mutant with
      | Error error -> Error error
      | Ok evaluation -> collect (evaluation :: reversed) rest)
  in
  collect [] mutants

(* --- reading identifiers ------------------------------------------------- *)

let is_digit c = c >= '0' && c <= '9'

(* An identifier character, in the sense that matters here: a mutant named
   [mutated:7] must not be found inside [unmutated:7]. *)
let is_identifier_char c =
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || is_digit c || c = '_'
  || c = '\'' || c = '.'

let strip_suffix suffix name =
  let n = String.length name and s = String.length suffix in
  if n >= s && String.sub name (n - s) s = suffix then
    Some (String.sub name 0 (n - s))
  else None

let strip_prefix prefix name =
  let n = String.length name and p = String.length prefix in
  if n >= p && String.sub name 0 p = prefix then Some (String.sub name p (n - p))
  else None

(* The name mutaml gives a mutant is the source's path {e under the build
   context}, extension removed: [lib/seuil:0], not [seuil:0]. The difference
   is not cosmetic. MUTAML_MUTANT is compared against that exact string at run
   time, so a harness naming the module alone selects nothing: every mutant of
   every module below the project root builds cleanly, runs the suite with no
   mutation active, and is recorded SURVIVED. The gate then reports a score
   computed from runs in which nothing was ever mutated — the one way a
   mutation harness can be wrong without saying so. *)
let name_under ~build_context ~suffixes path =
  let relative =
    match strip_prefix (build_context ^ Filename.dir_sep) path with
    | Some rest -> rest
    | None -> path
  in
  List.fold_left
    (fun found suffix ->
      match found with Some _ -> found | None -> strip_suffix suffix relative)
    None suffixes

let number_at text i =
  let j = ref i and value = ref 0 in
  while !j < String.length text && is_digit text.[!j] do
    value := (!value * 10) + (Char.code text.[!j] - Char.code '0');
    incr j
  done;
  if !j = i then None else Some (!value, !j)

(* Every occurrence of [needle] in [text], as start offsets. *)
let occurrences ~needle text =
  let n = String.length needle and h = String.length text in
  let rec go i acc =
    if i + n > h then List.rev acc
    else if String.sub text i n = needle then go (i + 1) (i :: acc)
    else go (i + 1) acc
  in
  if n = 0 then [] else go 0 []

let identifiers stem numbers =
  numbers |> List.sort_uniq Stdlib.compare
  |> List.map (fun n -> Printf.sprintf "%s:%d" stem n)

let read path =
  match Seuil_guard.Repo.read_file path with
  | Ok content -> Ok content
  | Error msg -> Error msg

let mutants_of_muts_file ~build_context path =
  match name_under ~build_context ~suffixes:[ ".muts" ] path with
  | None -> Error (Printf.sprintf "%s is not a .muts file" path)
  | Some stem -> (
    match read path with
    | Error msg -> Error msg
    | Ok content ->
      let field = "\"number\":" in
      let numbers =
        occurrences ~needle:field content
        |> List.filter_map (fun i ->
               let j = ref (i + String.length field) in
               while !j < String.length content && content.[!j] = ' ' do incr j done;
               match number_at content !j with
               | Some (n, _) -> Some n
               | None -> None)
      in
      Ok (identifiers stem numbers))

let mutants_of_instrumented_source ~build_context path =
  match name_under ~build_context ~suffixes:[ ".pp.ml"; ".ml" ] path with
  | None -> Error (Printf.sprintf "%s is not a preprocessed source" path)
  | Some stem -> (
    match read path with
    | Error msg -> Error msg
    | Ok content ->
      let needle = stem ^ ":" in
      let numbers =
        occurrences ~needle content
        |> List.filter_map (fun i ->
               let preceded_by_identifier =
                 i > 0 && is_identifier_char content.[i - 1]
               in
               if preceded_by_identifier then None
               else
                 match number_at content (i + String.length needle) with
                 | Some (n, stop) ->
                   (* [mutated:12x] is not [mutated:12]. *)
                   if stop < String.length content && is_identifier_char content.[stop]
                   then None
                   else Some n
                 | None -> None)
      in
      Ok (identifiers stem numbers))

(* --- discovery ----------------------------------------------------------- *)

let rec files_under directory =
  match Sys.readdir directory with
  | exception Sys_error _ -> []
  | entries ->
    Array.to_list entries |> List.sort Stdlib.compare
    |> List.concat_map (fun entry ->
           let path = Filename.concat directory entry in
           if Sys.is_directory path then files_under path else [ path ])

let collect reader paths =
  List.fold_left
    (fun acc path ->
      match reader path with Ok ids -> acc @ ids | Error _ -> acc)
    [] paths

let instrumented_sources ~build_context =
  files_under build_context
  |> List.filter (fun path -> Filename.check_suffix path ".pp.ml")

let discover ~build_context =
  let index = Filename.concat build_context "mutaml-mut-files.txt" in
  let from_index =
    match read index with
    | Error _ -> None
    | Ok content ->
      let paths =
        String.split_on_char '\n' content
        |> List.map String.trim
        |> List.filter (fun line -> line <> "")
        |> List.map (fun line ->
               if Filename.is_relative line then Filename.concat build_context line
               else line)
      in
      Some (collect (mutants_of_muts_file ~build_context) paths)
  in
  let mutants =
    match from_index with
    | Some (_ :: _ as mutants) -> mutants
    | Some [] | None ->
      (* dune deletes the .muts files again from lang 3.3 onwards; the
         preprocessed sources it keeps carry the same identifiers. *)
      collect
        (mutants_of_instrumented_source ~build_context)
        (instrumented_sources ~build_context)
  in
  match mutants with
  | [] ->
    Error
      (Printf.sprintf
         "no mutant found under %s: neither mutaml-mut-files.txt nor any \
          preprocessed source names one"
         build_context)
  | mutants -> Ok (List.sort_uniq Stdlib.compare mutants)

(* --- running dune -------------------------------------------------------- *)

(* dune's own markers are dropped from the child's environment: a build
   started from inside this repository's test suite must be a build of the
   throwaway project and not of this one. *)
let inherited_environment extra =
  let dropped = [ "INSIDE_DUNE"; "DUNE_SANDBOX"; "DUNE_BUILD_DIR"; "OCAMLPATH" ] in
  let kept =
    Unix.environment () |> Array.to_list
    |> List.filter (fun binding ->
           let name =
             match String.index_opt binding '=' with
             | Some i -> String.sub binding 0 i
             | None -> binding
           in
           (not (List.mem name dropped))
           && not (List.exists (fun (n, _) -> n = name) extra))
  in
  Array.of_list (kept @ List.map (fun (n, v) -> n ^ "=" ^ v) extra)

let run ~env program arguments =
  let devnull = Unix.openfile "/dev/null" [ Unix.O_WRONLY ] 0o600 in
  let pid =
    Unix.create_process_env program
      (Array.of_list (program :: arguments))
      (inherited_environment env) Unix.stdin devnull devnull
  in
  let status = match Unix.waitpid [] pid with _, status -> status in
  Unix.close devnull;
  match status with
  | Unix.WEXITED code -> code
  | Unix.WSIGNALED n | Unix.WSTOPPED n -> 128 + n

type test_alias = string
type test_scope = Whole_project | Alias of test_alias

let test_alias value =
  let character = function
    | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '-' | '.' -> true
    | _ -> false in
  let segment value = value <> "" && value <> "." && value <> ".."
    && value.[0] <> '-' && String.for_all character value in
  if String.length value <= 256
     && List.for_all segment (String.split_on_char '/' value)
  then Ok value else Error "invalid project-relative mutation test alias"

let dune_arguments_with_scope ~scope ~project = function
  | Build -> [ "build"; "--root"; project; "--instrument-with"; "mutaml" ]
  | Test ->
    let command = match scope with Whole_project -> ["test"]
      | Alias alias -> ["build"; "@" ^ alias] in
    command @ ["--root"; project; "--force"; "--instrument-with"; "mutaml"]

let dune_arguments ~project phase =
  dune_arguments_with_scope ~scope:Whole_project ~project phase

let dune_runner_with_scope ~scope ~dune ~project ~env phase mutant =
  let env = ("MUTAML_MUTANT", mutant) :: env in
  run ~env dune (dune_arguments_with_scope ~scope ~project phase)

let dune_runner ~dune ~project ~env =
  dune_runner_with_scope ~scope:Whole_project ~dune ~project ~env

(* Dune can put a test in a different process group from the command that
   launched it. The session signal below still owns the common case; on Linux
   this snapshot also finds descendants that have left that group. The kernel
   start time prevents a reused PID from redirecting cleanup to another
   process after the snapshot. *)
let proc_stat pid =
  try
    let channel = open_in (Printf.sprintf "/proc/%d/stat" pid) in
    let line =
      Fun.protect ~finally:(fun () -> close_in_noerr channel)
        (fun () -> input_line channel)
    in
    let after_comm = String.rindex line ')' + 2 in
    let fields =
      String.sub line after_comm (String.length line - after_comm)
      |> String.split_on_char ' '
      |> List.filter (fun field -> field <> "")
    in
    match (List.nth_opt fields 1, List.nth_opt fields 19) with
    | Some parent, Some started ->
      Option.map (fun parent -> (parent, started)) (int_of_string_opt parent)
    | _ -> None
  with Sys_error _ | End_of_file | Not_found | Invalid_argument _ -> None

let proc_descendants root =
  let children = Hashtbl.create 32 in
  (try
     Sys.readdir "/proc"
     |> Array.iter (fun name ->
            match int_of_string_opt name with
            | None -> ()
            | Some pid ->
              (match proc_stat pid with
              | Some (parent, started) ->
                Hashtbl.add children parent (pid, started)
              | None -> ()))
   with Sys_error _ -> ());
  let seen = Hashtbl.create 32 in
  let rec collect parent =
    Hashtbl.find_all children parent
    |> List.concat_map (fun (pid, started) ->
           if Hashtbl.mem seen pid then []
           else begin
             Hashtbl.add seen pid ();
             (pid, started) :: collect pid
           end)
  in
  collect root

let rec signal_same_process signal (pid, started) =
  match proc_stat pid with
  | Some (_, current) when current = started ->
    (try Unix.kill pid signal with
    | Unix.Unix_error (Unix.EINTR, _, _) ->
      signal_same_process signal (pid, started)
    | Unix.Unix_error (Unix.ESRCH, _, _) -> ())
  | _ -> ()

(* A disposable session leader owns the command and all descendants that
   inherit its process group. It must receive the parent's permission AFTER
   setsid before spawning anything: expiry before readiness cannot strand a
   descendant between an unsuccessful group signal and killing the leader.
   The leader stays unreaped until group cleanup, preventing PID reuse from
   redirecting a negative-PID signal to an unrelated group. *)
let run_bounded ~deadline ~env ~phase ~mutant program arguments =
  let expired () = Unix.gettimeofday () >= deadline.expires in
  let timeout () =
    Error
      (Deadline_expired
         { phase; mutant; elapsed = Unix.gettimeofday () -. deadline.started;
           ceiling = deadline.ceiling })
  in
  let failed message = Error (Execution_failed { phase; mutant; message }) in
  if expired () then timeout ()
  else
    let descriptors = ref [] in
    let register descriptor = descriptors := descriptor :: !descriptors in
    let close_all () =
      List.iter
        (fun descriptor -> try Unix.close descriptor with Unix.Unix_error _ -> ())
        !descriptors
    in
    Fun.protect ~finally:close_all (fun () ->
        try
          let ready_read, ready_write = Unix.pipe ~cloexec:true () in
          register ready_read; register ready_write;
          let permit_read, permit_write = Unix.pipe ~cloexec:true () in
          register permit_read; register permit_write;
          let result_read, result_write = Unix.pipe ~cloexec:true () in
          register result_read; register result_write;
          let environment = inherited_environment env in
          let argv = Array.of_list (program :: arguments) in
          let worker = Unix.fork () in
          if worker = 0 then begin
            Unix.close ready_read;
            Unix.close permit_write;
            Unix.close result_read;
            let result_channel = Unix.out_channel_of_descr result_write in
            let outcome =
              try
                ignore (Unix.setsid ());
                ignore (Unix.write ready_write (Bytes.of_string "R") 0 1);
                Unix.close ready_write;
                let permission = Bytes.create 1 in
                if Unix.read permit_read permission 0 1 <> 1
                   || Bytes.get permission 0 <> 'P'
                then Error "parent did not permit command dispatch"
                else begin
                  Unix.close permit_read;
                  let devnull = Unix.openfile "/dev/null" [ Unix.O_WRONLY ] 0o600 in
                  Fun.protect ~finally:(fun () -> Unix.close devnull) (fun () ->
                      let command =
                        Unix.create_process_env program argv environment
                          Unix.stdin devnull devnull
                      in
                      let rec reap () =
                        try snd (Unix.waitpid [] command)
                        with Unix.Unix_error (Unix.EINTR, _, _) -> reap ()
                      in
                      match reap () with
                      | Unix.WEXITED code -> Ok code
                      | Unix.WSIGNALED signal | Unix.WSTOPPED signal ->
                        Ok (128 + signal))
                end
              with error -> Error (Printexc.to_string error)
            in
            (try
               Marshal.to_channel result_channel outcome [];
               close_out result_channel
             with _ -> ());
            Unix._exit 0
          end;
          Unix.close ready_write;
          Unix.close permit_read;
          Unix.close result_write;
          (* Remove closed descriptors from the finalizer before another
             operation could reuse their numbers. *)
          descriptors := [ ready_read; permit_write; result_read ];
          let group_ready = ref false in
          let rec signal_owned signal =
            try Unix.kill (if !group_ready then -worker else worker) signal
            with
            | Unix.Unix_error (Unix.EINTR, _, _) -> signal_owned signal
            | Unix.Unix_error (Unix.ESRCH, _, _) -> ()
          in
          let rec reap_worker () =
            try ignore (Unix.waitpid [] worker)
            with Unix.Unix_error (Unix.EINTR, _, _) -> reap_worker ()
          in
          Fun.protect
            ~finally:(fun () ->
              (* No waitpid has reaped the leader yet. These signals cannot
                 target a recycled unrelated PID/group, even on normal exit.
                 The small grace is cleanup, never added execution budget. *)
              let descendants = proc_descendants worker in
              Fun.protect ~finally:reap_worker (fun () ->
                  (* Escalation is a finalizer: a signal or another grace
                     failure must not strand a TERM-ignoring descendant. *)
                  Fun.protect
                    ~finally:(fun () ->
                      let late = proc_descendants worker in
                      signal_owned Sys.sigkill;
                      List.iter (signal_same_process Sys.sigkill)
                        (descendants @ late))
                    (fun () ->
                      signal_owned Sys.sigterm;
                      List.iter (signal_same_process Sys.sigterm) descendants;
                      try ignore (Unix.select [] [] [] 0.02)
                      with Unix.Unix_error (Unix.EINTR, _, _) -> ())))
            (fun () ->
              let pause descriptor =
                ignore
                  (Unix.select [ descriptor ] [] []
                     (max 0. (min 0.01 (deadline.expires -. Unix.gettimeofday ()))))
              in
              let rec await_ready () =
                if expired () then timeout ()
                else begin
                  let readable, _, _ = Unix.select [ ready_read ] [] [] 0. in
                  match readable with
                  | [] -> pause ready_read; await_ready ()
                  | _ ->
                    let byte = Bytes.create 1 in
                    if Unix.read ready_read byte 0 1 = 1 && Bytes.get byte 0 = 'R'
                    then begin
                      group_ready := true;
                      if expired () then timeout ()
                      else begin
                        ignore (Unix.write permit_write (Bytes.of_string "P") 0 1);
                        Ok ()
                      end
                    end
                    else failed "worker could not establish its owned session"
                end
              in
              match await_ready () with
              | Error error -> Error error
              | Ok () ->
                Unix.set_nonblock result_read;
                let bytes = Bytes.create 1024 in
                let buffer = Buffer.create 128 in
                let rec collect_result () =
                  if expired () then timeout ()
                  else
                    match Unix.read result_read bytes 0 (Bytes.length bytes) with
                    | 0 -> (
                      let outcome : (int, string) result =
                        Marshal.from_string (Buffer.contents buffer) 0
                      in
                      match outcome with Ok code -> Ok code | Error message -> failed message)
                    | count ->
                      Buffer.add_subbytes buffer bytes 0 count;
                      if Buffer.length buffer > 65536 then failed "oversized worker result"
                      else collect_result ()
                    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) ->
                      pause result_read; collect_result ()
                    | exception Unix.Unix_error (Unix.EINTR, _, _) -> collect_result ()
                in
                collect_result ())
        with error -> failed (Printexc.to_string error))

let dune_runner_bounded_with_scope ~scope ~deadline ~dune ~project ~env phase mutant =
  run_bounded ~deadline ~env:(("MUTAML_MUTANT", mutant) :: env) ~phase ~mutant
    dune (dune_arguments_with_scope ~scope ~project phase)

let dune_runner_bounded ~deadline ~dune ~project ~env =
  dune_runner_bounded_with_scope ~scope:Whole_project ~deadline ~dune ~project ~env

let named_proof_runner_bounded ~deadline ~project =
  let script = Filename.concat project "scripts/per-change-proof.sh" in
  run_bounded ~deadline ~env:[] ~phase:Test ~mutant:"named per-change proofs"
    "/bin/bash" [ script; project ]
