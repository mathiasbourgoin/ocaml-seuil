(* Helpers shared by the repository-level tests: temporary fixture trees and
   substring assertions. *)

let contains ~needle haystack =
  let n = String.length needle and h = String.length haystack in
  let rec go i =
    i + n <= h && (String.sub haystack i n = needle || go (i + 1))
  in
  n = 0 || go 0

let check_contains name ~needle haystack =
  Alcotest.(check bool)
    (Printf.sprintf "%s: expected to find %S" name needle)
    true
    (contains ~needle haystack)

(* How many non-overlapping occurrences of [needle] appear in [haystack],
   scanning left to right and resuming just past each match found. *)
let count_substring ~needle haystack =
  let n = String.length needle and h = String.length haystack in
  if n = 0 then 0
  else
    let rec go i count =
      if i + n > h then count
      else if String.sub haystack i n = needle then go (i + n) (count + 1)
      else go (i + 1) count
    in
    go 0 0

let check_lacks name ~needle haystack =
  Alcotest.(check bool)
    (Printf.sprintf "%s: expected not to find %S" name needle)
    false
    (contains ~needle haystack)

let rec mkdir_p path =
  if not (Sys.file_exists path) then begin
    let parent = Filename.dirname path in
    if parent <> path then mkdir_p parent;
    Unix.mkdir path 0o755
  end

let rec remove_tree path =
  match Unix.lstat path with
  | exception Unix.Unix_error _ -> ()
  | { Unix.st_kind = Unix.S_DIR; _ } ->
      Array.iter
        (fun entry -> remove_tree (Filename.concat path entry))
        (Sys.readdir path);
      Unix.rmdir path
  | _ -> Unix.unlink path

(* A fresh empty directory standing in for a repository root. *)
let with_fixture f =
  let base = Filename.temp_file "seuil-guard-fixture" "" in
  Sys.remove base;
  Unix.mkdir base 0o755;
  Fun.protect ~finally:(fun () -> remove_tree base) (fun () -> f base)

let write_file path content =
  let oc = open_out_bin path in
  Fun.protect
    ~finally:(fun () -> close_out oc)
    (fun () -> output_string oc content)

let write_executable path content =
  write_file path content;
  Unix.chmod path 0o755

let realpath path = match Unix.realpath path with p -> p | exception _ -> path

(* Reuse the tool library's existing parser for the simple checked-in stanzas;
   no serialization dependency or second syntax parser is introduced. *)
let dune_forms text =
  match Seuil_mutation.Obligation.parse_forms text with
  | Ok forms -> List.map fst forms
  | Error message -> Alcotest.failf "cannot read Dune forms: %s" message

(* Run a command to completion, capturing stdout and stderr together. The
   child inherits this process's environment minus dune's own markers, so a
   nested build is a build of its own project and not of this one. A binding
   in [env] replaces an inherited one of the same name rather than sitting
   beside it: with two bindings of one name the C library answers with the
   first, and the override would be the one ignored. *)
let run ?(env = []) program arguments =
  let output = Filename.temp_file "seuil-run" ".log" in
  let fd = Unix.openfile output [ Unix.O_WRONLY; Unix.O_TRUNC ] 0o600 in
  let overridden = List.map fst env in
  let inherited =
    Unix.environment () |> Array.to_list
    |> List.filter (fun binding ->
        let name =
          match String.index_opt binding '=' with
          | Some i -> String.sub binding 0 i
          | None -> binding
        in
        not
          (name = "INSIDE_DUNE" || name = "DUNE_SANDBOX"
         || name = "DUNE_BUILD_DIR" || name = "OCAMLPATH"
          || name = "SEUIL_CI_TEST_TIER"
          || List.mem name overridden))
  in
  let environment =
    Array.of_list
      (inherited @ List.map (fun (name, value) -> name ^ "=" ^ value) env)
  in
  let pid =
    Unix.create_process_env program
      (Array.of_list (program :: arguments))
      environment Unix.stdin fd fd
  in
  let status = match Unix.waitpid [] pid with _, status -> status in
  Unix.close fd;
  let captured =
    match Seuil_guard.Repo.read_file output with
    | Ok text -> text
    | Error msg -> msg
  in
  Sys.remove output;
  let code =
    match status with
    | Unix.WEXITED code -> code
    | Unix.WSIGNALED n | Unix.WSTOPPED n -> 128 + n
  in
  (code, captured)

(* Dune supplies this source root explicitly because an external build sandbox
   is neither the source checkout nor a Git worktree. Invalid supplied roots
   must fail, not fall back to another checkout. *)
let validate_source_root path =
  if Filename.is_relative path then Error "source root must be absolute"
  else
    try
      let root = Unix.realpath path in
      if
        List.for_all
          (fun relative ->
            let stats = Unix.stat (Filename.concat root relative) in
            stats.Unix.st_kind = Unix.S_REG)
          [
            "dune-project";
            "lib/seuil.ml";
            "id_store/local_db.ml";
            "test/support.ml";
          ]
      then Ok root
      else Error "source root markers are not regular files"
    with Unix.Unix_error _ | Sys_error _ ->
      Error "source root markers unavailable"

let source_root () =
  match
    match Sys.getenv_opt "SEUIL_TEST_SOURCE_ROOT" with
    | Some _ as supplied -> supplied
    | None -> Sys.getenv_opt "DUNE_SOURCEROOT"
  with
  | Some path -> validate_source_root path
  | None -> Seuil_guard.Repo.worktree_root ()

let read_repository_file relative =
  match source_root () with
  | Error msg -> Alcotest.failf "cannot locate the working tree root: %s" msg
  | Ok root -> (
      let path = Filename.concat root relative in
      match Seuil_guard.Repo.read_file path with
      | Error msg -> Alcotest.failf "cannot read %s: %s" path msg
      | Ok content -> content)

let repository_path relative =
  match source_root () with
  | Error msg -> Alcotest.failf "cannot locate the working tree root: %s" msg
  | Ok root -> Filename.concat root relative

(* The rows of a markdown table under a given heading, up to the next
   heading or the end of the document, including the header row but
   excluding the separator row ("|---|---|..."). Shared by every migration
   document check so a table's shape is parsed the same way everywhere it is
   read. *)
let table_rows_under ~heading text =
  let lines = String.split_on_char '\n' text in
  let rec skip_to_heading = function
    | [] -> []
    | line :: rest ->
        if String.trim line = heading then rest else skip_to_heading rest
  in
  let rec skip_to_table = function
    | [] -> []
    | line :: rest ->
        let trimmed = String.trim line in
        if String.length trimmed > 0 && trimmed.[0] = '|' then line :: rest
        else if String.length trimmed > 0 && trimmed.[0] = '#' then []
        else skip_to_table rest
  in
  let rec collect acc = function
    | [] -> List.rev acc
    | line :: rest ->
        let trimmed = String.trim line in
        if String.length trimmed > 0 && trimmed.[0] = '#' then List.rev acc
        else if String.length trimmed = 0 then List.rev acc
        else if String.length trimmed >= 3 && String.sub trimmed 0 3 = "|--"
        then collect acc rest
        else if String.length trimmed > 0 && trimmed.[0] = '|' then
          collect (trimmed :: acc) rest
        else List.rev acc
  in
  collect [] (skip_to_table (skip_to_heading lines))

(* A markdown table row's cells, trimmed, with the leading and trailing empty
   cells produced by splitting on the row's own bounding '|' characters
   dropped. *)
let row_fields row =
  String.split_on_char '|' row
  |> List.map String.trim
  |> List.filter (fun cell -> cell <> "")

let opam_section content ~name =
  let lines = String.split_on_char '\n' content in
  let rec collect acc inside = function
    | [] -> List.rev acc
    | line :: rest ->
        if inside then
          if String.trim line = "]" then List.rev acc
          else collect (line :: acc) true rest
        else if String.trim line = name ^ ": [" then collect acc true rest
        else collect acc false rest
  in
  collect [] false lines
