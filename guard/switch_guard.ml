type failure =
  | Root_opam_missing of string
  | Opam_is_symlink of { path : string; target : string }
  | Opam_not_a_directory of string
  | Opam_in_worktree of string list
  | Opam_outside_root of string list
  | Toolchain_unresolvable of string
  | Toolchain_prefix_mismatch of { resolved : string; expected : string }
  | Ocaml_version_unresolvable of string
  | Ocaml_version_unsupported of { found : string; expected : string }
  | Mirage_crypto_unresolvable of string
  | Mirage_crypto_too_old of { found : string; minimum : string }

let minimum_mirage_crypto = "1.0.0"
let supported_ocaml_series = "5.3"
let switch_directory = "_opam"
let worktrees_directory = ".seuil-worktrees"

(* Directories that are never part of the switch question: git's own state
   and build output.

   These two and no others. Every name added here is a place a second switch
   can sit unreported, so the list is the one switch_guard.mli publishes and
   the suite holds it to both halves: these two are skipped, and nothing else
   is. *)
let not_descended = [ ".git"; "_build" ]

(* --- the repository tree ------------------------------------------------- *)

let is_symlink path =
  match Unix.lstat path with
  | { Unix.st_kind = Unix.S_LNK; _ } -> true
  | _ | (exception Unix.Unix_error _) -> false

let is_real_directory path =
  match Unix.lstat path with
  | { Unix.st_kind = Unix.S_DIR; _ } -> true
  | _ | (exception Unix.Unix_error _) -> false

let opam_directories ~repo_root =
  let rec walk found directory =
    match Sys.readdir directory with
    | exception Sys_error _ -> found
    | entries ->
      Array.fold_left
        (fun found entry ->
          let path = Filename.concat directory entry in
          if entry = switch_directory then
            (* Recorded, never descended into: following a link here is what
               makes another project's switch look like ours. *)
            path :: found
          else if List.mem entry not_descended then found
          else if is_real_directory path then walk found path
          else found)
        found entries
  in
  List.sort compare (walk [] repo_root)

let is_under ~directory path =
  let prefix = directory ^ Filename.dir_sep in
  String.length path > String.length prefix
  && String.sub path 0 (String.length prefix) = prefix

let tree_failures ~repo_root =
  let root_opam = Filename.concat repo_root switch_directory in
  let worktrees = Filename.concat repo_root worktrees_directory in
  let found = opam_directories ~repo_root in
  let symlinks =
    List.filter_map
      (fun path ->
        if is_symlink path then
          let target =
            match Unix.readlink path with
            | target -> target
            | exception Unix.Unix_error _ -> "(unreadable)"
          in
          Some (Opam_is_symlink { path; target })
        else None)
      found
  in
  (* "A real directory and not a symbolic link" is two conditions. A link has
     its own message, which names the target and is the more useful of the two;
     anything else that is not a directory — a regular file, a socket, a device
     — is reported here rather than passing for a switch because it merely
     exists and happens not to be a link. *)
  let non_directories =
    List.filter_map
      (fun path ->
        if (not (is_symlink path)) && not (is_real_directory path) then
          Some (Opam_not_a_directory path)
        else None)
      found
  in
  let in_worktrees = List.filter (is_under ~directory:worktrees) found in
  let elsewhere =
    List.filter
      (fun path -> path <> root_opam && not (is_under ~directory:worktrees path))
      found
  in
  let missing =
    if List.mem root_opam found then [] else [ Root_opam_missing root_opam ]
  in
  missing @ symlinks @ non_directories
  @ (if in_worktrees = [] then [] else [ Opam_in_worktree in_worktrees ])
  @ if elsewhere = [] then [] else [ Opam_outside_root elsewhere ]

(* --- the resolved toolchain ---------------------------------------------- *)

let realpath path = match Unix.realpath path with p -> p | exception _ -> path

let toolchain_failures ~repo_root ~(probe : Probe.t) =
  match probe.Probe.toolchain_prefix () with
  | Error msg -> [ Toolchain_unresolvable msg ]
  | Ok resolved ->
    let expected = Filename.concat repo_root switch_directory in
    if realpath resolved = realpath expected then []
    else [ Toolchain_prefix_mismatch { resolved; expected } ]

let ocaml_failures ~(probe : Probe.t) =
  match probe.Probe.ocaml_version () with
  | Error msg -> [ Ocaml_version_unresolvable msg ]
  | Ok found ->
    if Version.on_series ~series:supported_ocaml_series found then []
    else
      [ Ocaml_version_unsupported { found; expected = supported_ocaml_series } ]

let mirage_crypto_failures ~(probe : Probe.t) =
  match probe.Probe.mirage_crypto_version () with
  | Error msg -> [ Mirage_crypto_unresolvable msg ]
  | Ok found ->
    if Version.at_least ~minimum:minimum_mirage_crypto found then []
    else [ Mirage_crypto_too_old { found; minimum = minimum_mirage_crypto } ]

let check ~repo_root ~(probe : Probe.t) =
  let failures =
    tree_failures ~repo_root
    @ toolchain_failures ~repo_root ~probe
    @ ocaml_failures ~probe
    @ mirage_crypto_failures ~probe
  in
  match failures with [] -> Ok () | failures -> Error failures

(* --- reporting ------------------------------------------------------------ *)

let explain = function
  | Root_opam_missing path ->
    Printf.sprintf
      "no opam switch at the repository root: %s does not exist, so the \
       ambient switch would silently win"
      path
  | Opam_is_symlink { path; target } ->
    Printf.sprintf
      "%s is a symbolic link to %s; the root switch must be a real directory"
      path target
  | Opam_not_a_directory path ->
    Printf.sprintf
      "%s exists but is not a directory; the root switch must be a real \
       directory, not a file standing in for one"
      path
  | Opam_in_worktree paths ->
    Printf.sprintf
      "an opam switch exists inside a worktree, which must not have one of its \
       own: %s"
      (String.concat ", " paths)
  | Opam_outside_root paths ->
    Printf.sprintf "an opam switch exists outside the repository root: %s"
      (String.concat ", " paths)
  | Toolchain_unresolvable msg ->
    Printf.sprintf "cannot resolve the toolchain prefix: %s" msg
  | Toolchain_prefix_mismatch { resolved; expected } ->
    Printf.sprintf
      "the build resolves against the switch at %s but the root switch is %s"
      resolved expected
  | Ocaml_version_unresolvable msg ->
    Printf.sprintf "cannot resolve the OCaml version: %s" msg
  | Ocaml_version_unsupported { found; expected } ->
    Printf.sprintf "the resolved OCaml is %s but this project is pinned to %s.x"
      found expected
  | Mirage_crypto_unresolvable msg ->
    Printf.sprintf "cannot resolve the mirage-crypto version: %s" msg
  | Mirage_crypto_too_old { found; minimum } ->
    Printf.sprintf "the resolved mirage-crypto is %s but seuil requires >= %s"
      found minimum

let report = function
  | Ok () -> "switch guard: one switch, at the repository root.\n"
  | Error failures ->
    let lines = List.map (fun failure -> "  - " ^ explain failure) failures in
    String.concat "\n"
      (("switch guard FAILED:" :: lines)
      @ [ "  create or select the root switch with opam, then rerun the guard.";
          "" ])
