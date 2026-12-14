type environment = {
  path : unit -> string list;
  run : string -> string list -> (string, string) result;
}

type t = {
  toolchain_prefix : unit -> (string, string) result;
  ocaml_version : unit -> (string, string) result;
  mirage_crypto_version : unit -> (string, string) result;
}

(* --- the real environment ------------------------------------------------ *)

let run_capture program arguments =
  let argv = Array.of_list (program :: arguments) in
  match Unix.open_process_args_in program argv with
  | exception Unix.Unix_error (err, _, _) ->
    Error (Printf.sprintf "cannot run %s: %s" program (Unix.error_message err))
  | ic ->
    let buffer = Buffer.create 128 in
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
       Error (Printf.sprintf "%s exited with %d" program code)
     | Unix.WSIGNALED n | Unix.WSTOPPED n ->
       Error (Printf.sprintf "%s interrupted by signal %d" program n))

let path_entries () =
  match Sys.getenv_opt "PATH" with
  | None | Some "" -> []
  | Some path -> String.split_on_char ':' path

let real_environment = { path = path_entries; run = run_capture }

(* --- looking things up --------------------------------------------------- *)

let is_executable path =
  match Unix.stat path with
  | { Unix.st_kind = Unix.S_REG; st_perm; _ } -> st_perm land 0o111 <> 0
  | _ | (exception Unix.Unix_error _) -> false

let which env program =
  List.find_map
    (fun directory ->
      let path = Filename.concat directory program in
      if is_executable path then Some path else None)
    (env.path ())

let realpath path = match Unix.realpath path with p -> p | exception _ -> path

(* [<prefix>/bin/ocamlc] resolves back to [<prefix>]; realpath first, so a
   switch reached through a link is judged by where it really is. *)
let prefix_of_binary path = Filename.dirname (Filename.dirname (realpath path))

let installed_version ~prefix package =
  let directory = Filename.concat prefix ".opam-switch/packages" in
  match Sys.readdir directory with
  | exception Sys_error msg ->
    Error (Printf.sprintf "cannot read the records of %s: %s" package msg)
  | entries ->
    let stem = package ^ "." in
    let length = String.length stem in
    let matching =
      Array.to_list entries
      |> List.filter_map (fun entry ->
             if String.length entry > length && String.sub entry 0 length = stem
             then Some (String.sub entry length (String.length entry - length))
             else None)
    in
    (match matching with
     | [ version ] -> Ok version
     | [] -> Error (Printf.sprintf "%s is not installed in %s" package prefix)
     | versions ->
       Error
         (Printf.sprintf "%s resolves ambiguously to %s" package
            (String.concat ", " (List.sort Stdlib.compare versions))))

(* --- the three questions ------------------------------------------------- *)

let resolved_prefix env =
  match List.find_map (which env) [ "ocamlfind"; "ocamlc" ] with
  | Some binary -> Ok (prefix_of_binary binary)
  | None -> (
    match env.run "opam" [ "var"; "prefix" ] with
    | Ok prefix when prefix <> "" -> Ok prefix
    | Ok _ -> Error "no ocamlfind or ocamlc on PATH, and opam var prefix answered nothing"
    | Error msg ->
      Error
        (Printf.sprintf
           "no ocamlfind or ocamlc on PATH, and opam var prefix failed: %s" msg))

let resolved_ocaml_version env =
  match which env "ocamlc" with
  | None -> Error "no ocamlc on PATH"
  | Some binary -> (
    match env.run binary [ "-version" ] with
    | Ok version when Version.looks_like_a_version version -> Ok version
    | Ok other ->
      Error (Printf.sprintf "unexpected ocamlc -version output %S" other)
    | Error msg -> Error msg)

let resolved_mirage_crypto_version env =
  let package = "mirage-crypto" in
  match resolved_prefix env with
  | Error msg -> Error msg
  | Ok prefix -> (
    match installed_version ~prefix package with
    | Ok version when Version.looks_like_a_version version -> Ok version
    | Ok other ->
      Error (Printf.sprintf "%s reports the unreadable version %S" package other)
    | Error msg -> (
      (* Fall back on what the compiler would actually link. *)
      match which env "ocamlfind" with
      | None -> Error msg
      | Some ocamlfind -> (
        match env.run ocamlfind [ "query"; "-format"; "%v"; package ] with
        | Ok version when Version.looks_like_a_version version -> Ok version
        | Ok _ | Error _ -> Error msg)))

let of_environment env =
  {
    toolchain_prefix = (fun () -> resolved_prefix env);
    ocaml_version = (fun () -> resolved_ocaml_version env);
    mirage_crypto_version = (fun () -> resolved_mirage_crypto_version env);
  }

let default = of_environment real_environment
