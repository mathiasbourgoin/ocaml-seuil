type t = {
  package : string;
  version : string;
  source : string;
  checksums : string list;
}

type defect =
  | Pinned_in_the_switch of { package : string; prefix : string }
  | Unknown_package of { package : string; prefix : string; reason : string }
  | No_recorded_source of { package : string; prefix : string }
  | Development_branch of { package : string; source : string }
  | Unchecksummed_source of { package : string; source : string }

let vcs_prefixes = [ "git+"; "hg+"; "darcs+" ]

let starts_with ~prefix s =
  String.length s >= String.length prefix
  && String.sub s 0 (String.length prefix) = prefix

let ends_with ~suffix s =
  String.length s >= String.length suffix
  && String.sub s (String.length s - String.length suffix) (String.length suffix)
     = suffix

let looks_like_a_development_branch source =
  List.exists (fun prefix -> starts_with ~prefix source) vcs_prefixes
  || ends_with ~suffix:".git" source
  || String.contains source '#'

(* --- reading the switch's own records ------------------------------------ *)

let read path =
  match Seuil_guard.Repo.read_file path with Ok c -> Some c | Error _ -> None

(* The lines of an opam [name: [ ... ]] block. opam writes the closing bracket
   at column zero, which is what ends the block here. *)
let block content ~name =
  let opening = name ^ ": [" in
  let rec go acc inside = function
    | [] -> List.rev acc
    | line :: rest ->
      if inside then
        if String.trim line = "]" then List.rev acc else go (line :: acc) true rest
      else if String.trim line = opening then go acc true rest
      else go acc false rest
  in
  go [] false (String.split_on_char '\n' content)

(* The quoted strings of a line, in order. *)
let quoted line =
  let rec go i acc =
    match String.index_from_opt line i '"' with
    | None -> List.rev acc
    | Some start -> (
      match String.index_from_opt line (start + 1) '"' with
      | None -> List.rev acc
      | Some stop ->
        go (stop + 1) (String.sub line (start + 1) (stop - start - 1) :: acc))
  in
  go 0 []

let is_pinned ~prefix package =
  match read (Filename.concat prefix ".opam-switch/switch-state") with
  | None -> false
  | Some content ->
    block content ~name:"pinned"
    |> List.concat_map quoted
    |> List.exists (fun entry ->
           entry = package || starts_with ~prefix:(package ^ ".") entry)

(* [url { src: "..." checksum: [ "..." ] }] out of the package's opam record.
   The src is taken from the first line spelling [src:], and the checksums
   from every quoted string of a [checksum:] line or of the block that
   follows it. *)
let url_of_record content =
  let lines = String.split_on_char '\n' content in
  let source =
    List.find_map
      (fun line ->
        let trimmed = String.trim line in
        if starts_with ~prefix:"src:" trimmed then
          match quoted trimmed with value :: _ -> Some value | [] -> None
        else None)
      lines
  in
  let checksums =
    let rec go acc inside = function
      | [] -> List.rev acc
      | line :: rest ->
        let trimmed = String.trim line in
        if starts_with ~prefix:"checksum:" trimmed then
          match quoted trimmed with
          | [] -> go acc true rest (* a bracketed list on the following lines *)
          | values -> go (List.rev_append values acc) false rest
        else if inside then
          if trimmed = "]" then go acc false rest
          else go (List.rev_append (quoted trimmed) acc) true rest
        else go acc false rest
    in
    go [] false lines
  in
  (source, checksums)

let from_the_package_repository ~prefix package =
  if is_pinned ~prefix package then Error (Pinned_in_the_switch { package; prefix })
  else
    match Seuil_guard.Probe.installed_version ~prefix package with
    | Error reason -> Error (Unknown_package { package; prefix; reason })
    | Ok version -> (
      let record =
        Filename.concat prefix
          (Printf.sprintf ".opam-switch/packages/%s.%s/opam" package version)
      in
      match read record with
      | None -> Error (No_recorded_source { package; prefix })
      | Some content -> (
        match url_of_record content with
        | None, _ -> Error (No_recorded_source { package; prefix })
        | Some source, _ when looks_like_a_development_branch source ->
          Error (Development_branch { package; source })
        | Some source, [] -> Error (Unchecksummed_source { package; source })
        | Some source, checksums -> Ok { package; version; source; checksums }))

let defect_message = function
  | Pinned_in_the_switch { package; prefix } ->
    Printf.sprintf
      "%s is pinned in the switch %s: a pinned package is not a package \
       repository install, whatever its source"
      package prefix
  | Unknown_package { package; prefix; reason } ->
    Printf.sprintf "%s is not installed in %s: %s" package prefix reason
  | No_recorded_source { package; prefix } ->
    Printf.sprintf
      "the switch %s records no source for %s, so where it came from cannot be \
       answered"
      prefix package
  | Development_branch { package; source } ->
    Printf.sprintf
      "%s was installed from %s, which is a development branch and not the \
       public package repository"
      package source
  | Unchecksummed_source { package; source } ->
    Printf.sprintf
      "%s was installed from %s with no checksum, so the bytes it came from \
       are not pinned"
      package source
