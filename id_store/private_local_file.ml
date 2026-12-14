type profile = Service | Checkpoint | Content_grant
type location = { path : string; device : int; inode : int; uid : int }
type error = Invalid_path | Unsafe_path of string

let ( let* ) = Result.bind

let error_message = function
  | Invalid_path -> "the database path must be absolute and canonical"
  | Unsafe_path reason -> "the database path is unsafe: " ^ reason

let unsafe reason = Error (Unsafe_path reason)

let lstat path =
  match Unix.lstat path with
  | stats -> Ok stats
  | exception Unix.Unix_error (error, _, _) -> unsafe (Unix.error_message error)

let no_other_write stats = stats.Unix.st_perm land 0o022 = 0
let private_mode stats = stats.Unix.st_perm land 0o077 = 0
let owner_matches ~database_uid ~caller_euid = database_uid = caller_euid

let owned_by euid stats =
  owner_matches ~database_uid:stats.Unix.st_uid ~caller_euid:euid

let canonical_components path =
  if (not (Filename.is_relative path)) && not (String.contains path '\000') then
    match String.split_on_char '/' path with
    | "" :: (_ :: _ as parts)
      when List.for_all
             (fun part -> part <> "" && part <> "." && part <> "..")
             parts ->
        Ok parts
    | _ -> Error Invalid_path
  else Error Invalid_path

let check_ancestor ~euid path =
  let* stats = lstat path in
  if stats.Unix.st_kind <> Unix.S_DIR then
    unsafe "an ancestor is not a directory"
  else if not (stats.Unix.st_uid = 0 || owned_by euid stats) then
    unsafe "an ancestor has an unexpected owner"
  else if not (no_other_write stats) then
    unsafe "an ancestor is group/other writable"
  else Ok stats

let check_leaf ~euid path =
  let* stats = lstat path in
  if stats.Unix.st_kind <> Unix.S_REG then
    unsafe "the database or sidecar is not a regular file"
  else if not (owned_by euid stats) then
    unsafe "the database or sidecar has an unexpected owner"
  else if not (private_mode stats) then
    unsafe "the database or sidecar is not private"
  else if stats.Unix.st_perm land 0o600 <> 0o600 then
    unsafe "the database or sidecar is not owner-readable/writable"
  else Ok stats

let check_optional_leaf ~euid path =
  match Unix.lstat path with
  | stats ->
      if stats.Unix.st_kind <> Unix.S_REG then
        unsafe "a SQLite sidecar is not a regular file"
      else if (not (owned_by euid stats)) || not (private_mode stats) then
        unsafe "a SQLite sidecar is not private and service-owned"
      else Ok ()
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok ()
  | exception Unix.Unix_error (error, _, _) -> unsafe (Unix.error_message error)

let validate_existing ~profile ~path =
  let* parts = canonical_components path in
  let euid = Unix.geteuid () in
  let* () =
    if profile = Content_grant && euid = 0 then
      unsafe "content grant caller must be nonroot"
    else Ok ()
  in
  let* _ = check_ancestor ~euid "/" in
  let rec walk parent = function
    | [] -> Error Invalid_path
    | [ leaf ] ->
        let* parent_stats = check_ancestor ~euid parent in
        if
          (not (owned_by euid parent_stats))
          || (not (private_mode parent_stats))
          || parent_stats.Unix.st_perm land 0o700 <> 0o700
        then unsafe "the database parent is not private and service-owned"
        else
          let file = Filename.concat parent leaf in
          let* stats = check_leaf ~euid file in
          let* () =
            if
              profile <> Service
              && (parent_stats.Unix.st_perm <> 0o700
                 || stats.Unix.st_perm <> 0o600)
            then unsafe "checkpoint modes are not exact"
            else Ok ()
          in
          let* () =
            if profile = Content_grant && stats.Unix.st_nlink <> 1 then
              unsafe "content grant store must be single-link"
            else Ok ()
          in
          let* () = check_optional_leaf ~euid (file ^ "-journal") in
          let* () = check_optional_leaf ~euid (file ^ "-wal") in
          let* () = check_optional_leaf ~euid (file ^ "-shm") in
          let* () =
            if profile = Service then Ok ()
            else
              let rec exact = function
                | [] -> Ok ()
                | suffix :: rest -> (
                    match Unix.lstat (file ^ suffix) with
                    | st
                      when st.Unix.st_perm = 0o600
                           && (profile <> Content_grant || st.Unix.st_nlink = 1)
                      ->
                        exact rest
                    | _ -> unsafe "checkpoint sidecar mode is not exact"
                    | exception Unix.Unix_error (Unix.ENOENT, _, _) ->
                        exact rest
                    | exception Unix.Unix_error _ ->
                        unsafe "checkpoint sidecar unavailable")
              in
              exact [ "-journal"; "-wal"; "-shm" ]
          in
          Ok
            {
              path = file;
              device = stats.Unix.st_dev;
              inode = stats.Unix.st_ino;
              uid = euid;
            }
    | part :: rest ->
        let next = Filename.concat parent part in
        let* _ = check_ancestor ~euid next in
        walk next rest
  in
  walk "/" parts

let same a b = a.device = b.device && a.inode = b.inode && a.uid = b.uid

type anchor = Anchor of location

let anchor_path (Anchor location) = location.path

let validate_anchor ~path =
  let* parts = canonical_components path in
  let euid = Unix.geteuid () in
  if euid = 0 then unsafe "anchor caller must be a nonroot service"
  else
    let protected parent =
      let* stats = lstat parent in
      if
        stats.Unix.st_kind <> Unix.S_DIR
        || stats.Unix.st_uid <> 0
        || stats.Unix.st_perm land 0o022 <> 0
      then unsafe "anchor ancestor is not administrator-protected"
      else Ok ()
    in
    let* () = protected "/" in
    let rec walk parent = function
      | [] -> Error Invalid_path
      | [ leaf ] ->
          let file = Filename.concat parent leaf in
          let* stats = check_leaf ~euid file in
          if stats.Unix.st_nlink <> 1 || stats.Unix.st_perm <> 0o600 then
            unsafe "anchor must be single-link mode0600"
          else
            Ok
              (Anchor
                 {
                   path = file;
                   device = stats.Unix.st_dev;
                   inode = stats.Unix.st_ino;
                   uid = euid;
                 })
      | part :: rest ->
          let next = Filename.concat parent part in
          let* () = protected next in
          walk next rest
    in
    walk "/" parts

let anchor_matches (Anchor location) stats =
  stats.Unix.st_kind = Unix.S_REG
  && stats.Unix.st_nlink = 1 && stats.Unix.st_perm = 0o600
  && stats.Unix.st_uid = location.uid
  && stats.Unix.st_dev = location.device
  && stats.Unix.st_ino = location.inode

let revalidate_anchor (Anchor before) =
  let* (Anchor after) = validate_anchor ~path:before.path in
  if same before after then Ok () else unsafe "anchor identity changed"

let revalidate ~profile location =
  let* fresh = validate_existing ~profile ~path:location.path in
  if same location fresh then Ok fresh else unsafe "database identity changed"

external file_descr_number : Unix.file_descr -> int = "seuil_file_descr_number"
external open_no_follow : string -> Unix.file_descr = "seuil_open_no_follow"

type pinned = { fd : Unix.file_descr; path : string; mutable closed : bool }

let close_pinned pinned =
  if not pinned.closed then (
    pinned.closed <- true;
    try Unix.close pinned.fd with Unix.Unix_error _ -> ())

let pinned_path pinned = pinned.path

let descriptor_matches ~profile location stats =
  stats.Unix.st_kind = Unix.S_REG
  && stats.Unix.st_uid = location.uid
  && stats.Unix.st_dev = location.device
  && stats.Unix.st_ino = location.inode
  && stats.Unix.st_perm = 0o600
  && (profile <> Content_grant || stats.Unix.st_nlink = 1)

let open_pinned ~profile location =
  let* _ = revalidate ~profile location in
  match open_no_follow location.path with
  | exception Unix.Unix_error (error, _, _) -> unsafe (Unix.error_message error)
  | fd -> (
      let pinned =
        {
          fd;
          path = "/proc/self/fd/" ^ string_of_int (file_descr_number fd);
          closed = false;
        }
      in
      let outcome =
        match Unix.fstat fd with
        | stats when descriptor_matches ~profile location stats -> (
            match revalidate ~profile location with
            | Ok _ -> Ok pinned
            | Error error -> Error error)
        | _ -> unsafe "opened database descriptor identity changed"
        | exception Unix.Unix_error (error, _, _) ->
            unsafe (Unix.error_message error)
      in
      match outcome with
      | Ok _ -> outcome
      | Error _ ->
          close_pinned pinned;
          outcome)

let open_existing ~profile location =
  let* _ = revalidate ~profile location in
  match Connection.open_ location.path with
  | Error _ -> unsafe "database unavailable"
  | Ok connection ->
      let transferred = ref false in
      Fun.protect
        ~finally:(fun () ->
          if not !transferred then ignore (Connection.close connection))
        (fun () ->
          match revalidate ~profile location with
          | Ok _ ->
              transferred := true;
              Ok connection
          | Error error -> Error error)
