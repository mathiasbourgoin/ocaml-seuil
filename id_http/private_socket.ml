external peer_uid : Unix.file_descr -> int = "seuil_peer_uid"

let expected_system f =
  try Ok (f ()) with Unix.Unix_error _ -> Error ()

let peer_matches ~uid connection =
  match Eio_unix.Resource.fd_opt connection with
  | None -> false
  | Some fd ->
    Eio_unix.Fd.use fd ~if_closed:(fun () -> false) (fun raw ->
      match expected_system (fun () -> peer_uid raw) with
      | Ok actual -> uid >= 0 && actual = uid
      | Error () -> false)

let directory path uid =
  let parent = Filename.dirname path in
  let rec ancestors path =
    let st = Unix.lstat path in
    st.Unix.st_kind = Unix.S_DIR && (st.st_uid = 0 || st.st_uid = uid) &&
    st.st_perm land 0o022 = 0 &&
    (path = "/" || ancestors (Filename.dirname path)) in
  not (Filename.is_relative path) && String.length path < 104 &&
  path = Filename.concat parent (Filename.basename path) &&
  not (String.ends_with ~suffix:"/" path) &&
  Filename.basename path <> "." && Filename.basename path <> ".." &&
  uid >= 0 && Unix.realpath parent = parent && ancestors parent &&
  let st = Unix.lstat parent in
  st.Unix.st_kind = Unix.S_DIR && st.st_uid = uid && st.st_perm = 0o700

let socket path uid =
  let st = Unix.lstat path in
  if not (directory path uid) || st.Unix.st_kind <> Unix.S_SOCK ||
     st.st_uid <> uid || st.st_perm <> 0o600 then None else Some st

let same a b = a.Unix.st_dev = b.Unix.st_dev && a.st_ino = b.st_ino

let listen ~sw ~path ~uid =
  match expected_system (fun () ->
    let a, b = Unix.socketpair ~cloexec:true Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let supported = Fun.protect ~finally:(fun () -> Unix.close a; Unix.close b)
      (fun () -> peer_uid a = Unix.geteuid ()) in
    supported && directory path uid && uid = Unix.geteuid ()) with
  | Error () | Ok false -> Error ()
  | Ok true ->
    let fd = Unix.socket ~cloexec:true Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let imported = ref false in
    let created = ref None in
    let cleanup () = Option.iter (fun inode ->
      ignore (expected_system (fun () ->
        if same inode (Unix.lstat path) then Unix.unlink path))) !created in
    Fun.protect ~finally:(fun () -> if not !imported then (Unix.close fd; cleanup ())) (fun () ->
      match expected_system (fun () ->
        Unix.bind fd (Unix.ADDR_UNIX path);
        created := Some (Unix.lstat path);
        Eio.Switch.on_release sw cleanup;
        Unix.chmod path 0o600;
        Unix.listen fd 4;
        Eio_unix.Net.import_socket_listening ~sw ~close_unix:true fd) with
      | Error () -> Error ()
      | Ok listener -> imported := true; Ok listener)

let connect ~sw net ~path ~uid =
  match expected_system (fun () -> socket path uid) with
  | Error () | Ok None -> Error ()
  | Ok (Some before) ->
    try
    let flow = Eio.Net.connect ~sw net (`Unix path) in
    let valid = match expected_system (fun () -> socket path uid) with
      | Ok (Some after) -> same before after && peer_matches ~uid flow
      | _ -> false in
    if valid then Ok flow else (Eio.Flow.close flow; Error ())
    with Eio.Io _ -> Error ()

(* The owner-bootstrap profile above deliberately remains unchanged. A
   checkpoint has separate custody and must accept a distinct service UID. *)
type checkpoint_channel = { checkpoint_uid : int; service_uid : int; channel_gid : int }

let checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid =
  if checkpoint_uid < 0 || service_uid < 0 || channel_gid < 0 || checkpoint_uid = service_uid
  then Error () else Ok {checkpoint_uid; service_uid; channel_gid}

let group_member gid = Unix.getegid () = gid || Array.exists ((=) gid) (Unix.getgroups ())

let checkpoint_directory path channel =
  let parent = Filename.dirname path in
  let rec ancestors path =
    let st = Unix.lstat path in
    st.Unix.st_kind = Unix.S_DIR &&
    (st.st_uid = 0 || st.st_uid = channel.checkpoint_uid) && st.st_perm land 0o022 = 0 &&
    (path = "/" || ancestors (Filename.dirname path)) in
  not (Filename.is_relative path) && String.length path < 104 &&
  not (String.contains path '\000') &&
  path = Filename.concat parent (Filename.basename path) &&
  not (String.ends_with ~suffix:"/" path) &&
  Filename.basename path <> "." && Filename.basename path <> ".." &&
  Unix.realpath parent = parent && ancestors parent &&
  let st = Unix.lstat parent in
  st.Unix.st_kind = Unix.S_DIR && st.st_uid = channel.checkpoint_uid &&
  st.st_gid = channel.channel_gid && st.st_perm = 0o710

let checkpoint_socket path channel =
  if not (checkpoint_directory path channel) then None else
  let st = Unix.lstat path in
  if st.Unix.st_kind = Unix.S_SOCK && st.st_uid = channel.checkpoint_uid &&
     st.st_gid = channel.channel_gid && st.st_perm = 0o660 then Some st else None

let checkpoint_service_matches channel connection =
  peer_matches ~uid:channel.service_uid connection

let listen_checkpoint ~sw ~path channel =
  match expected_system (fun () ->
    let a, b = Unix.socketpair ~cloexec:true Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let supported = Fun.protect ~finally:(fun () -> Unix.close a; Unix.close b)
      (fun () -> peer_uid a = Unix.geteuid ()) in
    supported && Unix.geteuid () = channel.checkpoint_uid &&
    group_member channel.channel_gid && checkpoint_directory path channel) with
  | Error () | Ok false -> Error ()
  | Ok true ->
    let fd = Unix.socket ~cloexec:true Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let imported = ref false and created = ref None in
    let cleanup () = Option.iter (fun inode ->
      ignore (expected_system (fun () ->
        if same inode (Unix.lstat path) then Unix.unlink path))) !created in
    Fun.protect ~finally:(fun () -> if not !imported then (Unix.close fd; cleanup ())) (fun () ->
      match expected_system (fun () ->
        Unix.bind fd (Unix.ADDR_UNIX path);
        created := Some (Unix.lstat path);
        Eio.Switch.on_release sw cleanup;
        Unix.chown path (-1) channel.channel_gid;
        Unix.chmod path 0o660;
        Unix.listen fd 4;
        Eio_unix.Net.import_socket_listening ~sw ~close_unix:true fd) with
      | Error () -> Error ()
      | Ok listener -> imported := true; Ok listener)

let connect_checkpoint ~sw net ~path channel =
  match expected_system (fun () ->
    if Unix.geteuid () <> channel.service_uid || not (group_member channel.channel_gid)
    then None else checkpoint_socket path channel) with
  | Error () | Ok None -> Error ()
  | Ok (Some before) ->
    try
      let flow = Eio.Net.connect ~sw net (`Unix path) in
      let valid = match expected_system (fun () -> checkpoint_socket path channel) with
        | Ok (Some after) -> same before after && peer_matches ~uid:channel.checkpoint_uid flow
        | _ -> false in
      if valid then Ok flow else (Eio.Flow.close flow; Error ())
    with Eio.Io _ -> Error ()
