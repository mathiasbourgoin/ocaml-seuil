type native
type t = { native : native; owner : Domain.id; device : int; inode : int;
           mutable closed : bool }
type error = Busy | Refused | Unavailable | Unsupported

external allocate : unit -> native = "seuil_custody_allocate"
external lock : native -> string -> int = "seuil_custody_lock"
external descriptor : native -> Unix.file_descr = "seuil_custody_descriptor"
external release : native -> bool = "seuil_custody_close"

let regular_owned stats =
  stats.Unix.st_kind = Unix.S_REG && stats.Unix.st_uid = Unix.geteuid ()

let same_file a b =
  regular_owned a && regular_owned b
  && a.Unix.st_dev = b.Unix.st_dev && a.Unix.st_ino = b.Unix.st_ino

(* A failed flock on another descriptor of the same inode would close that
   descriptor and release this process's SQLite fcntl locks. Refuse locally
   before opening a second descriptor. The kernel flock still arbitrates
   between processes. *)
let reservations = Hashtbl.create 4
let reservations_mutex = Mutex.create ()
let reservations_pid = ref (Unix.getpid ())

let with_reservations f =
  Mutex.lock reservations_mutex;
  Fun.protect ~finally:(fun () -> Mutex.unlock reservations_mutex) (fun () ->
    let current = Unix.getpid () in
    if current <> !reservations_pid then (
      Hashtbl.clear reservations;
      reservations_pid := current);
    f ())

let reserve identity = with_reservations (fun () ->
  if Hashtbl.mem reservations identity then false
  else (Hashtbl.add reservations identity (); true))

let unreserve identity = with_reservations (fun () ->
  Hashtbl.remove reservations identity)

let acquire path =
  try
    let before = Unix.lstat path in
    if not (regular_owned before) then Error Refused
    else
      let identity = (before.Unix.st_dev, before.Unix.st_ino) in
      if not (reserve identity) then Error Busy
      else
        let reserved = ref true in
        Fun.protect ~finally:(fun () -> if !reserved then unreserve identity) (fun () ->
          let native = allocate () in
          let adopted = ref false in
          Fun.protect ~finally:(fun () ->
            if not !adopted then ignore (release native)) (fun () ->
            match lock native path with
            | 1 -> Error Busy
            | 3 -> Error Unsupported
            | 0 ->
              (try
                 let opened = Unix.fstat (descriptor native) in
                 let after = Unix.lstat path in
                 if not (same_file before opened && same_file opened after)
                 then Error Refused
                 else (
                   adopted := true;
                   reserved := false;
                   Ok { native; owner = Domain.self ();
                        device = opened.Unix.st_dev;
                        inode = opened.Unix.st_ino; closed = false })
               with Unix.Unix_error _ -> Error Unavailable)
            | _ -> Error Unavailable))
  with Unix.Unix_error _ -> Error Unavailable

let check t path =
  if t.closed || t.owner <> Domain.self () then Error Refused
  else
    try
      let opened = Unix.fstat (descriptor t.native) in
      let current = Unix.lstat path in
      if regular_owned opened && same_file opened current
         && opened.Unix.st_dev = t.device && opened.Unix.st_ino = t.inode
      then Ok () else Error Refused
    with Unix.Unix_error _ -> Error Unavailable

let close t =
  if t.owner <> Domain.self () then Error Refused
  else if t.closed then Ok ()
  else (
    t.closed <- true;
    let released = release t.native in
    unreserve (t.device, t.inode);
    if released then Ok () else Error Unavailable)
