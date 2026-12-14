type native
type t = {
  native : native;
  owner : Domain.id;
  anchor : Private_local_file.anchor;
  live : bool Atomic.t;
  revision : int Atomic.t;
  mutable closed : bool;
}
type liveness = { token_live:bool Atomic.t; token_revision:int Atomic.t }
type error = Busy | Refused | Unavailable | Unsupported

external allocate : unit -> native = "seuil_custody_allocate"
external lock : native -> string -> int = "seuil_custody_lock"
external descriptor : native -> Unix.file_descr = "seuil_custody_descriptor"
external release : native -> bool = "seuil_custody_close"

let acquire anchor =
  let native = allocate () in
  let adopted = ref false in
  Fun.protect
    ~finally:(fun () -> if not !adopted then ignore (release native))
    (fun () ->
      match Private_local_file.revalidate_anchor anchor with
      | Error _ -> Error Refused
      | Ok () -> (
          match lock native (Private_local_file.anchor_path anchor) with
          | 1 -> Error Busy
          | 3 -> Error Unsupported
          | 0 -> (
              try
                if
                  not
                    (Private_local_file.anchor_matches anchor
                       (Unix.fstat (descriptor native)))
                then Error Refused
                else
                  match Private_local_file.revalidate_anchor anchor with
                  | Error _ -> Error Refused
                  | Ok () ->
                      let handle =
                        { native; owner = Domain.self (); anchor;
                          live = Atomic.make true; revision=Atomic.make 0; closed = false }
                      in
                      let result = Ok handle in
                      adopted := true;
                      result
              with Unix.Unix_error _ -> Error Unavailable)
          | _ -> Error Unavailable))

let close handle =
  if handle.owner <> Domain.self () then Error Refused
  else if handle.closed then Ok ()
  else (
    Atomic.set handle.live false;
    handle.closed <- true;
    if release handle.native then Ok () else Error Unavailable)

let check handle =
  if handle.closed || not (Atomic.get handle.live) ||
    handle.owner <> Domain.self () then Error Refused
  else
    try
      if not (Private_local_file.anchor_matches handle.anchor
        (Unix.fstat (descriptor handle.native))) then Error Refused
      else Result.map_error (fun _ -> Refused)
        (Private_local_file.revalidate_anchor handle.anchor)
    with Unix.Unix_error _ -> Error Unavailable

let liveness handle =
  match check handle with
  | Error error -> Error error
  | Ok () -> Ok {token_live=handle.live;token_revision=handle.revision}

let still_live token = Atomic.get token.token_live
let revision token = Atomic.get token.token_revision
let rec advance_revision handle =
  if handle.owner<>Domain.self() || handle.closed || not(Atomic.get handle.live)
  then Error Refused else
  let before=Atomic.get handle.revision in
  if before=max_int then (Atomic.set handle.live false;Error Refused)
  else if Atomic.compare_and_set handle.revision before (before+1) then Ok ()
  else advance_revision handle
