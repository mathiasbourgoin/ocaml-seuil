type job = { identity : unit ref; mutable cancelled : bool }
type pool = Legacy | Owned
type t = {
  owner : Domain.id;
  pool : pool;
  identity : unit ref;
  mutable closed : bool;
  mutable current : job option;
}

let mutex = Mutex.create ()
let reserved = ref None
let owned_reserved = ref []
let locked operation =
  Mutex.lock mutex;
  Fun.protect ~finally:(fun () -> Mutex.unlock mutex) operation
let own t = t.owner = Domain.self ()
let is_reserved t = match t.pool with
  | Legacy -> (match !reserved with
      | Some identity -> identity == t.identity | None -> false)
  | Owned -> List.exists (fun identity -> identity == t.identity) !owned_reserved
let matches t (job : job) = match t.current with
  | Some current -> current.identity == job.identity
  | None -> false
let release_if_drained t =
  if t.closed && t.current = None && is_reserved t then
    match t.pool with
    | Legacy -> reserved := None
    | Owned -> owned_reserved := List.filter (fun identity -> identity != t.identity) !owned_reserved

let context pool =
  {owner = Domain.self (); pool; identity = ref (); closed = false; current = None}

let configure () = locked (fun () -> match !reserved with
  | Some _ -> Error ()
  | None ->
    let context = context Legacy in
    reserved := Some context.identity;
    Ok context)

let configure_owned () = locked (fun () ->
  if List.length !owned_reserved >= 2 then Error () else
  let context = context Owned in
  owned_reserved := context.identity :: !owned_reserved;
  Ok context)

let begin_job t = locked (fun () ->
  if not (own t && is_reserved t) || t.closed || t.current <> None
  then Error () else
  let job = {identity = ref (); cancelled = false} in
  t.current <- Some job;
  Ok job)

let cancel t job = locked (fun () ->
  if own t && matches t job then job.cancelled <- true)

let publishable t job = locked (fun () ->
  own t && is_reserved t && not t.closed && matches t job && not job.cancelled)

let finish_job t job = locked (fun () ->
  if own t && matches t job then (
    t.current <- None;
    release_if_drained t))

let close t = locked (fun () ->
  if own t then (
    t.closed <- true;
    Option.iter (fun job -> job.cancelled <- true) t.current;
    release_if_drained t))

let drained t = locked (fun () -> own t && t.closed && t.current = None)
