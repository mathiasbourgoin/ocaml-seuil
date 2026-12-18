type bucket = { since_ns : int64; failures : int }
type t = { failures : (string, bucket) Hashtbl.t; mutable events : int }

let window_ns = 60_000_000_000L
let max_failures = 5
let key credential_id =
  Digestif.SHA256.(to_raw_string (digest_string credential_id))

let live now since =
  Int64.unsigned_compare now since >= 0
  && Int64.unsigned_compare (Int64.sub now since) window_ns < 0

let create () = { failures = Hashtbl.create 32; events = 0 }

let record t ~credential_id ~now_ns =
  t.events <- t.events + 1;
  if t.events mod 128 = 0 then
    Hashtbl.filter_map_inplace (fun _ bucket ->
      if live now_ns bucket.since_ns
         || Int64.unsigned_compare now_ns bucket.since_ns < 0
      then Some bucket else None) t.failures;
  let credential = key credential_id in
  let bucket = match Hashtbl.find_opt t.failures credential with
    | Some old when live now_ns old.since_ns ->
      { old with failures = min max_failures (old.failures + 1) }
    | Some old when Int64.unsigned_compare now_ns old.since_ns < 0 ->
      { old with failures = max_failures }
    | _ -> { since_ns = now_ns; failures = 1 } in
  Hashtbl.replace t.failures credential bucket

let clear t ~credential_id = Hashtbl.remove t.failures (key credential_id)

let count t ~credential_id ~now_ns =
  match Hashtbl.find_opt t.failures (key credential_id) with
  | Some bucket when live now_ns bucket.since_ns -> bucket.failures
  | _ -> 0

let size t = Hashtbl.length t.failures
