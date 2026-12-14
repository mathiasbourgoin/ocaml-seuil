(* Storage-only browser-session gate. See session.mli. *)

open Connection

type outcome =
  | Authenticated of string
  | Unknown
  | Revoked
  | Idle
  | Expired
  | Invalid_idle_timeout

type stored = Missing | Found of string * bool * int * int

let ( let* ) = Result.bind
let flatten = function Ok result -> result | Error error -> Error error

(* A clock that moved backwards is no idle elapsed time.  The subtraction
   itself happens as an [int64]: a database carrying extreme, malformed-ish
   timestamps must not overflow an OCaml [int] into accepting an idle handle.
   At the exact boundary the session is idle. *)
let is_idle ~now ~last_seen ~idle_timeout =
  now >= last_seen
  && Int64.compare
       (Int64.sub (Int64.of_int now) (Int64.of_int last_seen))
       (Int64.of_int idle_timeout)
     >= 0

let read c hash =
  let* rows =
    Connection.select c
      "SELECT subject, revoked, last_seen_at, absolute_expiry FROM sessions \
       WHERE session_hash = ?1"
      [ Blob hash ]
  in
  match rows with
  | [] -> Ok Missing
  | [ [ Some subject; Some revoked; Some last_seen; Some absolute_expiry ] ]
    -> (
      match
        (int_of_string_opt last_seen, int_of_string_opt absolute_expiry)
      with
      | Some last_seen, Some absolute_expiry ->
          Ok (Found (subject, revoked <> "0", last_seen, absolute_expiry))
      | _ -> Error (Sqlite "a session's timestamps could not be read"))
  | _ -> Error (Sqlite "a session row could not be read")

let touch c hash ~now =
  let* changed =
    Connection.run c
      "UPDATE sessions SET last_seen_at = MAX(last_seen_at, ?1) WHERE \
       session_hash = ?2 AND revoked = 0 AND absolute_expiry > ?1"
      [ Int now; Blob hash ]
  in
  if changed = 1 then Ok ()
  else Error (Sqlite "a live session could not be touched")

let authenticate c ~session ~now ~idle_timeout =
  if idle_timeout <= 0 then Ok Invalid_idle_timeout
  else
    let hash = Issuance.hash session in
    flatten
      (Connection.joined c (fun () ->
           let* found = read c hash in
           match found with
           | Missing -> Ok Unknown
           | Found (_, true, _, _) -> Ok Revoked
           | Found (_, false, _, absolute_expiry) when absolute_expiry <= now ->
               Ok Expired
           | Found (_, false, last_seen, _)
             when is_idle ~now ~last_seen ~idle_timeout ->
               Ok Idle
           | Found (subject, false, _, _) ->
               let* () = touch c hash ~now in
               Ok (Authenticated subject)))

let revoke_current c ~session ~now ~idle_timeout =
  flatten (Connection.joined c (fun () ->
    let* outcome = authenticate c ~session ~now ~idle_timeout in
    match outcome with
    | Authenticated _ ->
        let* changed = Connection.run c
          "UPDATE sessions SET revoked = 1 WHERE session_hash = ?1 AND revoked = 0"
          [Blob (Issuance.hash session)] in
        if changed = 1 then Ok outcome
        else Error (Sqlite "current session revocation refused")
    | other -> Ok other))
