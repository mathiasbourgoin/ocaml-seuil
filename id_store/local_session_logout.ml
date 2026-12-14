type t = {
  location : Local_db.location;
  subject : string;
  rp_id : string;
  origin : string;
  now : unit -> float;
  mono_clock : unit -> Mtime.t;
  owner : Domain.id;
}

type error = Invalid_configuration | Refused | Unavailable | Indeterminate
let ( let* ) = Result.bind
let db value = Result.map_error (fun _ -> Unavailable) value

let configure location ~owner_subject ~rp_id ~origin ~now ~mono_clock =
  if owner_subject = "" || String.length owner_subject > 256 then Error Invalid_configuration
  else match Enrolment_transaction.configure location ~rp_id ~origin with
  | Error _ -> Error Invalid_configuration
  | Ok _ -> Ok {location;subject=owner_subject;rp_id;origin;now;mono_clock;owner=Domain.self ()}

let revoke ~deadline t ~session ~csrf ~headers =
  if Domain.self () <> t.owner
     || Browser_request.session_context_cookies headers <> Some(session,csrf)
  then Error Refused else
  (* Storage's generic exception conversion must not erase trusted callbacks. *)
  let primary = ref None in
  let callback f () = match !primary with
    | Some captured -> Connection.Foreign_primary.propagate captured
    | None -> match Connection.Foreign_primary.capture f with
        | Ok value -> value
        | Error captured -> primary := Some captured;
            Connection.Foreign_primary.propagate captured in
  let mono = callback t.mono_clock and wall = callback t.now in
  let within () = if Mtime.compare (mono ()) deadline < 0 then Ok () else Error Refused in
  let cleanup_failed = ref false in
  let outcome =
    let* () = within () in
    let* c = db (Local_db.open_current ~deadline:(mono,deadline) t.location) in
    Fun.protect ~finally:(fun () ->
      match Connection.Foreign_primary.capture (fun () -> Connection.close c) with
      | Ok (Ok ()) -> ()
      | Ok (Error _) -> cleanup_failed := true
      | Error captured ->
          match !primary with
          | Some _ -> ()
          | None -> Connection.Foreign_primary.propagate captured) (fun () ->
      match Connection.immediate ~before_commit:within c (fun () ->
        let* () = within () in
        let* rows = db (Connection.select c
          "SELECT subject,rp_id,origin,closed_at FROM owner_bootstrap_state WHERE id = 1" []) in
        let* () = match rows with
          | [[Some subject;Some rp;Some origin;Some _]]
            when subject=t.subject && rp=t.rp_id && origin=t.origin -> Ok ()
          | _ -> Error Refused in
        let* micros = Result.map_error (fun _ -> Unavailable)
          (Recovery_clock.observe_with c ~now:wall) in
        let now = micros / 1_000_000 in
        let* () = Result.map_error (fun _ -> Refused)
          (Browser_request.check ~issuer:t.origin ~headers ~csrf_token:(Some csrf)
            ~lookup:(Browser_session.lookup c ~now)) in
        let* authenticated = db (Session.authenticate c ~session ~now ~idle_timeout:43_200) in
        let* () = match authenticated with
          | Session.Authenticated subject when subject=t.subject -> Ok ()
          | _ -> Error Refused in
        let* revoked = db (Session.revoke_current c ~session ~now ~idle_timeout:43_200) in
        match revoked with
        | Session.Authenticated subject when subject=t.subject -> within ()
        | _ -> Error Refused)
      with
      | Ok result -> result
      | Error _ -> Error Indeterminate)
  in
  match !primary with
  | Some captured -> Connection.Foreign_primary.propagate captured
  | None -> match outcome with
    | Ok () when !cleanup_failed -> Error Indeterminate
    | Ok () -> (match within () with Ok () -> Ok () | Error _ -> Error Indeterminate)
    | Error _ as error -> error
