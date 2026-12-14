module type DEPENDENCIES = sig
  val now : unit -> float
  val fresh_session : unit -> (string, unit) result
  val audit : string -> unit
end

module type S = sig
  type t
  module Start_error : sig
    type t = Configuration_hygiene_rejected | Store_refused | Unavailable
  end
  module Close_error : sig
    type t = Already_closed | Unavailable
  end
  module Begin_error : sig
    type t = Closed | Invalid_time | Context_refused | Challenge_refused | Unavailable
  end
  module Context_error : sig
    type t = Closed | Invalid_time | Entropy_refused | Clock_rewound
      | Rate_limited | Capacity_exhausted | Unavailable
  end
  module Finish_error : sig
    type t = Closed | Invalid_time | Context_refused | Credential_refused
      | Assertion_refused of Seuil.assertion_error | Counter_refused | Unavailable
  end
  module Whoami_error : sig
    type t = Closed | Invalid_time | Session_refused | Unavailable
  end
  val start : database:string -> rp_id:string -> origin:string -> (t, Start_error.t) result
  val start_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    database:string -> rp_id:string -> origin:string -> (t,Start_error.t) result
  val begin_assertion : t -> (string, Begin_error.t) result
  val create_browser_context : t -> fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Context_error.t) result
  val begin_browser_context : t -> context:string -> csrf:string ->
    (string, Begin_error.t) result
  val finish_assertion : t -> credential_id:string -> assertion:Seuil.assertion -> (string, Finish_error.t) result
  val finish_browser_assertion :
    t -> credential_id:string -> assertion:Seuil.assertion ->
    fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Finish_error.t) result
  val finish_browser_context :
    t -> context:string -> csrf:string -> credential_id:string -> assertion:Seuil.assertion ->
    fresh_csrf:(unit -> (string, unit) result) ->
    ((string * string), Finish_error.t) result
  val whoami : t -> session:string -> (string, Whoami_error.t) result
  val close : t -> (unit, Close_error.t) result
end

module Make (Dependencies : DEPENDENCIES) : S = struct
  type t = { connection : Connection.t; relying_party : Seuil.relying_party; mutable closed : bool }

  module Start_error = struct
    type t = Configuration_hygiene_rejected | Store_refused | Unavailable
  end
  module Close_error = struct
    type t = Already_closed | Unavailable
  end
  module Begin_error = struct
    type t = Closed | Invalid_time | Context_refused | Challenge_refused | Unavailable
  end
  module Context_error = struct
    type t = Closed | Invalid_time | Entropy_refused | Clock_rewound
      | Rate_limited | Capacity_exhausted | Unavailable
  end
  module Finish_error = struct
    type t = Closed | Invalid_time | Context_refused | Credential_refused
      | Assertion_refused of Seuil.assertion_error | Counter_refused | Unavailable
  end
  module Whoami_error = struct
    type t = Closed | Invalid_time | Session_refused | Unavailable
  end

  let ( let* ) = Result.bind

  let hygienic value =
    value <> "" && String.for_all (fun c ->
      let code = Char.code c in code > 31 && code <> 127) value

  (* A strict upper bound also keeps seven-day addition inside OCaml's int.
     Float.of_int max_int rounds upward, so checking against that directly
     would admit an out-of-range integer conversion. *)
  let max_instant = float_of_int (max_int - 604_800)
  let valid_time now = Float.is_finite now && now >= 0. && now < max_instant

  let start ~database ~rp_id ~origin =
    if not (hygienic rp_id && hygienic origin) then Error Start_error.Configuration_hygiene_rejected
    else
      try
        match Schema.open_for_service database with
        | Ok connection ->
          Ok { connection; relying_party = { Seuil.rp_id; origin; require_user_verification = true };
               closed = false }
        | Error (Schema.Absent _ | Schema.Older _ | Schema.Newer _ | Schema.Malformed _) ->
          Error Start_error.Store_refused
        | Error (Schema.Unavailable _) -> Error Start_error.Unavailable
      with _ -> Error Start_error.Unavailable

  let start_before ~now ~deadline ~database ~rp_id ~origin =
    let callback_failure = ref None in
    let now () = match !callback_failure with
      | Some _ -> deadline
      | None -> match Connection.Foreign_primary.capture now with
          | Ok value -> value
          | Error primary -> callback_failure := Some primary; deadline in
    let outcome =
      if not (hygienic rp_id && hygienic origin) then
        Error Start_error.Configuration_hygiene_rejected
      else if Mtime.compare (now ()) deadline >= 0 then Error Start_error.Unavailable
      else
        match Schema.open_for_service ~deadline:(now, deadline) database with
        | Error (Schema.Absent _ | Schema.Older _ | Schema.Newer _ | Schema.Malformed _) ->
            Error Start_error.Store_refused
        | Error (Schema.Unavailable _) -> Error Start_error.Unavailable
        | Ok connection ->
            let delivered = match Connection.Foreign_primary.capture
                (fun () -> Mtime.compare (now ()) deadline < 0) with
              | Ok value -> value
              | Error primary -> Connection.Foreign_primary.after_cleanup primary
                  (fun () -> ignore (Connection.close connection)) in
            if not delivered then (
              match !callback_failure with
              | Some primary -> Connection.Foreign_primary.after_cleanup primary
                  (fun () -> ignore (Connection.close connection))
              | None -> ignore (Connection.close connection); Error Start_error.Unavailable)
            else
              (match Connection.Foreign_primary.capture
                  (fun () -> Connection.release_startup_deadline connection) with
              | Error primary -> Connection.Foreign_primary.after_cleanup primary
                  (fun () -> ignore (Connection.close connection))
              | Ok (Error _) -> ignore (Connection.close connection); Error Start_error.Unavailable
              | Ok (Ok connection) ->
                  Ok {connection; relying_party={Seuil.rp_id;origin;require_user_verification=true};closed=false})
    in
    match !callback_failure with Some primary -> Connection.Foreign_primary.propagate primary | None -> outcome

  let begin_assertion t =
    if t.closed then Error Begin_error.Closed
    else
      try
        let now = Dependencies.now () in
        if not (valid_time now) then Error Begin_error.Invalid_time
        else
          match Webauthn.issue t.connection ~relying_party:t.relying_party ~now ~ttl:60. with
          | Ok challenge -> Ok challenge
          | Error _ -> Error Begin_error.Challenge_refused
      with _ -> Error Begin_error.Unavailable

  let create_browser_context t ~fresh_csrf =
    if t.closed then Error Context_error.Closed
    else
      try
        let instant = Dependencies.now () in
        if not (valid_time instant) then Error Context_error.Invalid_time
        else
          match Dependencies.fresh_session () with
          | Error () -> Error Context_error.Entropy_refused
          | Ok handle ->
            (match fresh_csrf () with
            | Error () -> Error Context_error.Entropy_refused
            | Ok csrf ->
            (match Prelogin.create t.connection ~now:(int_of_float instant) ~handle ~csrf with
             | Ok () -> Ok (handle, csrf)
             | Error Prelogin.Clock_rewound -> Error Context_error.Clock_rewound
             | Error Prelogin.Rate_limited -> Error Context_error.Rate_limited
             | Error Prelogin.Capacity_exhausted -> Error Context_error.Capacity_exhausted
             | Error _ -> Error Context_error.Unavailable))
      with _ -> Error Context_error.Unavailable

  let begin_browser_context t ~context ~csrf =
    if t.closed then Error Begin_error.Closed
    else
      try
        let instant = Dependencies.now () in
        if not (valid_time instant) then Error Begin_error.Invalid_time
        else
          let now = int_of_float instant in
          let issued = Connection.immediate t.connection (fun () ->
            let* _ =
              match Prelogin.live_challenge t.connection ~now ~handle:context ~csrf with
              | Ok value -> Ok value
              | Error _ -> Error Begin_error.Context_refused in
            let* challenge =
              match Webauthn.issue t.connection ~relying_party:t.relying_party ~now:instant ~ttl:60. with
              | Ok value -> Ok value
              | Error _ -> Error Begin_error.Challenge_refused in
            match Prelogin.bind_challenge t.connection ~now ~handle:context ~csrf ~challenge with
            | Ok () -> Ok challenge
            | Error _ -> Error Begin_error.Context_refused) in
          match issued with
          | Ok result -> result
          | Error _ -> Error Begin_error.Unavailable
      with _ -> Error Begin_error.Unavailable

  let finish t ~credential_id ~assertion ~fresh_csrf ~prelogin =
    if t.closed then Error Finish_error.Closed
    else
      try
        let now = Dependencies.now () in
        if not (valid_time now) then Error Finish_error.Invalid_time
        else
          let seconds = int_of_float now in
          let expiry = seconds + 604_800 in
          let audit_session line =
            match fresh_csrf with
            | None -> Dependencies.audit line
            | Some _ -> ()
          in
          let performed = Connection.immediate t.connection (fun () ->
            let* context_challenge =
              match prelogin with
              | None -> Ok None
              | Some (context, csrf) ->
                (match Prelogin.live_challenge t.connection ~now:seconds ~handle:context ~csrf with
                 | Ok (Some challenge_hash) -> Ok (Some challenge_hash)
                 | _ -> Error Finish_error.Context_refused) in
            let* found =
              match Passkey.lookup t.connection ~credential_id with
              | Ok (Passkey.Found { subject; credential }) -> Ok (subject, credential)
              | Ok Passkey.Unknown_or_inactive -> Error Finish_error.Credential_refused
              | Error _ -> Error Finish_error.Unavailable in
            let subject, credential = found in
            let storage =
              match context_challenge with
              | None -> Webauthn.storage t.connection ~now
              | Some challenge_hash -> Prelogin.scoped_storage t.connection ~now ~challenge_hash in
            let* accepted =
              match Seuil.assertion_ceremony_read storage t.relying_party credential assertion now with
              | Ok accepted -> Ok accepted
              | Error reason -> Error (Finish_error.Assertion_refused reason) in
            let* () =
              match Passkey.advance_sign_count t.connection ~credential_id
                      ~previous:credential.sign_count ~next:accepted.new_sign_count with
              | Ok Passkey.Advanced -> Ok ()
              | Ok (Passkey.Stale_or_inactive | Passkey.Invalid_sign_count) ->
                Error Finish_error.Counter_refused
              | Error _ -> Error Finish_error.Unavailable in
            let* secret =
              match (try Dependencies.fresh_session () with _ -> Error ()) with
              | Ok secret when
                  (match prelogin with
                   | None -> true
                   | Some (context, csrf) ->
                     secret <> context && secret <> csrf) -> Ok secret
              | Ok _ -> Error Finish_error.Unavailable
              | Error () ->
                (try Dependencies.audit "session issuance failed" with _ -> ());
                Error Finish_error.Unavailable in
            let* () =
              match fresh_csrf with
              | None -> Ok ()
              | Some _ ->
                (try Dependencies.audit "browser session issuance attempted"; Ok ()
                 with _ -> Error Finish_error.Unavailable) in
            match Issuance.session t.connection ~audit:audit_session
                    ~fresh:(fun () -> secret)
                    ~subject ~now:seconds ~absolute_expiry:expiry with
            | Ok handle -> (
              match fresh_csrf with
              | None -> Ok (handle, None)
              | Some draw ->
                let token = try draw () with _ -> Error () in
                (match token with
                | Error () -> Error Finish_error.Unavailable
                | Ok csrf when csrf <> handle &&
                    (match prelogin with
                     | None -> true
                     | Some (context, context_csrf) ->
                       csrf <> context && csrf <> context_csrf) ->
                  (match Browser_session.bind t.connection ~session:handle ~csrf with
                  | Error _ -> Error Finish_error.Unavailable
                  | Ok () ->
                    (match prelogin with
                    | None -> Ok (handle, Some csrf)
                    | Some (context, context_csrf) ->
                      (match Prelogin.consume t.connection ~now:seconds ~handle:context ~csrf:context_csrf with
                      | Ok () -> Ok (handle, Some csrf)
                      | Error _ -> Error Finish_error.Context_refused)))
                | Ok _ -> Error Finish_error.Unavailable))
            | Error _ -> Error Finish_error.Unavailable) in
          match performed with
          | Ok result -> result
          | Error _ -> Error Finish_error.Unavailable
      with _ -> Error Finish_error.Unavailable

  let finish_assertion t ~credential_id ~assertion =
    match finish t ~credential_id ~assertion ~fresh_csrf:None ~prelogin:None with
    | Ok (handle, _) -> Ok handle
    | Error error -> Error error

  let finish_browser_assertion t ~credential_id ~assertion ~fresh_csrf =
    match finish t ~credential_id ~assertion ~fresh_csrf:(Some fresh_csrf) ~prelogin:None with
    | Ok (handle, Some csrf) -> Ok (handle, csrf)
    | Ok (_, None) -> Error Finish_error.Unavailable
    | Error error -> Error error

  let finish_browser_context t ~context ~csrf ~credential_id ~assertion ~fresh_csrf =
    match finish t ~credential_id ~assertion ~fresh_csrf:(Some fresh_csrf)
            ~prelogin:(Some (context, csrf)) with
    | Ok (handle, Some csrf) -> Ok (handle, csrf)
    | Ok (_, None) -> Error Finish_error.Unavailable
    | Error error -> Error error

  let whoami t ~session =
    if t.closed then Error Whoami_error.Closed
    else
      try
        let now = Dependencies.now () in
        if not (valid_time now) then Error Whoami_error.Invalid_time
        else
          match Session.authenticate t.connection ~session ~now:(int_of_float now)
                  ~idle_timeout:43_200 with
          | Ok (Session.Authenticated subject) -> Ok subject
          | Ok _ -> Error Whoami_error.Session_refused
          | Error _ -> Error Whoami_error.Unavailable
      with _ -> Error Whoami_error.Unavailable

  let close t =
    if t.closed then Error Close_error.Already_closed
    else
      try
        match Connection.close t.connection with
        | Ok () -> t.closed <- true; Ok ()
        | Error _ -> Error Close_error.Unavailable
      with _ -> Error Close_error.Unavailable
end
