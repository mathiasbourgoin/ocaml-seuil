open Connection

type slot = {
  operation_hash : string;
  custody_deadline : Mtime.t;
  phase_deadline : Mtime.t;
}

type mode = Operator | Consumer

type t = {
  mode : mode;
  location : Local_db.location;
  rp : Seuil.relying_party;
  profile_hash : string;
  now : unit -> float;
  mono_clock : unit -> Mtime.t;
  owner : Domain.id;
  custody_hash : string;
  mutable slots : slot list;
  mutable closed : bool;
}

type error =
  | Invalid_configuration
  | Refused
  | Busy
  | Rate_limited
  | Entropy_unavailable
  | Clock_refused
  | Store_unavailable
  | Indeterminate

type begin_result = {
  operation : string;
  binding : string;
  challenge : string;
  subject : string;
  rp_id : string;
}

type status = Awaiting_registration | Completed | Closed | Unknown
type provenance = Validated | Absent
type provenance_error = Invalid_subject | Unavailable

let ( let* ) = Result.bind
let hash = Issuance.hash
let db value = Result.map_error (fun _ -> Store_unavailable) value
let ordinary = function Sys.Break | Out_of_memory -> false | _ -> true

let generator =
  Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let fresh () =
  try
    Ok
      (Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet
         (Mirage_crypto_rng.generate ~g:generator 32))
  with Unix.Unix_error _ | Failure _ -> Error Entropy_unavailable

let configure_mode mode ~profile location ~rp_id ~origin ~now ~mono_clock =
  let* () =
    match mode with
    | Operator -> Ok ()
    | Consumer when String.length profile > 0 && String.length profile <= 64
                    && String.for_all (function 'a'..'z' | 'A'..'Z' | '0'..'9' | '-' | '_' -> true | _ -> false) profile -> Ok ()
    | Consumer -> Error Invalid_configuration
  in
  let* _ =
    Result.map_error
      (fun _ -> Invalid_configuration)
      (Enrolment_transaction.configure location ~rp_id ~origin)
  in
  let* custody = fresh () in
  Ok
    {
      mode;
      location;
      rp = { Seuil.rp_id; origin; require_user_verification = true };
      profile_hash =
        (match mode with
         | Operator -> hash (rp_id ^ "\000" ^ origin)
         | Consumer -> hash ("consumer-admission\000" ^ profile ^ "\000" ^ rp_id ^ "\000" ^ origin));
      now;
      mono_clock;
      owner = Domain.self ();
      custody_hash = hash custody;
      slots = [];
      closed = false;
    }

let configure location ~rp_id ~origin ~now ~mono_clock =
  configure_mode Operator ~profile:"" location ~rp_id ~origin ~now ~mono_clock

let configure_consumer location ~profile ~rp_id ~origin ~now ~mono_clock =
  configure_mode Consumer ~profile location ~rp_id ~origin ~now ~mono_clock

(* SQL is a closed constant in every call below.  The marker denotes exactly
   one of two schema-owned prefixes, never caller input. *)
let sql t statement =
  let prefix =
    match t.mode with Operator -> "onboarding_" | Consumer -> "consumer_onboarding_"
  in
  String.concat prefix (String.split_on_char '@' statement)

let within t deadline =
  try
    if Mtime.compare (t.mono_clock ()) deadline < 0 then Ok ()
    else Error Refused
  with error when ordinary error -> Error Clock_refused

let after t seconds =
  try
    match
      Mtime.add_span (t.mono_clock ())
        (Mtime.Span.of_uint64_ns
           (Int64.mul (Int64.of_int seconds) 1_000_000_000L))
    with
    | Some value -> Ok value
    | None -> Error Clock_refused
  with error when ordinary error -> Error Clock_refused

let scope_live t browser =
  try
    if Int64.compare (Mtime.to_uint64_ns (t.mono_clock ()))
        (Sealed_prelogin.context_expires_ns browser) < 0 then Ok ()
    else Error Refused
  with error when ordinary error -> Error Clock_refused

let minimum a b = if Mtime.compare a b < 0 then a else b

let token value =
  String.length value > 0
  && String.length value <= 8192
  && String.for_all
       (function
         | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '-' | '_' -> true | _ -> false)
       value

let subject_valid value =
  String.length value > 0
  && String.length value <= 64
  && String.is_valid_utf_8 value
  && not (String.contains value '\000')

let observed c t =
  Result.map_error
    (fun _ -> Clock_refused)
    (Recovery_clock.observe_with c ~now:t.now)

let with_owned ?(phase = ref None) ?scope ~deadline t f =
  if t.closed || Domain.self () <> t.owner then Error Refused
  else
    let* () = within t deadline in
    let* c =
      db (Local_db.open_current ~deadline:(t.mono_clock, deadline) t.location)
    in
    let outcome =
      Fun.protect
        ~finally:(fun () -> ignore (Connection.close c))
        (fun () ->
          let wall now =
            match !phase with
            | None -> Ok ()
            | Some expiry ->
                if Float.is_finite now && now < expiry then Ok ()
                else Error Refused
          in
          let before_commit () =
            let* () = within t deadline in
            let* () = match scope with
              | None -> Ok () | Some browser -> scope_live t browser in
            let* us = observed c t in
            let* () = wall (float_of_int us /. 1_000_000.) in
            within t deadline
          in
          match
            Connection.immediate ~before_commit c (fun () ->
                let* () = within t deadline in
                let* () = match scope with
                  | None -> Ok () | Some browser -> scope_live t browser in
                let* us = observed c t in
                f c (float_of_int us /. 1_000_000.))
          with
          | Ok (Error error) -> Error error
          | Error _ -> Error Indeterminate
          | Ok (Ok result) -> (
              let delivered =
                try
                  let* () = within t deadline in
                  let* () = wall (t.now ()) in
                  within t deadline
                with error when ordinary error -> Error Clock_refused
              in
              match delivered with
              | Ok () -> Ok result
              | Error _ -> Error Indeterminate))
    in
    match outcome with
    | Error _ -> outcome
    | Ok result -> (
        let delivered =
          try
            let* () = within t deadline in
            let* () =
              match !phase with
              | None -> Ok ()
              | Some expiry ->
                  let now = t.now () in
                  if Float.is_finite now && now < expiry then Ok ()
                  else Error Refused
            in
            within t deadline
          with error when ordinary error -> Error Clock_refused
        in
        match delivered with
        | Ok () -> Ok result
        | Error _ -> Error Indeterminate)

let with_owned_readonly ~deadline t f =
  if t.closed || Domain.self () <> t.owner then Error Refused
  else
    let* () = within t deadline in
    let* c =
      db (Local_db.open_current ~deadline:(t.mono_clock, deadline) t.location) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
      let* () = within t deadline in
      let* observed_us = Result.map_error (fun _ -> Clock_refused)
          (Recovery_clock.read_with c ~now:t.now) in
      let* result = f c (float_of_int observed_us /. 1_000_000.) in
      let* () = within t deadline in
      Ok result)

let no_history c subject =
  let* rows =
    db
      (Connection.select c
         "SELECT (SELECT count(*) FROM credentials WHERE subject=?1) + (SELECT \
          count(*) FROM owner_bootstrap_state WHERE subject=?1)"
         [ Text subject ])
  in
  match rows with [ [ Some "0" ] ] -> Ok () | _ -> Error Refused

let count c sql values =
  let* rows = db (Connection.select c sql values) in
  match rows with
  | [ [ Some value ] ] -> (
      match int_of_string_opt value with
      | Some value when value >= 0 -> Ok value
      | _ -> Error Store_unavailable)
  | _ -> Error Store_unavailable

let scope_hash browser = Sealed_prelogin.context_hash browser

let unused_scope c browser =
  Result.map_error (fun _ -> Refused)
    (Consumed_scope.unused c ~scope_hash:(scope_hash browser))

let prune_invitations ?limit c t now =
  let* _ =
    db
      (Connection.run c
         (sql t ("DELETE FROM @invitations WHERE invitation_hash IN (SELECT \
           i.invitation_hash FROM @invitations i WHERE \
           i.profile_hash=?1 AND i.expires_at<=?2 AND NOT EXISTS(SELECT 1 FROM \
           @operations o WHERE o.invitation_hash=i.invitation_hash)"
         ^
         match limit with
         | None -> ")"
         | Some _ -> " ORDER BY i.expires_at,i.invitation_hash LIMIT ?3)"))
         ([ Blob t.profile_hash; Real now ]
         @ match limit with None -> [] | Some value -> [ Int value ]))
  in
  Ok ()

let issue_for ~deadline t ~subject =
  if not (subject_valid subject) then Error Refused
  else
    let* own_budget = after t 5 in
    let deadline = minimum deadline own_budget in
    with_owned ~deadline t (fun c now ->
        let* () = no_history c subject in
        let* () = prune_invitations ~limit:64 c t now in
        let* existing =
          count c
            (sql t "SELECT count(*) FROM @invitations WHERE profile_hash=?1 \
             AND expires_at>?2")
            [ Blob t.profile_hash; Real now ]
        in
        if existing >= 64 then Error Busy
        else
          let* invitation = fresh () in
          let* changed =
            db
              (Connection.run c
                 (sql t "INSERT INTO @invitations \
                  (invitation_hash,profile_hash,subject,rp_id,origin,issuer,issued_at,expires_at) \
                  VALUES (?1,?2,?3,?4,?5,?6,?7,?8)")
                 [
                   Blob (hash invitation);
                   Blob t.profile_hash;
                   Text subject;
                   Text t.rp.rp_id;
                   Text t.rp.origin;
                   Text (match t.mode with Operator -> "host-operator" | Consumer -> "consumer-admission");
                   Real now;
                   Real (now +. 600.);
                 ])
          in
          if changed = 1 then Ok invitation else Error Store_unavailable)

let issue ~deadline t ~subject =
  if t.mode <> Operator then Error Refused
  else issue_for ~deadline t ~subject

let issue_consumer ~deadline t ~admit =
  if t.mode <> Consumer then Error Refused
  else
    let admitted =
      try admit () with error when ordinary error -> false
    in
    if not admitted then Error Refused
    else
      let* subject = fresh () in
      let* invitation = issue_for ~deadline t ~subject in
      Ok (subject, invitation)

let prune c t now =
  let* _ =
    db
      (Connection.run c
         (sql t "DELETE FROM @operations WHERE profile_hash=?1 AND \
          COALESCE(terminal_at,MIN(expires_at,phase_expires_at))+600<=?2")
         [ Blob t.profile_hash; Real now ])
  in
  prune_invitations c t now

let invitation c t secret now =
  if not (token secret) then Error Refused
  else
    let* rows =
      db
        (Connection.select c
           (sql t "SELECT subject,expires_at FROM @invitations WHERE \
            invitation_hash=?1 AND profile_hash=?2 AND rp_id=?3 AND origin=?4 \
            AND consumed_at IS NULL AND expires_at>?5")
           [
             Blob (hash secret);
             Blob t.profile_hash;
             Text t.rp.rp_id;
             Text t.rp.origin;
             Real now;
           ])
    in
    match rows with
    | [ [ Some subject; Some expiry ] ] when subject_valid subject -> (
        match float_of_string_opt expiry with
        | Some expiry when Float.is_finite expiry -> Ok (subject, expiry)
        | _ -> Error Store_unavailable)
    | _ -> Error Refused

let begin_ ~deadline t ~browser ~csrf ~invitation:secret =
  let* custody_deadline = after t 120 in
  let* phase_deadline = after t 60 in
  let deadline = minimum deadline phase_deadline in
  let phase = ref None in
  (* A bounded authenticated probe grants nothing. Only after this lookup can
     the invitation's immutable remaining lifetime narrow the write connection's
     SQL lock budget. The write transaction below revalidates every binding. *)
  let* custody_deadline, phase_deadline, custody_expires, phase_expires =
    with_owned ~phase ~scope:browser ~deadline t (fun c now ->
        let* () = unused_scope c browser in
          let* _, invitation_expiry = invitation c t secret now in
          let custody_expires = min invitation_expiry (now +. 120.) in
          let phase_expires = min custody_expires (now +. 60.) in
          phase := Some phase_expires;
          let* fresh_us = observed c t in
          let remaining_wall = float_of_int fresh_us /. 1_000_000. in
          let clip original expiry =
            if expiry <= remaining_wall then Error Refused
            else
              try
                let span =
                  Mtime.Span.of_uint64_ns
                    (Int64.of_float
                       (Float.floor
                          ((expiry -. remaining_wall) *. 1_000_000_000.)))
                in
                match Mtime.add_span (t.mono_clock ()) span with
                | Some clipped -> Ok (minimum original clipped)
                | None -> Error Clock_refused
              with error when ordinary error -> Error Clock_refused
          in
          let* custody_deadline = clip custody_deadline custody_expires in
          let* phase_deadline = clip phase_deadline phase_expires in
          Ok (custody_deadline, phase_deadline, custody_expires, phase_expires))
  in
  let deadline = minimum deadline (minimum custody_deadline phase_deadline) in
  let admitted = ref None in
  let result =
    with_owned ~phase ~scope:browser ~deadline t (fun c now ->
        let* () = unused_scope c browser in
          let* subject, invitation_expiry = invitation c t secret now in
          if now >= phase_expires || invitation_expiry < custody_expires then
            Error Refused
          else
            let* () = no_history c subject in
            let* () = prune c t now in
            let* attempts = count c
              (sql t "SELECT count(*) FROM @operations WHERE invitation_hash=?1")
              [ Blob (hash secret) ] in
            if attempts >= 3 then Error Rate_limited
            else
              let* operation = fresh () in
              let* binding = fresh () in
              let* challenge =
                Result.map_error
                  (fun _ -> Store_unavailable)
                  (Webauthn.issue c ~relying_party:t.rp ~now
                     ~ttl:(phase_expires -. now))
              in
              let expires = custody_expires in
              phase := Some phase_expires;
              let* changed =
                db
                  (Connection.run c
                     (sql t "INSERT INTO @operations \
                      (operation_hash,binding_hash,browser_hash,csrf_hash,custody_hash,invitation_hash,profile_hash, \
                      subject,rp_id,origin,challenge_hash,created_at,expires_at,phase_expires_at,stage) \
                      SELECT \
                      ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,'registration' \
                      WHERE NOT EXISTS(SELECT 1 FROM @operations \
                      WHERE invitation_hash=?6 AND stage='registration')")
                     [
                       Blob (hash operation);
                       Blob (hash binding);
                       Blob (scope_hash browser);
                       Blob (hash csrf);
                       Blob t.custody_hash;
                       Blob (hash secret);
                       Blob t.profile_hash;
                       Text subject;
                       Text t.rp.rp_id;
                       Text t.rp.origin;
                       Blob (hash challenge);
                       Real now;
                       Real expires;
                       Real phase_expires;
                     ])
              in
              if changed <> 1 then Error Refused
              else (
                admitted :=
                  Some
                    {
                      operation_hash = hash operation;
                      custody_deadline;
                      phase_deadline;
                    };
                Ok
                  { operation; binding; challenge; subject; rp_id = t.rp.rp_id }))
  in
  match (result, !admitted) with
  | (Ok _ | Error Indeterminate), Some slot -> (
      let previous = t.slots in
      (* Retain possibly committed custody before invoking another callback. *)
      t.slots <- slot :: previous;
      let delivered =
        try
          let sample = t.mono_clock () in
          if Mtime.compare sample deadline >= 0 then Error Refused
          else
            let kept =
              List.filter
                (fun old -> Mtime.compare old.custody_deadline sample > 0)
                previous
            in
            let* () = within t deadline in
            let now = t.now () in
            let* () =
              if Float.is_finite now && now < phase_expires then Ok ()
              else Error Refused
            in
            let* () = within t deadline in
            t.slots <- slot :: kept;
            Ok ()
        with error when ordinary error -> Error Clock_refused
      in
      match (result, delivered) with
      | Ok _, Error _ -> Error Indeterminate
      | _ -> result)
  | _ -> result

type row = {
  invitation_hash : string;
  subject : string;
  challenge_hash : string;
  expires : float;
  phase_expires : float;
  stage : string;
  terminal : float option;
}

let row c t ~operation ~binding ~browser ~csrf =
  if not (List.for_all token [ operation; binding; csrf ]) then
    Error Refused
  else
    let* rows =
      db
        (Connection.select c
           (sql t "SELECT \
            invitation_hash,subject,challenge_hash,expires_at,phase_expires_at,stage,terminal_at \
            FROM @operations WHERE operation_hash=?1 AND \
            binding_hash=?2 AND browser_hash=?3 AND csrf_hash=?4 AND \
            custody_hash=?5 AND profile_hash=?6 AND rp_id=?7 AND origin=?8")
           [
             Blob (hash operation);
             Blob (hash binding);
             Blob (scope_hash browser);
             Blob (hash csrf);
             Blob t.custody_hash;
             Blob t.profile_hash;
             Text t.rp.rp_id;
             Text t.rp.origin;
           ])
    in
    match rows with
    | [
     [
       Some invitation_hash;
       Some subject;
       Some challenge_hash;
       Some expires;
       Some phase_expires;
       Some stage;
       terminal;
     ];
    ] -> (
        match
          (float_of_string_opt expires, float_of_string_opt phase_expires)
        with
        | Some expires, Some phase_expires
          when Float.is_finite expires && Float.is_finite phase_expires ->
            let terminal = Option.bind terminal float_of_string_opt in
            Ok
              {
                invitation_hash;
                subject;
                challenge_hash;
                expires;
                phase_expires;
                stage;
                terminal;
              }
        | _ -> Error Store_unavailable)
    | _ -> Error Refused

let pending c t ~now ~operation ~binding ~browser ~csrf phase =
  let* row = row c t ~operation ~binding ~browser ~csrf in
  let expiry = min row.expires row.phase_expires in
  if row.stage <> "registration" || now >= expiry then Error Refused
  else
    let* () = unused_scope c browser in
    phase := Some expiry;
    Ok row

let effective t operation deadline =
  match
    List.find_opt (fun slot -> slot.operation_hash = hash operation) t.slots
  with
  | None -> Error Refused
  | Some slot ->
      Ok (minimum deadline (minimum slot.custody_deadline slot.phase_deadline))

let finish ~deadline t ~browser ~csrf ~operation ~binding ~response =
  let* deadline = effective t operation deadline in
  let phase = ref None in
  with_owned ~phase ~scope:browser ~deadline t (fun c now ->
      let* row = pending c t ~now ~operation ~binding ~browser ~csrf phase in
      let* () = no_history c row.subject in
      let storage =
        Prelogin.scoped_storage c ~now ~challenge_hash:row.challenge_hash
      in
      let* enrolled =
        Result.map_error
          (fun _ -> Refused)
          (Seuil.registration_ceremony_read storage t.rp response now)
      in
      let* inserted =
        db (Passkey.register_new_subject c ~subject:row.subject enrolled)
      in
      if inserted <> Passkey.New_subject_registered then Error Refused
      else
        let* consumed =
          db
            (Connection.run c
               (sql t "UPDATE @invitations SET consumed_at=?1 WHERE \
                invitation_hash=?2 AND consumed_at IS NULL AND profile_hash=?3 \
                AND subject=?4 AND expires_at>?1")
               [
                 Real now;
                 Blob row.invitation_hash;
                 Blob t.profile_hash;
                 Text row.subject;
               ])
        in
        if consumed <> 1 then Error Refused
        else
          let* closed =
            db
              (Connection.run c
                 (sql t "UPDATE @operations SET \
                  stage='completed',terminal_at=?1,completed_credential_id=?2 \
                  WHERE operation_hash=?3 AND custody_hash=?4 AND \
                  stage='registration' AND expires_at>?1 AND \
                  phase_expires_at>?1")
                 [
                   Real now;
                   Blob enrolled.credential_id;
                   Blob (hash operation);
                   Blob t.custody_hash;
                 ])
          in
          if closed <> 1 then Error Refused
          else
            let* () =
              match t.mode with
              | Operator -> Ok ()
              | Consumer ->
                  let* changed =
                    db (Connection.run c
                      "INSERT INTO consumer_onboarding_provenance \
                       (subject,profile_hash,issuer,first_credential_id,registered_at) \
                       VALUES (?1,?2,'consumer-admission',?3,?4)"
                      [ Text row.subject; Blob t.profile_hash;
                        Blob enrolled.credential_id; Real now ])
                  in
                  if changed = 1 then Ok () else Error Store_unavailable
            in
            Result.map_error (fun _ -> Refused)
              (Consumed_scope.insert c ~scope_hash:(scope_hash browser)
                 ~key_id:(Sealed_prelogin.context_key_id browser)
                 ~expires_ns:(Sealed_prelogin.context_expires_ns browser)))

let cancel ~deadline t ~browser ~csrf ~operation ~binding =
  let* deadline = effective t operation deadline in
  let phase = ref None in
  with_owned ~phase ~scope:browser ~deadline t (fun c now ->
      let* _ = pending c t ~now ~operation ~binding ~browser ~csrf phase in
      let* changed =
        db
          (Connection.run c
             (sql t "UPDATE @operations SET stage='closed',terminal_at=?1 \
              WHERE operation_hash=?2 AND custody_hash=?3 AND \
              stage='registration' AND expires_at>?1 AND phase_expires_at>?1")
             [ Real now; Blob (hash operation); Blob t.custody_hash ])
      in
      if changed = 1 then Ok () else Error Refused)

let status ~deadline t ~browser ~csrf ~operation ~binding =
  with_owned_readonly ~deadline t (fun c now ->
      match row c t ~operation ~binding ~browser ~csrf with
      | Error Refused -> Ok Unknown
      | Error error -> Error error
      | Ok row ->
          let expiry = min row.expires row.phase_expires in
          let terminal = Option.value row.terminal ~default:expiry in
          if now >= terminal +. 600. then Ok Unknown
          else if row.stage = "completed" then Ok Completed
          else if row.stage = "closed" || now >= expiry then Ok Closed
          else Ok Awaiting_registration)

let provenance ~deadline t ~subject =
  if t.mode <> Consumer || String.length subject <> 43 || not (token subject)
  then Error Invalid_subject
  else if Domain.self () <> t.owner then Error Unavailable
  else
    try
      let* () = Result.map_error (fun _ -> Unavailable) (within t deadline) in
      let* c = Result.map_error (fun _ -> Unavailable)
        (Local_db.open_current ~deadline:(t.mono_clock, deadline) t.location) in
      let closed = ref (Ok ()) in
      let outcome =
        Fun.protect
          ~finally:(fun () -> closed := Connection.close c)
          (fun () ->
            let* rows = Result.map_error (fun _ -> Unavailable)
              (Connection.select c
                "SELECT issuer,first_credential_id FROM consumer_onboarding_provenance \
                 WHERE subject=?1 AND profile_hash=?2"
                [ Text subject; Blob t.profile_hash ]) in
            let* () = Result.map_error (fun _ -> Unavailable) (within t deadline) in
            match rows with
            | [] -> Ok Absent
            | [ [ Some "consumer-admission"; Some credential_id ] ]
              when String.length credential_id > 0 -> Ok Validated
            | _ -> Error Unavailable)
      in
      let* () = Result.map_error (fun _ -> Unavailable) (within t deadline) in
      let* () = Result.map_error (fun _ -> Unavailable) !closed in
      outcome
    with error when ordinary error -> Error Unavailable

let close ~deadline t =
  let result =
    with_owned ~deadline t (fun c now ->
        let* _ =
          db
            (Connection.run c
               (sql t "UPDATE @operations SET stage='closed', \
                terminal_at=MIN(?1,expires_at,phase_expires_at) WHERE \
                custody_hash=?2 AND stage='registration'")
               [ Real now; Blob t.custody_hash ])
        in
        Ok ())
  in
  (match result with
  | Ok () ->
      t.closed <- true;
      t.slots <- []
  | _ -> ());
  result
