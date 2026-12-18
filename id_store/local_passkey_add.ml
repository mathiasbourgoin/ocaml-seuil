open Connection

type slot = {
  operation_hash : string;
  deadline : Mtime.t;
  phase_deadline : Mtime.t;
}

type t = {
  location : Local_db.location;
  subject : string;
  relying_party : Seuil.relying_party;
  now : unit -> float;
  mono_clock : unit -> Mtime.t;
  owner : Domain.id;
  custody_hash : string;
  mutable slot : slot option;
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
  credential_ids : string list;
  rp_id : string;
}

type registration_options = {
  challenge : string;
  user_id : string;
  rp_id : string;
}

type status =
  | Unknown
  | Awaiting_assertion
  | Awaiting_registration
  | Completed
  | Closed

let ( let* ) = Result.bind
let callback_failure = function Sys.Break | Out_of_memory -> false | _ -> true
let db result = Result.map_error (fun _ -> Store_unavailable) result
let hash = Issuance.hash

let generator =
  Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

let fresh () =
  try Ok (Mirage_crypto_rng.generate ~g:generator 32)
  with Unix.Unix_error _ | Failure _ -> Error Entropy_unavailable

let configure location ~owner_subject ~rp_id ~origin ~now ~mono_clock =
  let* _ =
    Result.map_error
      (fun _ -> Invalid_configuration)
      (Enrolment_transaction.configure location ~rp_id ~origin)
  in
  if owner_subject = "" || String.length owner_subject > 256 then
    Error Invalid_configuration
  else
    let* custody = fresh () in
    Ok
      {
        location;
        subject = owner_subject;
        relying_party =
          { Seuil.rp_id; origin; require_user_verification = true };
        now;
        mono_clock;
        owner = Domain.self ();
        custody_hash = hash custody;
        slot = None;
        closed = false;
      }

let within t deadline =
  try
    if Mtime.compare (t.mono_clock ()) deadline < 0 then Ok ()
    else Error Refused
  with error when callback_failure error -> Error Clock_refused

let sealed c t =
  let* rows =
    db
      (Connection.query c
         "SELECT subject,rp_id,origin,closed_at FROM owner_bootstrap_state \
          WHERE id = 1")
  in
  match rows with
  | [ [ Some subject; Some rp; Some origin; Some _ ] ]
    when subject = t.subject && rp = t.relying_party.rp_id
         && origin = t.relying_party.origin ->
      Ok ()
  | _ -> Error Refused

let browser_token value =
  value <> ""
  && String.length value <= 8192
  && String.for_all
       (function
         | 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '_' -> true | _ -> false)
       value

let authenticated c t ~now ~session ~csrf ~headers =
  if not (browser_token session && browser_token csrf) then Error Refused
  else
    let session_hash = hash session in
    let* () =
      Result.map_error
        (fun _ -> Refused)
        (Browser_request.check ~issuer:t.relying_party.origin ~headers
           ~csrf_token:(Some csrf) ~lookup:(fun ~session_hash:observed ->
             if
               not
                 (Digestif.SHA256.equal
                    (Digestif.SHA256.of_raw_string observed)
                    (Digestif.SHA256.of_raw_string session_hash))
             then Ok None
             else Browser_session.lookup c ~now ~session_hash))
    in
    match Session.authenticate c ~session ~now ~idle_timeout:43_200 with
    | Ok (Session.Authenticated subject) when subject = t.subject -> Ok ()
    | Ok _ -> Error Refused
    | Error _ -> Error Store_unavailable

let with_owned ?(phase = ref None) ~deadline t f =
  if t.closed || Domain.self () <> t.owner then Error Refused
  else
    let* () = within t deadline in
    let* c =
      db (Local_db.open_current ~deadline:(t.mono_clock, deadline) t.location)
    in
    Fun.protect
      ~finally:(fun () -> ignore (Connection.close c))
      (fun () ->
        let phase_check now =
          match !phase with
          | None -> Ok ()
          | Some expiry ->
              if Float.is_finite now && now < expiry then Ok ()
              else Error Refused
        in
        let before_commit () =
          let* () = within t deadline in
          match !phase with
          | None -> Ok ()
          | Some _ ->
              let* micros =
                Result.map_error
                  (fun _ -> Clock_refused)
                  (Recovery_clock.observe_with c ~now:t.now)
              in
              phase_check (float_of_int micros /. 1_000_000.)
        in
        match
          Connection.immediate ~before_commit c (fun () ->
              let* () = within t deadline in
              let* () = sealed c t in
              let* micros =
                Result.map_error
                  (fun _ -> Clock_refused)
                  (Recovery_clock.observe_with c ~now:t.now)
              in
              f c (float_of_int micros /. 1_000_000.))
        with
        | Ok (Ok value) -> (
            let delivered =
              let* () = within t deadline in
              match !phase with
              | None -> Ok ()
              | Some _ -> (
                  try phase_check (t.now ())
                  with error when callback_failure error ->
                    Error Clock_refused)
            in
            match delivered with
            | Ok () -> Ok value
            | Error _ -> Error Indeterminate)
        | Ok (Error e) -> Error e
        | Error _ -> Error Indeterminate)

let check_session_context ~deadline t ~session ~csrf ~headers =
  with_owned ~deadline t (fun c now ->
      authenticated c t ~now:(int_of_float now) ~session ~csrf ~headers)

let begin_ ~deadline t ~session ~csrf ~headers =
  let* custody_deadline =
    try
      match
        Mtime.add_span (t.mono_clock ())
          (Mtime.Span.of_uint64_ns 120_000_000_000L)
      with
      | Some value -> Ok value
      | None -> Error Clock_refused
    with error when callback_failure error -> Error Clock_refused
  in
  let* operation = fresh () in
  let* binding = fresh () in
  let operation_hash = hash operation in
  let deadline =
    if Mtime.compare deadline custody_deadline < 0 then deadline
    else custody_deadline
  in
  let phase = ref None in
  let* result =
    with_owned ~phase ~deadline t (fun c now ->
        phase := Some (now +. 120.);
        let* () =
          authenticated c t ~now:(int_of_float now) ~session ~csrf ~headers
        in
        let* keys =
          db
            (Connection.select c
               "SELECT credential_id FROM credentials WHERE subject = ?1 AND \
                method = 'passkey' AND active = 1 ORDER BY credential_id LIMIT \
                65"
               [ Text t.subject ])
        in
        let* credential_ids =
          let rec ids acc = function
            | [] -> Ok (List.rev acc)
            | [ Some id ] :: rest when id <> "" && String.length id <= 1024 ->
                ids (id :: acc) rest
            | _ -> Error Refused
          in
          ids [] keys
        in
        let* () =
          if credential_ids = [] then Error Refused
          else if List.length credential_ids >= 64 then Error Busy
          else Ok ()
        in
        let* _ =
          db
            (Connection.run c
               "UPDATE owner_passkey_add_operations SET stage = \
                'closed',terminal_at = expires_at WHERE subject = ?1 AND stage \
                IN ('assertion','registration') AND expires_at <= ?2"
               [ Text t.subject; Real now ])
        in
        let* _ =
          db
            (Connection.run c
               "DELETE FROM owner_passkey_add_operations WHERE subject = ?1 \
                AND terminal_at IS NOT NULL AND terminal_at + 600 <= ?2"
               [ Text t.subject; Real now ])
        in
        let* counts =
          db
            (Connection.select c
               "SELECT count(*),sum(CASE WHEN created_at > ?2 - 60 THEN 1 ELSE \
                0 END),sum(CASE WHEN stage IN ('assertion','registration') \
                THEN 1 ELSE 0 END) FROM owner_passkey_add_operations WHERE \
                session_hash = ?1"
               [ Blob (hash session); Real now ])
        in
        let* () =
          match counts with
          | [ [ Some count; recent; pending ] ] -> (
              match
                ( int_of_string_opt count,
                  Option.bind recent int_of_string_opt,
                  Option.bind pending int_of_string_opt )
              with
              | Some n, _, _ when n >= 256 -> Error Busy
              | _, Some n, _ when n >= 20 -> Error Rate_limited
              | _, _, Some n when n > 0 -> Error Busy
              | Some _, _, _ -> Ok ()
              | _ -> Error Refused)
          | _ -> Error Refused
        in
        let* challenge =
          Result.map_error
            (fun _ -> Store_unavailable)
            (Webauthn.issue c ~relying_party:t.relying_party ~now ~ttl:60.)
        in
        let* n =
          db
            (Connection.run c
               "INSERT INTO owner_passkey_add_operations \
                (operation_hash,custody_hash,binding_hash,session_hash,csrf_hash,subject,rp_id,origin,assertion_challenge_hash,stage,created_at,expires_at) \
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'assertion',?10,?11)"
               [
                 Blob operation_hash;
                 Blob t.custody_hash;
                 Blob (hash binding);
                 Blob (hash session);
                 Blob (hash csrf);
                 Text t.subject;
                 Text t.relying_party.rp_id;
                 Text t.relying_party.origin;
                 Blob (hash challenge);
                 Real now;
                 Real (now +. 120.);
               ])
        in
        if n = 1 then
          Ok
            {
              operation;
              binding;
              challenge;
              credential_ids;
              rp_id = t.relying_party.rp_id;
            }
        else Error Refused)
  in
  (* The custody timer is fixed once; later stages cannot extend it. *)
  let phase_deadline =
    Option.get
      (Mtime.sub_span custody_deadline
         (Mtime.Span.of_uint64_ns 60_000_000_000L))
  in
  t.slot <- Some { operation_hash; deadline = custody_deadline; phase_deadline };
  Ok result

type operation_row = {
  stage : string;
  assertion_hash : string;
  registration_hash : string option;
  signer : string option;
  signer_digest : string option;
  expires : float;
  registration_expires : float option;
  terminal : float option;
  custody : string;
}

let digest_equal a b =
  String.length a = 32
  && String.length b = 32
  && Digestif.SHA256.equal
       (Digestif.SHA256.of_raw_string a)
       (Digestif.SHA256.of_raw_string b)

let operation_row c t ~now ~session ~csrf ~headers ~operation ~binding =
  let* () = authenticated c t ~now:(int_of_float now) ~session ~csrf ~headers in
  if String.length operation <> 32 || String.length binding <> 32 then
    Error Refused
  else
    let* rows =
      db
        (Connection.select c
           "SELECT \
            stage,assertion_challenge_hash,registration_challenge_hash,assertion_credential_id,assertion_key_digest,expires_at,registration_expires_at,terminal_at,custody_hash \
            FROM owner_passkey_add_operations WHERE operation_hash = ?1 AND \
            binding_hash = ?2 AND session_hash = ?3 AND csrf_hash = ?4 AND \
            subject = ?5 AND rp_id = ?6 AND origin = ?7"
           [
             Blob (hash operation);
             Blob (hash binding);
             Blob (hash session);
             Blob (hash csrf);
             Text t.subject;
             Text t.relying_party.rp_id;
             Text t.relying_party.origin;
           ])
    in
    match rows with
    | [] -> Ok None
    | [
     [
       Some stage;
       Some assertion_hash;
       registration_hash;
       signer;
       signer_digest;
       Some expires;
       registration_expires;
       terminal;
       Some custody;
     ];
    ] -> (
        match
          ( float_of_string_opt expires,
            (match registration_expires with
            | None -> Some None
            | Some raw -> Option.map Option.some (float_of_string_opt raw)),
            match terminal with
            | None -> Some None
            | Some raw -> Option.map Option.some (float_of_string_opt raw) )
        with
        | Some expires, Some registration_expires, Some terminal ->
            Ok
              (Some
                 {
                   stage;
                   assertion_hash;
                   registration_hash;
                   signer;
                   signer_digest;
                   expires;
                   registration_expires;
                   terminal;
                   custody;
                 })
        | _ -> Error Refused)
    | _ -> Error Refused

let pending t ~now ~operation row stage =
  if
    row.stage <> stage || now >= row.expires
    || not (digest_equal row.custody t.custody_hash)
  then Error Refused
  else
    match t.slot with
    | Some slot when digest_equal slot.operation_hash (hash operation) ->
        within t slot.deadline
    | _ -> Error Refused

let custody_deadline ?(phase = true) ~deadline t ~operation =
  if String.length operation <> 32 then Error Refused
  else
    match t.slot with
    | Some slot when digest_equal slot.operation_hash (hash operation) ->
        let limit =
          if phase && Mtime.compare slot.phase_deadline slot.deadline < 0 then
            slot.phase_deadline
          else slot.deadline
        in
        Ok (if Mtime.compare deadline limit < 0 then deadline else limit)
    | _ -> Error Refused

let authorize ~deadline t ~session ~csrf ~headers ~operation ~binding
    ~credential_id ~assertion =
  if credential_id = "" || String.length credential_id > 1024 then Error Refused
  else
    let* deadline = custody_deadline ~deadline t ~operation in
    let* registration_deadline =
      try
        match
          Mtime.add_span (t.mono_clock ())
            (Mtime.Span.of_uint64_ns 60_000_000_000L)
        with
        | Some value -> Ok value
        | None -> Error Clock_refused
      with error when callback_failure error -> Error Clock_refused
    in
    let phase = ref None in
    let result =
      with_owned ~phase ~deadline t (fun c now ->
          let* row =
            operation_row c t ~now ~session ~csrf ~headers ~operation ~binding
          in
          let* row =
            match row with Some row -> Ok row | None -> Error Refused
          in
          let* () = pending t ~now ~operation row "assertion" in
          phase := Some (row.expires -. 60.);
          let* found = db (Passkey.lookup c ~credential_id) in
          let* credential =
            match found with
            | Passkey.Found { subject; credential } when subject = t.subject ->
                Ok credential
            | _ -> Error Refused
          in
          let store =
            Prelogin.scoped_storage c ~now ~challenge_hash:row.assertion_hash
          in
          let* accepted =
            Result.map_error
              (fun _ -> Refused)
              (Seuil.assertion_ceremony_read store t.relying_party credential
                 assertion now)
          in
          let* advanced =
            db
              (Passkey.advance_sign_count c ~credential_id
                 ~previous:credential.sign_count ~next:accepted.new_sign_count)
          in
          let* () =
            if advanced = Passkey.Advanced then Ok () else Error Refused
          in
          let expiry = min row.expires (now +. 60.) in
          phase := Some (min (row.expires -. 60.) expiry);
          let* challenge =
            Result.map_error
              (fun _ -> Store_unavailable)
              (Webauthn.issue c ~relying_party:t.relying_party ~now
                 ~ttl:(expiry -. now))
          in
          let* n =
            db
              (Connection.run c
                 "UPDATE owner_passkey_add_operations SET stage = \
                  'registration',registration_challenge_hash = \
                  ?1,registration_expires_at = ?2,assertion_credential_id = \
                  ?3,assertion_key_digest = ?4 WHERE operation_hash = ?5 AND \
                  stage = 'assertion'"
                 [
                   Blob (hash challenge);
                   Real expiry;
                   Blob credential_id;
                   Blob (hash credential.public_key);
                   Blob (hash operation);
                 ])
          in
          if n = 1 then
            Ok { challenge; user_id = t.subject; rp_id = t.relying_party.rp_id }
          else Error Refused)
    in
    (match (result, t.slot) with
    | Ok _, Some slot ->
        t.slot <-
          Some
            {
              slot with
              phase_deadline =
                (if Mtime.compare registration_deadline slot.deadline < 0 then
                   registration_deadline
                 else slot.deadline);
            }
    | Error Indeterminate, _ -> t.slot <- None
    | _ -> ());
    result

let finish ~deadline t ~session ~csrf ~headers ~operation ~binding ~response =
  let* deadline = custody_deadline ~deadline t ~operation in
  let phase = ref None in
  let result =
    with_owned ~phase ~deadline t (fun c now ->
        let* row =
          operation_row c t ~now ~session ~csrf ~headers ~operation ~binding
        in
        let* row =
          match row with Some row -> Ok row | None -> Error Refused
        in
        let* () = pending t ~now ~operation row "registration" in
        let* challenge_hash, signer, digest =
          match
            ( row.registration_hash,
              row.signer,
              row.signer_digest,
              row.registration_expires )
          with
          | Some challenge, Some signer, Some digest, Some expiry
            when now < expiry ->
              Ok (challenge, signer, digest)
          | _ -> Error Refused
        in
        phase := Some (min row.expires (Option.get row.registration_expires));
        let* found = db (Passkey.lookup c ~credential_id:signer) in
        let* () =
          match found with
          | Passkey.Found { subject; credential }
            when subject = t.subject
                 && digest_equal (hash credential.public_key) digest ->
              Ok ()
          | _ -> Error Refused
        in
        let* enrolled =
          Result.map_error
            (fun _ -> Refused)
            (Seuil.registration_ceremony_read
               (Prelogin.scoped_storage c ~now ~challenge_hash)
               t.relying_party response now)
        in
        let* () =
          if
            enrolled.credential_id <> ""
            && String.length enrolled.credential_id <= 1024
          then Ok ()
          else Error Refused
        in
        let* duplicate =
          db
            (Connection.select c
               "SELECT 1 FROM credentials WHERE credential_id = ?1"
               [ Blob enrolled.credential_id ])
        in
        let* () = if duplicate = [] then Ok () else Error Refused in
        let* count =
          db
            (Connection.select c
               "SELECT count(*) FROM credentials WHERE subject = ?1 AND method \
                = 'passkey' AND active = 1"
               [ Text t.subject ])
        in
        let* () =
          match count with
          | [ [ Some raw ] ] -> (
              match int_of_string_opt raw with
              | Some n when n > 0 && n < 64 -> Ok ()
              | _ -> Error Busy)
          | _ -> Error Refused
        in
        let* () = db (Passkey.register c ~subject:t.subject enrolled) in
        let* n =
          db
            (Connection.run c
               "UPDATE owner_passkey_add_operations SET stage = \
                'completed',terminal_at = ?1,completed_credential_id = ?2 \
                WHERE operation_hash = ?3 AND stage = 'registration'"
               [ Real now; Blob enrolled.credential_id; Blob (hash operation) ])
        in
        if n = 1 then Ok () else Error Refused)
  in
  (match result with Ok () | Error Indeterminate -> t.slot <- None | _ -> ());
  result

let cancel ~deadline t ~session ~csrf ~headers ~operation ~binding =
  let* deadline = custody_deadline ~phase:false ~deadline t ~operation in
  let phase = ref None in
  let result =
    with_owned ~phase ~deadline t (fun c now ->
        let* row =
          operation_row c t ~now ~session ~csrf ~headers ~operation ~binding
        in
        let* row =
          match row with Some row -> Ok row | None -> Error Refused
        in
        let* () = pending t ~now ~operation row row.stage in
        phase := Some row.expires;
        if row.stage <> "assertion" && row.stage <> "registration" then
          Error Refused
        else
          let* n =
            db
              (Connection.run c
                 "UPDATE owner_passkey_add_operations SET stage = \
                  'closed',terminal_at = ?1 WHERE operation_hash = ?2 AND \
                  custody_hash = ?3 AND stage IN ('assertion','registration')"
                 [ Real now; Blob (hash operation); Blob t.custody_hash ])
          in
          if n = 1 then Ok () else Error Refused)
  in
  (match result with Ok () | Error Indeterminate -> t.slot <- None | _ -> ());
  result

let status ~deadline t ~session ~csrf ~headers ~operation ~binding =
  with_owned ~deadline t (fun c now ->
      let* row =
        operation_row c t ~now ~session ~csrf ~headers ~operation ~binding
      in
      match row with
      | None -> Ok Unknown
      | Some row
        when Option.fold ~none:false
               ~some:(fun at -> now >= at +. 600.)
               row.terminal ->
          Ok Unknown
      | Some row when row.stage = "completed" -> Ok Completed
      | Some row when row.stage = "closed" -> Ok Closed
      | Some row when now >= row.expires +. 600. -> Ok Unknown
      | Some row when now >= row.expires -> Ok Closed
      | Some row ->
          let* () = pending t ~now ~operation row row.stage in
          if row.stage = "assertion" then Ok Awaiting_assertion
          else if row.stage = "registration" then Ok Awaiting_registration
          else Error Refused)

let close ~deadline t =
  if Domain.self () <> t.owner then Error Refused
  else if t.closed then Ok ()
  else
    let result =
      with_owned ~deadline t (fun c now ->
          let* _ =
            db
              (Connection.run c
                 "UPDATE owner_passkey_add_operations SET stage = \
                  'closed',terminal_at = CASE WHEN expires_at <= ?1 THEN \
                  expires_at ELSE ?1 END WHERE custody_hash = ?2 AND subject = \
                  ?3 AND stage IN ('assertion','registration')"
                 [ Real now; Blob t.custody_hash; Text t.subject ])
          in
          Ok ())
    in
    (match result with
    | Ok () | Error Indeterminate ->
        t.slot <- None;
        t.closed <- true
    | _ -> ());
    result
