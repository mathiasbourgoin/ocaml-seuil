let journal category =
  ignore (Seuil_id_store.Cli_output.line Unix.stderr
    ("seuil-id-loopback: " ^ category))

let rec expected_refusal = function
  | Unix.Unix_error _ | Eio.Io _ | Invalid_argument _ -> true
  | Eio.Exn.Multiple (_ :: _ as errors) ->
      List.for_all (fun (error, _) -> expected_refusal error) errors
  | _ -> false

module Dependencies = struct
  let now () = Unix.gettimeofday ()
  let mono_ns () = Mtime.to_uint64_ns (Mtime_clock.now ())

  let generator =
    Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)

  let fresh_bytes length =
    try Ok (Mirage_crypto_rng.generate ~g:generator length)
    with _ -> Error ()

  let fresh_session () =
    try
      let raw = Mirage_crypto_rng.generate ~g:generator 32 in
      let alphabet = "0123456789abcdef" in
      let out = Bytes.create 64 in
      String.iteri
        (fun i c ->
          let n = Char.code c in
          Bytes.set out (2 * i) alphabet.[n lsr 4];
          Bytes.set out ((2 * i) + 1) alphabet.[n land 15])
        raw;
      Ok (Bytes.unsafe_to_string out)
    with
    | Unix.Unix_error _ | Mirage_crypto_rng.Unseeded_generator
    | Mirage_crypto_rng.No_default_generator
    ->
      Error ()

  (* The reusable store may include a subject in audit text. The isolated
     executable emits only this fixed allowlist, never callback payloads. *)
  let audit = function
    | "session issuance failed" -> journal "session-issuance-failed"
    | "browser session issuance attempted" ->
        journal "session-issuance-attempted"
    | _ -> journal "audit-outcome"
end

module Http = Seuil_id_http.Browser_http.Make (Dependencies)
module Bootstrap = Seuil_id_http.Bootstrap_http
module Replacement = Seuil_id_http.Replacement_http

let parse_port raw =
  if raw <> ""
     && String.for_all (function '0' .. '9' -> true | _ -> false) raw
  then
    match int_of_string_opt raw with
    | Some port when port >= 1 && port <= 65535 -> Some port
    | _ -> None
  else None

let () =
  ignore (Unix.umask 0o077);
  let refused () =
    journal "startup-refused";
    exit 2
  in
  if Array.length Sys.argv < 6 then refused ();
  let tail = Array.to_list (Array.sub Sys.argv 6 (Array.length Sys.argv - 6)) in
  (match tail with
  | ["--runner-profile";path] ->
    let database=Sys.argv.(1) and issuer=Sys.argv.(2) and rp_id=Sys.argv.(3)
    and host=Sys.argv.(4) in
    let port=Option.value (parse_port Sys.argv.(5)) ~default:(-1) in
    if port<=0 || port>65535 then refused ();
    let ready=ref false in
    let code = try Eio_main.run (fun env ->
      let mono_clock ()=Eio.Time.Mono.now (Eio.Stdenv.mono_clock env) in
      let deadline=match Mtime.add_span (mono_clock ())
          (Mtime.Span.of_uint64_ns 5_000_000_000L) with
        | Some deadline -> deadline | None -> refused () in
      let module Profile=Seuil_id_store.Runner_host_profile in
      match Profile.load_before ~now:mono_clock ~deadline
        ~database ~issuer ~rp_id ~host ~path with
      | Error () -> journal "startup-refused"; 2
      | Ok profile ->
        let targets=List.map (fun (target:Profile.target) ->
          {Http.alias=target.alias;registration_id=target.registration_id;
           runner_id=target.runner_id;launch_scopes=["runner:create"];
           pty_scopes=["pty:read";"pty:write"];publish_scopes=["runner:publish"];
           lifetime_seconds=target.lifetime_seconds})
          (Profile.targets profile) in
        match Http.start_with_runner_issuance ~database ~issuer ~rp_id ~host
          ~owner_subject:(Profile.owner_subject profile) ~mono_clock ~deadline
          ~context:(Profile.issuer profile) ~client:(Profile.client profile) ~targets with
        | Error () -> journal "startup-refused"; 2
        | Ok service -> Fun.protect
          ~finally:(fun () ->
            Fun.protect ~finally:(fun () -> if !ready then journal "stop")
              (fun () -> Http.close service)) (fun () ->
          if Mtime.compare (mono_clock ()) deadline>=0 then (journal "startup-refused";2)
          else Eio.Switch.run (fun sw ->
            let stop,resolver=Eio.Promise.create () in
            let handler=Sys.Signal_handle (fun _ -> ignore (Eio.Promise.try_resolve resolver 0)) in
            let previous_int=Sys.signal Sys.sigint handler in
            let previous_term=Sys.signal Sys.sigterm handler in
            Fun.protect ~finally:(fun () ->
              Sys.set_signal Sys.sigint previous_int;
              Sys.set_signal Sys.sigterm previous_term) (fun () ->
                Http.run ~stop ~on_listening:(fun () ->
                  if not !ready then (ready:=true; journal "ready"))
                  ~clock:(Eio.Stdenv.clock env) ~sw (Eio.Stdenv.net env) service ~port))))
      with error when expected_refusal error ->
        if not !ready then journal "startup-refused";
        2 in
    exit code
  | _ -> ());
  let ( enable_enrolment,
        bootstrap_profile,
        replacement_profile,
        passkey_add_subject,
        enable_onboarding ) =
    match tail with
    | [] -> (false, None, None, None, false)
    | [ "--onboarding" ] -> (false,None,None,None,true)
    | [ "--enrolment" ] -> (true, None, None, None, false)
    | [ "--passkey-add"; subject ] -> (false, None, None, Some subject, false)
    | [ "--owner-bootstrap"; subject; socket; uid ] ->
        (false, Some (subject, socket, uid), None, None, false)
    | [ "--enrolment"; "--owner-bootstrap"; subject; socket; uid ] ->
        (true, Some (subject, socket, uid), None, None, false)
    | [ "--replacement-socket"; subject; socket; operator_uid; browser_uid ] ->
        (false, None, Some (subject, socket, operator_uid, browser_uid), None, false)
    | _ -> refused ()
  in
  let database = Sys.argv.(1)
  and issuer = Sys.argv.(2)
  and rp_id = Sys.argv.(3)
  and host = Sys.argv.(4) in
  let port = Option.value (parse_port Sys.argv.(5)) ~default:(-1) in
  if port <= 0 || port > 65535 then refused ();
  let bootstrap_profile =
    Option.map
      (fun (subject, socket, raw_uid) ->
        let uid =
          if
            raw_uid <> ""
            && String.for_all
                 (function '0' .. '9' -> true | _ -> false)
                 raw_uid
          then int_of_string_opt raw_uid
          else None
        in
        match uid with
        | Some uid when Int64.of_int uid <= 0xffff_ffffL ->
            (subject, socket, uid)
        | _ -> refused ())
      bootstrap_profile
  in
  let parse_uid raw =
    match int_of_string_opt raw with
    | Some uid
      when raw <> ""
           && String.for_all (function '0' .. '9' -> true | _ -> false) raw
           && uid >= 0
           && Int64.of_int uid <= 0xffff_ffffL ->
        uid
    | _ -> refused ()
  in
  let replacement_profile =
    Option.map
      (fun (subject, socket, operator_uid, browser_uid) ->
        (subject, socket, parse_uid operator_uid, parse_uid browser_uid))
      replacement_profile
  in
  let ready = ref false in
  let trusted_mono = ref None in
  let mono_clock () =
    match !trusted_mono with
    | Some read -> read ()
    | None -> invalid_arg "browser monotonic clock unavailable"
  in
  let code =
    try
      let started =
        match passkey_add_subject with
        | Some owner_subject ->
            Http.start_with_passkey_add ~database ~issuer ~rp_id ~host
              ~owner_subject ~mono_clock
        | None ->
            if enable_onboarding then
              Http.start_with_onboarding ~database ~issuer ~rp_id ~host ~mono_clock
            else if enable_enrolment then
              Http.start_with_enrolment ~database ~issuer ~rp_id ~host
            else Http.start ~database ~issuer ~rp_id ~host
      in
      match started with
      | Error () ->
          journal "startup-refused";
          2
      | Ok service ->
          let bootstrap = ref None in
          let replacement = ref None in
          let cleanup () =
            Fun.protect
              ~finally:(fun () -> Http.close service)
              (fun () ->
                Option.iter
                  (fun (bootstrap, _) -> Bootstrap.close bootstrap)
                  !bootstrap)
          in
          Fun.protect
            ~finally:(fun () ->
              Fun.protect
                ~finally:(fun () -> if !ready then journal "stop")
                cleanup)
            (fun () ->
              let configured =
                match bootstrap_profile with
                | None -> Ok None
                | Some (subject, socket, uid) -> (
                    match
                      Seuil_id_store.Local_db.validate_existing ~path:database
                    with
                    | Error _ -> Error ()
                    | Ok location ->
                        Result.map
                          (fun custody -> Some (custody, socket))
                          (Bootstrap.configure location ~owner_subject:subject
                             ~rp_id ~origin:issuer ~peer_uid:uid))
              in
              match configured with
              | Error () ->
                  journal "startup-refused";
                  2
              | Ok enabled ->
                  bootstrap := enabled;
                  let configured_replacement =
                    match replacement_profile with
                    | None -> Ok None
                    | Some (subject, socket, operator_uid, browser_uid) -> (
                        match
                          Seuil_id_store.Local_db.validate_existing
                            ~path:database
                        with
                        | Error _ -> Error ()
                        | Ok location ->
                            Result.map
                              (fun custody -> Some (custody, socket))
                              (Replacement.configure location
                                 ~owner_subject:subject ~rp_id ~origin:issuer
                                 ~operator_uid ~browser_uid))
                  in
                  (match configured_replacement with
                  | Error () -> refused ()
                  | Ok configured -> replacement := configured);
                  Eio_main.run @@ fun env ->
                  trusted_mono :=
                    Some
                      (fun () -> Eio.Time.Mono.now (Eio.Stdenv.mono_clock env));
                  Eio.Switch.run @@ fun sw ->
                  let stop, resolver = Eio.Promise.create () in
                  (* Resolve the server's existing stop promise rather than raising into
         its scheduler; repeated interrupts cannot resolve it twice. *)
                  let handler =
                    Sys.Signal_handle
                      (fun _ -> ignore (Eio.Promise.try_resolve resolver 0))
                  in
                  let previous_int = Sys.signal Sys.sigint handler in
                  let previous_term = Sys.signal Sys.sigterm handler in
                  Fun.protect
                    ~finally:(fun () ->
                      Sys.set_signal Sys.sigint previous_int;
                      Sys.set_signal Sys.sigterm previous_term)
                    (fun () ->
                      let bound = ref 0 in
                      let required =
                        if Option.is_none enabled && Option.is_none !replacement
                        then 1
                        else 2
                      in
                      let on_listening () =
                        incr bound;
                        if !bound = required then (
                          ready := true;
                          journal "ready")
                      in
                      let browser () =
                        Http.run ~stop ~on_listening
                          ~clock:(Eio.Stdenv.clock env) ~sw (Eio.Stdenv.net env)
                          service ~port
                      in
                      match enabled with
                      | None -> (
                          match !replacement with
                          | None -> browser ()
                          | Some (custody, path) ->
                              Eio.Fiber.both
                                (fun () -> ignore (browser ()))
                                (fun () ->
                                  ignore
                                    (Replacement.run ~stop ~on_listening
                                       ~clock:(Eio.Stdenv.clock env)
                                       ~mono_clock:(Eio.Stdenv.mono_clock env)
                                       ~sw custody ~path));
                              0)
                      | Some (bootstrap, path) ->
                          Eio.Fiber.both
                            (fun () -> ignore (browser ()))
                            (fun () ->
                              ignore
                                (Bootstrap.run ~stop ~on_listening
                                   ~clock:(Eio.Stdenv.clock env)
                                   ~mono_clock:(Eio.Stdenv.mono_clock env)
                                   ~sw bootstrap ~path));
                          0))
    with error when expected_refusal error ->
      if not !ready then journal "startup-refused";
      2
  in
  exit code
