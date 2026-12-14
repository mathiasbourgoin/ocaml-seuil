type kind = Live_id | Checkpoint

module Id = Seuil_id_http.Runner_online_id
module Token = Seuil_id_client.Token_v1
module Checkpoint_service = Seuil_checkpoint_internal.Checkpoint_http.Lanes

type live = {
  database : string;
  issuer : string;
  address : Eio.Net.Sockaddr.stream;
  tls : Id.tls_profile;
  keys : Token.trusted_key list;
  runners : Id.runner_mapping list;
  capacity : int;
}

type checkpoint = {
  database : string;
  issuer : string;
  audience : string;
  runner : string;
  checkpoint_uid : int;
  service_uid : int;
  channel_gid : int;
  socket : string;
  anchor : string;
  conversion : string;
}

type new_store = {
  checkpoint : bool; database : string; anchor : string; issuer : string;
  audience : string; runner : string; capacity : int; conversion : string;
}
type profile = Live of live | Local_checkpoint of checkpoint | New_store of new_store
type error = Refused | Deadline

let ( let* ) = Result.bind
let closed result = Result.map_error (fun _ -> Refused) result

let object_ names = function
  | `Assoc fields
    when List.sort String.compare (List.map fst fields)
         = List.sort String.compare names ->
      Ok fields
  | _ -> Error Refused

let string fields name =
  match List.assoc name fields with
  | `String value when value <> "" && Seuil_id_client.Tlv.printable value ->
      Ok value
  | _ -> Error Refused

let integer fields name lower upper =
  match List.assoc name fields with
  | `Int value when value >= lower && value <= upper -> Ok value
  | _ -> Error Refused

let list fields name limit parse =
  match List.assoc name fields with
  | `List values when values <> [] && List.length values <= limit ->
      List.fold_right
        (fun value rest ->
          let* parsed = parse value in
          let* rest = rest in
          Ok (parsed :: rest))
        values (Ok [])
  | _ -> Error Refused

let unique project values =
  List.length values
  = List.length (List.sort_uniq String.compare (List.map project values))

let ipv4 value port =
  match String.split_on_char '.' value with
  | [ a; b; c; d ] ->
      let octet value =
        match int_of_string_opt value with
        | Some n when n >= 0 && n <= 255 && string_of_int n = value -> Ok n
        | _ -> Error Refused
      in
      let* a = octet a in
      let* b = octet b in
      let* _ = octet c in
      let* _ = octet d in
      if
        not
          (a = 127 || a = 10
          || (a = 172 && b >= 16 && b <= 31)
          || (a = 192 && b = 168)
          || (a = 100 && b >= 64 && b <= 127))
      then Error Refused
      else
        Ok
          (Eio_unix.Net.sockaddr_of_unix_stream
             (Unix.ADDR_INET (Unix.inet_addr_of_string value, port)))
  | _ -> Error Refused

let load ?store_kind ~now ~deadline ~kind ~path () =
  let primary = ref None in
  let now () =
    try now ()
    with exn ->
      let backtrace = Printexc.get_raw_backtrace () in
      primary := Some (exn, backtrace);
      Printexc.raise_with_backtrace exn backtrace
  in
  let gate () =
    if Mtime.compare (now ()) deadline < 0 then Ok () else Error ()
  in
  let phase operation =
    let* () = Result.map_error (fun () -> Deadline) (gate ()) in
    let outcome = operation () in
    let* () = Result.map_error (fun () -> Deadline) (gate ()) in
    outcome
  in
  let remaining = ref (512 * 1024) in
  let read limit path =
    phase (fun () ->
        let* raw =
          closed
            (Private_profile_file.read ~gate ~limit:(min limit !remaining) path)
        in
        remaining := !remaining - String.length raw;
        Ok raw)
  in
  let text fields name = string fields name in
  let certificates fields name =
    let* path = text fields name in
    let* raw = read (64 * 1024) path in
    phase (fun () -> closed (X509.Certificate.decode_pem_multiple raw))
  in
  let parse_live json =
    let* fields =
      object_
        [
          "v";
          "kind";
          "database";
          "issuer";
          "listen_address";
          "listen_port";
          "certificate_chain";
          "private_key";
          "trusted_runner_ca";
          "token_public_keys";
          "runner_mappings";
          "max_pending_observations";
        ]
        json
    in
    let* _ = integer fields "v" 1 1 in
    let* label = text fields "kind" in
    if label <> "live-id" then Error Refused
    else
      let* database = text fields "database" in
      let* issuer = text fields "issuer" in
      let* address = text fields "listen_address" in
      let* port = integer fields "listen_port" 1 65535 in
      let* address = ipv4 address port in
      let* capacity = integer fields "max_pending_observations" 1 16 in
      let* chain = certificates fields "certificate_chain" in
      let* cas = certificates fields "trusted_runner_ca" in
      let* key_path = text fields "private_key" in
      let* key_raw = read (64 * 1024) key_path in
      let* private_key =
        phase (fun () -> closed (X509.Private_key.decode_pem key_raw))
      in
      let* tls =
        phase (fun () ->
            closed
              (Id.tls_profile ~certificate_chain:chain ~private_key
                 ~trusted_runner_cas:cas))
      in
      let parse_key json =
        let* fields = object_ [ "issuer"; "public_key" ] json in
        let* key_issuer = text fields "issuer" in
        if key_issuer <> issuer then Error Refused
        else
          let* key_path = text fields "public_key" in
          let* raw = read 32 key_path in
          phase (fun () -> closed (Token.trusted_key ~issuer raw))
      in
      let* keys = list fields "token_public_keys" 16 parse_key in
      if not (unique Token.kid keys) then Error Refused
      else
        let pins = ref [] in
        let parse_runner json =
          let* fields =
            object_
              [ "certificate_sha256"; "audience"; "runner_id"; "registrations" ]
              json
          in
          let* pin = text fields "certificate_sha256" in
          if List.mem pin !pins then Error Refused
          else
            let* audience = text fields "audience" in
            let* runner_id = text fields "runner_id" in
            let* registrations =
              list fields "registrations" 64 (function
                | `String value -> Ok value
                | _ -> Error Refused)
            in
            let* mapping =
              phase (fun () ->
                  closed
                    (Id.runner_mapping ~certificate_sha256:pin ~audience
                       ~runner_id ~registrations))
            in
            pins := pin :: !pins;
            Ok mapping
        in
        let* runners = list fields "runner_mappings" 64 parse_runner in
        Ok (Live { database; issuer; address; tls; keys; runners; capacity })
  in
  let parse_checkpoint json =
    let* fields =
      object_
        [
          "v";
          "kind";
          "database";
          "issuer";
          "audience";
          "runner_id";
          "checkpoint_uid";
          "service_uid";
          "channel_gid";
          "socket";
          "anchor";
          "conversion";
        ]
        json
    in
    let* _ = integer fields "v" 1 1 in
    let* label = text fields "kind" in
    if label <> "checkpoint-v3" then Error Refused
    else
      let* database = text fields "database" in
      let* issuer = text fields "issuer" in
      let* audience = text fields "audience" in
      let* runner = text fields "runner_id" in
      let* checkpoint_uid = integer fields "checkpoint_uid" 0 max_int in
      let* service_uid = integer fields "service_uid" 0 max_int in
      let* channel_gid = integer fields "channel_gid" 0 max_int in
      let* socket = text fields "socket" in
      let* anchor = text fields "anchor" in
      let* conversion = text fields "conversion" in
      if
        String.length conversion <> 64
        || (not
              (String.for_all
                 (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false)
                 conversion))
        || checkpoint_uid <> Unix.geteuid ()
        || checkpoint_uid = service_uid
      then Error Refused
      else
        let conversion = Digestif.SHA256.(to_raw_string (of_hex conversion)) in
        Ok
          (Local_checkpoint
             {
               database;
               issuer;
               audience;
               runner;
               checkpoint_uid;
               service_uid;
               channel_gid;
               socket;
               anchor;
               conversion;
             })
  in
  let parse_store checkpoint json =
    let* fields=object_["v";"kind";"database";"anchor";"issuer";"audience";
      "runner_id";"max_lanes";"conversion"]json in
    let* _=integer fields "v" 1 1 in
    let* label=text fields "kind" in
    if label<>(if checkpoint then "checkpoint-store-v3" else "runner-store-v3") then Error Refused else
    let bounded name limit=
      let* value=text fields name in if String.length value<=limit then Ok value else Error Refused in
    let* database=bounded "database" 4096 in let* anchor=bounded "anchor" 4096 in
    let* issuer=bounded "issuer" 2048 in let* audience=bounded "audience" 2048 in
    let* runner=bounded "runner_id" 128 in let* capacity=integer fields "max_lanes" 1 256 in
    let* conversion=bounded "conversion" 64 in
    if String.length conversion<>64 || not(String.for_all(function '0'..'9'|'a'..'f'->true|_->false)conversion)
    then Error Refused else
    let conversion=Digestif.SHA256.(to_raw_string(of_hex conversion)) in
    Ok(New_store{checkpoint;database;anchor;issuer;audience;runner;capacity;conversion}) in
  let outcome =
    try
      let* raw = read (32 * 1024) path in
      let* json = phase (fun () -> Ok (Yojson.Safe.from_string raw)) in
      phase (fun () ->
          match store_kind with
          |Some checkpoint->parse_store checkpoint json
          |None->(match kind with Live_id -> parse_live json | Checkpoint -> parse_checkpoint json))
    with Unix.Unix_error _ | Sys_error _ | Yojson.Json_error _ ->
      Error Refused
  in
  match !primary with
  | Some (exn, backtrace) -> Printexc.raise_with_backtrace exn backtrace
  | None -> outcome

let load_before ~now ~deadline ~kind ~path = load ~now ~deadline ~kind ~path ()
let load_store_before ~now ~deadline ~checkpoint ~path =
  load ~store_kind:checkpoint ~now ~deadline ~kind:Checkpoint ~path ()

exception Startup_refused

let deadline_after clock seconds =
  match
    Mtime.add_span (Eio.Time.Mono.now clock)
      (Mtime.Span.of_uint64_ns (Int64.mul seconds 1_000_000_000L))
  with
  | Some deadline -> deadline
  | None -> raise Startup_refused

let protect_cleanup ~finally operation =
  match operation () with
  | result ->
      Eio.Cancel.protect finally;
      result
  | exception primary ->
      let backtrace = Printexc.get_raw_backtrace () in
      (try Eio.Cancel.protect finally with _ -> ());
      Printexc.raise_with_backtrace primary backtrace

let with_signals ~on_stop operation =
  let stop, resolver = Eio.Promise.create () in
  let handler =
    Sys.Signal_handle
      (fun _ ->
        if Eio.Promise.peek stop = None then (
          on_stop ();
          Eio.Promise.resolve resolver ()))
  in
  let old_int = Sys.signal Sys.sigint handler in
  let old_term =
    try Sys.signal Sys.sigterm handler
    with primary ->
      let backtrace = Printexc.get_raw_backtrace () in
      Sys.set_signal Sys.sigint old_int;
      Printexc.raise_with_backtrace primary backtrace
  in
  protect_cleanup
    ~finally:(fun () ->
      Sys.set_signal Sys.sigint old_int;
      Sys.set_signal Sys.sigterm old_term)
    (fun () -> operation stop)

let serve env profile startup_deadline =
  let mono_clock = Eio.Stdenv.mono_clock env in
  let clock = Eio.Stdenv.clock env in
  let gate () =
    if Mtime.compare (Eio.Time.Mono.now mono_clock) startup_deadline >= 0 then
      raise Startup_refused
  in
  let ready () =
    gate ();
    if not (Seuil_id_store.Cli_output.line Unix.stdout "seuil-online-operator: ready")
    then raise Startup_refused;
    gate ()
  in
  let uncertain = ref false in
  let shutdown = ref None in
  let shutdown_deadline () =
    match !shutdown with
    | Some deadline -> deadline
    | None ->
        let deadline = deadline_after mono_clock 2L in
        shutdown := Some deadline;
        deadline
  in
  let report result =
    match result with
    | Ok () -> ()
    | Error _ ->
        uncertain := true;
        ignore (Seuil_id_store.Cli_output.line Unix.stderr
          "seuil-online-operator: shutdown-uncertain")
  in
  Eio.Switch.run (fun sw ->
      gate ();
      match profile with
      | New_store _ -> raise Startup_refused
      | Live profile ->
          Mirage_crypto_rng_unix.use_default ();
          gate ();
          let service =
            match
              Id.configure_concurrent ~sw ~mono_clock ~deadline:startup_deadline
                ~database:profile.database ~issuer:profile.issuer
                ~trusted_keys:profile.keys ~tls:profile.tls
                ~runners:profile.runners
                ~max_pending_observations:profile.capacity
            with
            | Ok service -> service
            | Error _ -> raise Startup_refused
          in
          let closed = ref false in
          let close () =
            if not !closed then (
              closed := true;
              report (Id.close service ~deadline:(shutdown_deadline ())))
          in
          protect_cleanup ~finally:close (fun () ->
              gate ();
              with_signals
                ~on_stop:(fun () -> ignore (shutdown_deadline ()))
                (fun stop ->
                  Eio.Fiber.both
                    (fun () ->
                      Id.run_with_readiness ~on_listening:ready ~sw ~clock
                        ~mono_clock (Eio.Stdenv.net env) service
                        ~address:profile.address)
                    (fun () ->
                      Eio.Promise.await stop;
                      close ())))
      | Local_checkpoint profile ->
          let service =
            match
              Checkpoint_service.configure_custodied ~sw ~mono_clock
                ~deadline:startup_deadline ~database:profile.database
                ~issuer:profile.issuer ~audience:profile.audience
                ~runner_id:profile.runner ~checkpoint_uid:profile.checkpoint_uid
                ~service_uid:profile.service_uid
                ~channel_gid:profile.channel_gid ~anchor:profile.anchor
                ~conversion:profile.conversion
            with
            | Ok service -> service
            | Error () -> raise Startup_refused
          in
          let close () =
            report
              (Checkpoint_service.close service ~mono_clock
                 ~deadline:(shutdown_deadline ()))
          in
          protect_cleanup ~finally:close (fun () ->
              gate ();
              with_signals
                ~on_stop:(fun () -> ignore (shutdown_deadline ()))
                (fun stop ->
                  report
                    (Checkpoint_service.run_with_shutdown_deadline ~stop
                       ~shutdown_deadline ~on_listening:ready ~clock ~mono_clock
                       ~sw service ~path:profile.socket))));
  if !uncertain then 75 else 0

let provision env profile deadline =
  match profile with
  |Live _|Local_checkpoint _->78
  |New_store profile->
    let now ()=Eio.Time.Mono.now(Eio.Stdenv.mono_clock env) in
    if Mtime.compare(now())deadline>=0 then 78 else
    match Seuil_id_store.Private_local_file.validate_anchor ~path:profile.anchor with
    |Error _->78
    |Ok anchor->match Seuil_id_store.Private_custody.acquire anchor with
      |Error Seuil_id_store.Private_custody.Refused->78
      |Error _->75
      |Ok custody->
        let operation ()=
          if profile.checkpoint then
            Result.map_error(function Seuil_id_store.Checkpoint_store.Lanes.Refused->`Refused|_->`Uncertain)
              (Seuil_id_store.Checkpoint_store.Lanes.provision_empty_custodied
                ~database:profile.database ~issuer:profile.issuer ~audience:profile.audience
                ~runner_id:profile.runner ~max_lanes:profile.capacity ~custody
                ~conversion:profile.conversion ~now ~deadline)
          else Result.map_error(function Seuil_id_store.Runner_lane_ledger.Refused->`Refused|_->`Uncertain)
              (Seuil_id_store.Runner_lane_ledger.provision_empty_custodied
                ~database:profile.database ~issuer:profile.issuer ~audience:profile.audience
                ~runner_id:profile.runner ~max_lanes:profile.capacity ~custody
                ~conversion:profile.conversion ~now ~deadline) in
        let shutdown=ref None in
        let close ()=
          let close_deadline=match !shutdown with Some value->value|None->
            let value=deadline_after(Eio.Stdenv.mono_clock env)2L in shutdown:=Some value;value in
          let outcome=Seuil_id_store.Private_custody.close custody in
          if Mtime.compare(now())close_deadline>=0 || Result.is_error outcome then 75 else 0 in
        let outcome=try Ok(operation()) with exn->Error(exn,Printexc.get_raw_backtrace()) in
        let closed=try close() with _->75 in
        match outcome with
        |Error(exn,bt)->Printexc.raise_with_backtrace exn bt
        |Ok result->if closed<>0 then 75 else match result with
          |Error `Refused->78|Error `Uncertain->75|Ok()->
            if Mtime.compare(now())deadline>=0 then 75 else (
              if Seuil_id_store.Cli_output.line Unix.stdout
                   "seuil-online-operator: provisioned"
              then 0
              else Seuil_id_store.Cli_output.report 75
                     "seuil-online-operator: provision-uncertain")

let provision_command ~checkpoint argv =
  let expected=if checkpoint then "--provision-store" else "--provision" in
  match Array.to_list argv with
  |[_;mode;"--profile";path] when mode=expected->
    Eio_main.run(fun env->
      let clock=Eio.Stdenv.mono_clock env in let deadline=deadline_after clock 5L in
      match load_store_before ~now:(fun()->Eio.Time.Mono.now clock) ~deadline ~checkpoint ~path with
      |Error _->78
      |Ok profile->(try provision env profile deadline with
        |Unix.Unix_error _|Sys_error _|Eio.Io _->
          Seuil_id_store.Cli_output.report 75
            "seuil-online-operator: provision-uncertain"))
  |_->78

let command kind argv =
  if kind=Checkpoint && Array.length argv=4 && argv.(1)="--provision-store"
  then provision_command ~checkpoint:true argv else
  match Array.to_list argv with
  | [ _; "--profile"; path ] -> (
      try
        Eio_main.run (fun env ->
            let mono_clock = Eio.Stdenv.mono_clock env in
            let deadline = deadline_after mono_clock 5L in
            match
              load_before
                ~now:(fun () -> Eio.Time.Mono.now mono_clock)
                ~deadline ~kind ~path
            with
            | Error _ -> 78
            | Ok profile -> (
                try serve env profile deadline
                with
                | Startup_refused | Unix.Unix_error _ | Sys_error _ | Eio.Io _
                ->
                  Seuil_id_store.Cli_output.report 75
                    "seuil-online-operator: service-uncertain"))
      with Startup_refused | Unix.Unix_error _ | Sys_error _ -> 78)
  | _ -> 78
