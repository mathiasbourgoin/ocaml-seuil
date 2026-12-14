module Ledger=Runner_activation_ledger
module Wire=Runner_online_wire
module Worker=Activation_worker
type tls_profile = Runner_online_tls.server_profile
type runner_mapping = {pin:string;audience:string;runner:string;registrations:string list}
type error = Refused | Unavailable | Busy | Deadline
type t = { tls:tls_profile; issuer:string; domain:Domain.id; mutable closed:bool;
  now:unit -> Mtime.t;
  mutable generation:int64; mutable mappings:runner_mapping list;
  mutable flows:(int64 * Tls_eio.t) list;
  mutable sockets:(unit ref * int64 * (unit -> unit)) list;
  mutable stop_listener:(unit -> unit) option;
  mutable running:bool; mutable active:int;
  drain:deadline:Mtime.t -> (unit,error) result;
  resolve_drained:unit -> unit;
  observe:deadline:Mtime.t -> current:(unit -> bool) -> runner_mapping -> Wire.request -> (Wire.observation,error) result;
  shutdown:deadline:Mtime.t -> (unit,error) result }
let printable limit value = value<>"" && String.length value<=limit
  && Seuil_id_client.Tlv.printable value
let runner_mapping ~certificate_sha256 ~audience ~runner_id ~registrations =
  if String.length certificate_sha256<>64 ||
    not (String.for_all (function '0'..'9'|'a'..'f' -> true | _ -> false) certificate_sha256)
    || not (printable 255 audience && printable 128 runner_id)
    || registrations=[] || List.length registrations>64
    || List.length (List.sort_uniq String.compare registrations) <> List.length registrations
    || not (List.for_all (printable 128) registrations)
  then Error Refused else Ok {pin=certificate_sha256;audience;runner=runner_id;registrations}
let tls_profile ~certificate_chain ~private_key ~trusted_runner_cas =
  Result.map_error (fun () -> Refused)
    (Runner_online_tls.server_profile ~certificate_chain ~private_key ~trusted_runner_cas)
let worker_error = function Worker.Busy -> Busy | Worker.Closed -> Refused | Worker.Deadline -> Deadline
let valid_mappings mappings = mappings<>[] && List.length mappings<=64
  && List.length (List.sort_uniq String.compare (List.map (fun m -> m.pin) mappings))=List.length mappings
exception Owned_closed
let configure_with ~queued_capacity ~sw ~mono_clock ~deadline ~database ~issuer ~trusted_keys ~tls ~runners =
  if not (valid_mappings runners) || not (printable 255 issuer)
    || Mtime.compare (Eio.Time.Mono.now mono_clock) deadline>=0 then Error Refused else
    let audiences=List.sort_uniq String.compare (List.map (fun mapping -> mapping.audience) runners) in
    let initialize()=List.fold_left(fun accumulated audience->
        Result.bind accumulated(fun contexts->match
          Ledger.configure_verifier_before
            ~now:(fun () -> Eio.Time.Mono.now mono_clock) ~deadline
            ~database ~issuer ~audience ~trusted_keys with
          |Ok verifier->Ok((audience,verifier)::contexts)|Error _->Error Refused)) (Ok[]) audiences in
    let configured=match queued_capacity with
      |None->Worker.configure ~sw ~mono_clock ~deadline ~initialize ~dispose:ignore
      |Some max_pending_jobs->Worker.configure_queued ~sw ~mono_clock ~deadline
        ~max_pending_jobs ~initialize ~dispose:ignore in
    match configured with
    | Error error -> Error (worker_error error)
    | Ok worker ->
      let with_job ~deadline operation=match queued_capacity with
        |None->Worker.with_job worker ~mono_clock ~deadline operation
        |Some _->Worker.with_job_queued worker ~mono_clock ~deadline operation in
      let initialized=match with_job ~deadline(fun job->
        Worker.submit job ~mono_clock ~deadline (Result.map(fun _->()))) with
        |Ok(Ok result)->result|Ok(Error error)|Error error->Error(worker_error error) in
      (match initialized with
      |Error error->ignore(Worker.close worker ~mono_clock ~deadline);Error error
      |Ok()->
      let drained,resolve_drained=Eio.Promise.create () in
      let observe ~deadline ~current mapping (request:Wire.request) =
        match with_job ~deadline (fun job ->
          if not(current()) then Ok(Error Refused) else
          Worker.submit job ~mono_clock ~deadline (fun initialized ->
            let contexts=Result.get_ok initialized in
            match List.assoc_opt mapping.audience contexts with
            | None -> Error Refused
            | Some verifier ->
              match Ledger.verify_live_before verifier
                ~now:(fun () -> Eio.Time.Mono.now mono_clock) ~deadline
                ~registration_id:request.registration ~runner_id:request.runner ~token:request.token with
              | Error Ledger.Refused | Error Ledger.Invalid_configuration -> Error Refused
              | Error Ledger.Unavailable | Error Ledger.Indeterminate -> Error Unavailable
              | Ok principal ->
                let claims=principal.Ledger.claims in
                match Wire.encode_request request with Error () -> Error Refused | Ok body ->
                match Wire.token_identity ~jti_hash:(Ledger.hash claims.jti)
                  ~sid_hash:(Ledger.hash claims.sid) with Error () -> Error Refused | Ok token_identity ->
                Ok {Wire.operation=request.operation;correlation=request.correlation;
                  request_digest=Wire.digest body;binding_digest=request.binding_digest;
                  issuer=claims.iss;audience=claims.aud;registration=principal.registration;
                  runner=principal.runner;client_id=claims.client_id;subject=claims.sub;
                  scopes=String.concat " " claims.scope;token_identity})) with
        | Error error -> Error (worker_error error)
        | Ok (Error error) -> Error (worker_error error)
        | Ok (Ok result) -> result in
      let shutdown ~deadline=Result.map_error worker_error (Worker.close worker ~mono_clock ~deadline) in
      let drain ~deadline = try Eio.Fiber.first
        (fun () -> Eio.Promise.await drained;Ok ())
        (fun () -> Eio.Time.Mono.sleep_until mono_clock deadline;Error Deadline) with Eio.Io _ -> Error Unavailable in
      Ok {tls;issuer;domain=Domain.self ();now=(fun () -> Eio.Time.Mono.now mono_clock);
        closed=false;generation=1L;mappings=runners;flows=[];sockets=[];stop_listener=None;
        running=false;active=0;drain;
        resolve_drained=(fun () -> if Eio.Promise.peek drained=None then Eio.Promise.resolve resolve_drained ());
        observe;shutdown})
let configure ~sw ~mono_clock ~deadline ~database ~issuer ~trusted_keys ~tls ~runners =
  configure_with ~queued_capacity:None ~sw ~mono_clock ~deadline ~database ~issuer ~trusted_keys ~tls ~runners
let configure_concurrent ~sw ~mono_clock ~deadline ~database ~issuer ~trusted_keys ~tls
    ~runners ~max_pending_observations =
  if max_pending_observations<1 || max_pending_observations>16 then Error Refused else
  configure_with ~queued_capacity:(Some max_pending_observations)
    ~sw ~mono_clock ~deadline ~database ~issuer ~trusted_keys ~tls ~runners
let bounded mono_clock deadline operation =
  Eio.Fiber.first operation (fun () -> Eio.Time.Mono.sleep_until mono_clock deadline; raise Eio.Time.Timeout)
let add_time now nanoseconds = match Mtime.add_span now (Mtime.Span.of_uint64_ns nanoseconds) with
  | Some value -> value | None -> now
let run_with_readiness ?(on_listening=fun () -> ()) ~sw:_ ~clock:_ ~mono_clock net t ~address =
  if t.domain<>Domain.self () || t.closed then invalid_arg "closed online ID context";
  if t.running then invalid_arg "running online ID context";
  let callback_failure=ref None in
  let outcome=try Ok(Eio.Switch.run (fun owned_server ->
  let listener=Eio.Net.listen ~sw:owned_server net ~backlog:16 address in
  t.running<-true;t.stop_listener<-Some (fun () -> Eio.Switch.fail owned_server Owned_closed);
  let serve identity generation socket = try Eio.Switch.run (fun owned_flow ->
    t.sockets<-List.map (fun (key,gen,stop) -> if key==identity
      then key,gen,(fun () -> Eio.Switch.fail owned_flow Owned_closed) else key,gen,stop) t.sockets;
    Fun.protect ~finally:(fun () ->
      t.sockets<-List.filter (fun (old,_,_) -> old!=identity) t.sockets;
      Fun.protect ~finally:(fun () -> t.active<-t.active-1;
        if t.closed && not t.running && t.active=0 then t.resolve_drained ())
        (fun () -> Eio.Resource.close socket)) (fun () ->
      try
        let handshake_deadline=add_time (Eio.Time.Mono.now mono_clock) 2_000_000_000L in
        match bounded mono_clock handshake_deadline (fun () ->
          Runner_online_tls.prepare_socket ~address socket;
          Runner_online_tls.accept t.tls socket) with
        | Error () -> ()
        | Ok (flow,pin) ->
          t.flows<-(generation,flow)::t.flows;
          Fun.protect ~finally:(fun () ->
            t.flows<-List.filter (fun (_,old) -> old!=flow) t.flows;
            Eio.Resource.close flow) (fun () ->
            match if generation<>t.generation || t.closed then None else
              List.find_opt (fun mapping -> mapping.pin=pin) t.mappings with
            | None -> ()
            | Some mapping ->
              let reader=Eio.Buf_read.of_flow flow ~max_size:4097 in
              let idle=add_time (Eio.Time.Mono.now mono_clock) 30_000_000_000L in
              ignore (bounded mono_clock idle (fun () -> Eio.Buf_read.peek_char reader));
              let ingress=Eio.Time.Mono.now mono_clock in
              let initial=add_time ingress 2_000_000_000L in
              match bounded mono_clock initial (fun () -> Runner_online_service.read_request reader) with
              | Error () -> ()
              | Ok body -> match Wire.decode_request body with
                | Error () -> ()
                | Ok request -> match Wire.server_deadline ~ingress ~budget_ms:request.budget_ms with
                  | Error () -> ()
                  | Ok deadline ->
                    if t.closed || generation<>t.generation || request.runner<>mapping.runner
                      || not (List.mem request.registration mapping.registrations)
                      || Mtime.compare (Eio.Time.Mono.now mono_clock) deadline>=0 then () else
                    let result=t.observe ~deadline
                      ~current:(fun()->not t.closed && generation=t.generation)
                      mapping request in
                    if t.closed || generation<>t.generation
                      || Mtime.compare (Eio.Time.Mono.now mono_clock) deadline>=0 then () else
                    let response=match result with
                      | Ok observed -> Wire.Observed {observed with request_digest=Wire.digest body}
                      | Error Refused -> Wire.Refused request.correlation
                      | Error _ -> Wire.Unavailable request.correlation in
                    match Wire.encode_response response with Error () -> () | Ok body ->
                    bounded mono_clock deadline (fun () ->
                      Runner_online_service.write_response flow body;
                      Eio.Flow.shutdown flow `Send))
      with Eio.Io _ | End_of_file | Eio.Time.Timeout -> ()
      | Invalid_argument _ when t.closed || generation<>t.generation -> ()))
    with Owned_closed when t.closed || generation<>t.generation -> () in
  let rec accept () =
    if not t.closed then (
      let socket,_=Eio.Net.accept ~sw:owned_server listener in
      if t.active>=16 || t.closed then Eio.Resource.close socket
      else (
        let identity=ref () and generation=t.generation in
        t.active<-t.active+1;
        t.sockets<-(identity,generation,(fun () -> Eio.Resource.close socket))::t.sockets;
        Eio.Fiber.fork ~sw:owned_server (fun () -> serve identity generation socket)); accept ()) in
  Fun.protect ~finally:(fun () -> t.running<-false;t.stop_listener<-None;
    if t.closed && t.active=0 then t.resolve_drained ()) (fun () ->
    (try on_listening () with primary->
      let backtrace=Printexc.get_raw_backtrace() in
      callback_failure:=Some(primary,backtrace);
      Printexc.raise_with_backtrace primary backtrace);
    try accept () with
      | Eio.Io _ when t.closed -> ()
      | Invalid_argument _ when t.closed -> ())))
    with primary->Error(primary,Printexc.get_raw_backtrace()) in
  match !callback_failure,outcome with
  |Some(primary,backtrace),_->Printexc.raise_with_backtrace primary backtrace
  |None,Ok()->()
  |None,Error(Owned_closed,_) when t.closed->()
  |None,Error(primary,backtrace)->Printexc.raise_with_backtrace primary backtrace
let run ~sw ~clock ~mono_clock net t ~address =
  run_with_readiness ~sw ~clock ~mono_clock net t ~address
let close t ~deadline =
  if t.domain<>Domain.self () then Error Refused else (
    t.closed<-true;
    Option.iter (fun stop -> stop ()) t.stop_listener;
    List.iter (fun (_,_,stop) -> stop ()) t.sockets;
    if not t.running && t.active=0 then t.resolve_drained ();
    let shutdown=t.shutdown ~deadline in
    let drained=t.drain ~deadline in
    match shutdown with Error error -> Error error | Ok () -> drained)
let replace_runner_mappings t ~deadline mappings =
  if t.domain<>Domain.self () || t.closed || not (valid_mappings mappings)
    || t.generation=Int64.max_int then Error Refused else (
    if Mtime.compare (t.now ()) deadline>=0 then Error Deadline else
    (* Audience trust contexts are immutable: replacement cannot add an audience. *)
    if not (List.for_all (fun fresh -> List.exists (fun old -> old.audience=fresh.audience) t.mappings) mappings)
    then Error Refused else (
      t.generation<-Int64.succ t.generation; t.mappings<-mappings;
      List.iter (fun (_,_,stop) -> stop ()) t.sockets;
      if Mtime.compare (t.now ()) deadline>=0 then Error Deadline else Ok ()))
