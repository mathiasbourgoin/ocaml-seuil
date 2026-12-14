module W = Checkpoint_wire
module S = Checkpoint_store
module Worker = Activation_worker
module Socket = Seuil_id_http.Private_socket
module Request = Cohttp.Request.Private.Make (Cohttp_eio.Private.IO)
module Response = Cohttp.Response.Private.Make (Cohttp_eio.Private.IO)
type t = { worker : S.t Worker.t; identity : W.identity;
  channel : Socket.checkpoint_channel; owner : Domain.id }
exception Store_refused
let configure ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
    ~checkpoint_uid ~service_uid ~channel_gid =
  let identity=W.{issuer;audience;runner_id} in
  if not (W.valid_identity identity) then Error () else
  match Socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
  | Error () -> Error ()
  | Ok channel ->
    if Unix.geteuid () <> checkpoint_uid then Error () else
    try match Worker.configure ~sw ~mono_clock ~deadline
      ~initialize:(fun () -> match S.configure ~database ~issuer ~audience ~runner_id with
        | Ok store -> store | Error _ -> raise Store_refused)
      ~dispose:S.close with
    | Error _ -> Error ()
    | Ok worker -> Ok {worker; identity; channel; owner=Domain.self ()}
    with Store_refused -> Error ()
let close t ~mono_clock ~deadline =
  match Worker.close t.worker ~mono_clock ~deadline with Ok () -> Ok () | Error _ -> Error ()
let deadline mono_clock =
  match Mtime.add_span (Eio.Time.Mono.now mono_clock) (Mtime.Span.of_uint64_ns 5_000_000_000L) with
  | Some deadline -> deadline | None -> raise Eio.Time.Timeout
let write output status body =
  let headers = Http.Header.of_list ["Content-Type", "application/json";
    "Content-Length", string_of_int (String.length body);
    "Connection", "close"; "Cache-Control", "no-store"] in
  Response.write ~flush:false (fun writer -> Response.write_body writer body)
    (Cohttp.Response.make ~version:`HTTP_1_1 ~headers ~status:(Http.Status.of_int status) ()) output;
  Eio.Buf_write.flush output
let refuse output = write output 403 "{\"error\":\"Refused\"}"
let route ~mono_clock ~deadline t job output request =
  let outcome=Worker.submit job ~mono_clock ~deadline (fun store -> match request with
    | W.Read -> S.read store
    | W.Advance (expected, digest) ->
      S.advance store ~expected:S.{floor=expected.floor; digest=expected.digest} ~digest) in
  match outcome with
  | Ok (Ok snapshot) -> write output 200 (W.response_body t.identity W.{floor=snapshot.floor; digest=snapshot.digest})
  | Ok (Error (S.Refused | S.Sealed)) -> refuse output
  | Ok (Error S.Unavailable) -> write output 503 "{\"error\":\"Unavailable\"}"
  | Ok (Error S.Unknown) | Error _ -> () (* No success output after an uncertain commit/deadline. *)
let serve ~clock:_ ~mono_clock t connection =
  if Domain.self () <> t.owner then invalid_arg "checkpoint domain refused";
  if Socket.checkpoint_service_matches t.channel connection then
    Eio.Buf_write.with_flow connection (fun output ->
      let input = Eio.Buf_read.of_flow ~max_size:4096 connection in
      try
        let deadline=deadline mono_clock in
        ignore (Worker.with_job t.worker ~mono_clock ~deadline (fun job ->
        match Request.read input with
        | `Eof -> () | `Invalid _ -> refuse output
        | `Ok request ->
          match W.request_length ~version:(Http.Request.version request)
            ~meth:(Http.Request.meth request)
            ~headers:(Http.Header.to_list (Http.Request.headers request)) with
          | None -> refuse output
          | Some length ->
            let body = Eio.Buf_read.take length input in
            match W.request ~path:(Http.Request.resource request) body with
            | None -> refuse output | Some request -> route ~mono_clock ~deadline t job output request))
      with Eio.Time.Timeout | Eio.Buf_read.Buffer_limit_exceeded | End_of_file -> ())
let run ?stop ?(on_listening = fun () -> ()) ~clock ~mono_clock ~sw t ~path =
  if Domain.self () <> t.owner then invalid_arg "checkpoint domain refused";
  match Socket.listen_checkpoint ~sw ~path t.channel with
  | Error () -> ignore (close t ~mono_clock ~deadline:(deadline mono_clock)); Error ()
  | Ok listener ->
    Worker.protect_cleanup ~finally:(fun () -> ignore (close t ~mono_clock ~deadline:(deadline mono_clock))) (fun () ->
      on_listening ();
      Eio.Net.run_server ?stop ~max_connections:1 ~on_error:(function
        | (Eio.Io _ | End_of_file | Eio.Time.Timeout) -> ()
        | exception_ -> raise exception_) listener
        (fun flow _ -> serve ~clock ~mono_clock t flow));
    Ok ()

module Lanes = struct
  let (let*)=Result.bind
  module Store=S.Lanes
  module Wire=W.Lanes
  type runtime={frontier:W.Retirement.frontier;challenge:string}
  type state={store:Store.t;custody:Private_custody.t option;runtime:runtime option}
  type t={worker:state Worker.t;identity:W.identity;channel:Socket.checkpoint_channel;
          owner:Domain.id;conversion:string option;retirement:bool;cleanup_failed:bool ref}
  let configure_with ~retirement ~profile ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid =
    let identity=W.{issuer;audience;runner_id} in
    if not(W.valid_identity identity) || Unix.geteuid()<>checkpoint_uid then Error() else
    match Socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
    |Error()->Error()
    |Ok channel->
      let cleanup_failed=ref false in
      let release custody=match Private_custody.close custody with
        |Ok()->()|Error _->cleanup_failed:=true in
      try match Worker.configure ~sw ~mono_clock ~deadline ~initialize:(fun()->
        let custody=match profile with
          |None->None
          |Some(anchor,_)->
            let anchor=match Private_local_file.validate_anchor ~path:anchor with
              |Ok anchor->anchor|Error _->raise Store_refused in
            Some(match Private_custody.acquire anchor with
              |Ok custody->custody|Error _->raise Store_refused) in
        let adopted=ref false in
        Worker.protect_cleanup ~finally:(fun()->if not !adopted then Option.iter release custody)(fun()->
          let runtime=if not retirement then None else match profile,custody with
            |Some(_,conversion),Some custody->
              let now()=Eio.Time.Mono.now mono_clock in
              let cold=match Store.ColdRetirement.configure ~database ~issuer ~audience
                ~runner_id ~custody ~conversion ~now ~deadline with
                |Ok cold->cold|Error _->raise Store_refused in
              Worker.protect_cleanup ~finally:(fun()->Store.ColdRetirement.dispose cold)(fun()->
                match Store.ColdRetirement.frontier cold ~now ~deadline with
                |Ok(frontier,true)->
                  let challenge=Mirage_crypto_rng.generate
                    ~g:(Mirage_crypto_rng.create(module Mirage_crypto_rng_unix.Getentropy))32 in
                  Some{frontier=W.Retirement.{sequence=frontier.sequence;digest=frontier.digest};challenge}
                |_->raise Store_refused)
            |_->raise Store_refused in
          let configured=match profile,custody with
            |None,None->Store.configure ~database ~issuer ~audience ~runner_id
                ~now:(fun()->Eio.Time.Mono.now mono_clock) ~deadline
            |Some(_,conversion),Some custody->(match runtime with
              |None->Store.configure_custodied ~database ~issuer ~audience ~runner_id
                ~custody ~conversion ~now:(fun()->Eio.Time.Mono.now mono_clock) ~deadline
              |Some runtime->Store.configure_retirement ~database ~issuer ~audience ~runner_id
                ~custody ~conversion ~frontier:(runtime.frontier.sequence,runtime.frontier.digest)
                ~now:(fun()->Eio.Time.Mono.now mono_clock) ~deadline)
            |_->Error Store.Refused in
          match configured with
          |Ok store->let state={store;custody;runtime} in adopted:=true;state|Error _->raise Store_refused))
        ~dispose:(fun state->Worker.protect_cleanup
          ~finally:(fun()->Option.iter release state.custody)(fun()->Store.close state.store)) with
      |Error _->Error() |Ok worker->Ok{worker;identity;channel;owner=Domain.self();
          conversion=Option.map snd profile;retirement;cleanup_failed}
      with Store_refused->Error()
  let configure ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid =
    configure_with ~retirement:false ~profile:None ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid
  let configure_custodied ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    if String.length conversion<>32 then Error() else
    configure_with ~retirement:false ~profile:(Some(anchor,conversion)) ~sw ~mono_clock ~deadline ~database ~issuer
      ~audience ~runner_id ~checkpoint_uid ~service_uid ~channel_gid
  let configure_retirement ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    if String.length conversion<>32 then Error() else
    configure_with ~retirement:true ~profile:(Some(anchor,conversion)) ~sw ~mono_clock ~deadline
      ~database ~issuer ~audience ~runner_id ~checkpoint_uid ~service_uid ~channel_gid
  let close t ~mono_clock ~deadline=
    match Worker.close t.worker ~mono_clock ~deadline with
    |Ok() when not !(t.cleanup_failed)->Ok()|Ok()|Error _->Error()
  let owner_wire (owner:Store.owner)=Wire.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes}
  let lane_wire (lane:Store.lane)=Wire.{generation=lane.owner_generation;key=lane.key;floor=lane.floor;digest=lane.digest}
  let equal a b=String.length a=32 && String.length b=32 &&
    Digestif.SHA256.equal(Digestif.SHA256.of_raw_string a)(Digestif.SHA256.of_raw_string b)
  let execute t ~mono_clock ~deadline store request =
    let now()=Eio.Time.Mono.now mono_clock in
    match request with
    |Wire.Read_owner->Result.map(fun owner->Wire.owner_body t.identity(owner_wire owner))
        (Store.read_owner store ~now ~deadline)
    |Wire.Advance_owner(expected,digest)->
      let expected=Store.{generation=expected.generation;digest=expected.digest;max_lanes=expected.max_lanes} in
      Result.map(fun owner->Wire.owner_body t.identity(owner_wire owner))
        (Store.advance_owner store ~expected ~digest ~now ~deadline)
    |Wire.Read_lane(proof,key) |Wire.Advance_lane(proof,_,key,_)->
      let* owner=Store.read_owner store ~now ~deadline in
      if not(equal proof(Wire.owner_proof t.identity(owner_wire owner))) then Error Store.Sealed else
      let result=match request with
        |Wire.Read_lane _->Store.read_lane store ~owner ~key ~now ~deadline
        |Wire.Advance_lane(_,expected,_,digest)->
          let expected=Store.{owner_generation=owner.generation;key;floor=expected.floor;digest=expected.digest} in
          Store.advance_lane store ~owner ~expected ~digest ~now ~deadline
        |_->Error Store.Refused in
      Result.map(fun lane->Wire.lane_body(lane_wire lane))result
  let route t job ~mono_clock ~deadline output request =
    match Worker.submit job ~mono_clock ~deadline(fun state->execute t ~mono_clock ~deadline state.store request) with
    |Ok(Ok body) when Mtime.compare(Eio.Time.Mono.now mono_clock)deadline<0->
      let body=match t.conversion with None->body|Some conversion->W.Custodied.response_body ~conversion body in
      write output 200 body
    |Ok(Error(Store.Refused|Store.Sealed))->refuse output
    |Ok(Error Store.Busy)->write output 429 "{\"error\":\"Busy\"}"
    |Ok(Error Store.Unavailable)->write output 503 "{\"error\":\"Unavailable\"}"
    |Ok(Ok _)|Ok(Error Store.Unknown)|Error _->()
  let route_retirement t job ~mono_clock ~deadline output request =
    let result=Worker.submit job ~mono_clock ~deadline(fun state->
      let* runtime=match state.runtime with Some value->Ok value|None->Error Store.Refused in
      let* conversion=match t.conversion with Some value->Ok value|None->Error Store.Refused in
      let* owner=Store.read_owner state.store ~now:(fun()->Eio.Time.Mono.now mono_clock) ~deadline in
      let actual=owner_wire owner in
      match request with
      |W.RuntimeRetirement.Ready->
        Ok(W.Retirement.response_body ~identity:t.identity ~conversion
          W.Retirement.{owner_key=Wire.owner_key t.identity;owner=actual;
            challenge=runtime.challenge;frontier=runtime.frontier;
            target={key=String.make 32 '\000';retained=false;floor=0L;digest=String.make 32 '\000'};
            paired=true})
      |W.RuntimeRetirement.Operation(proof,operation)->
        let phase=match operation,proof.prepared with
          |Wire.Advance_owner(expected,digest),true->actual=expected &&
            actual.generation<Int64.max_int &&
            proof.owner.generation=Int64.succ actual.generation &&
            proof.owner.max_lanes=actual.max_lanes && equal proof.owner.digest digest
          |(Wire.Read_owner|Wire.Read_lane _|Wire.Advance_lane _),false->proof.owner=actual
          |_->false in
        if not phase || not(equal proof.identity(Wire.owner_key t.identity)) ||
          not(equal proof.challenge runtime.challenge) || proof.frontier<>runtime.frontier
        then Error Store.Sealed else
        let* body=execute t ~mono_clock ~deadline state.store operation in
        Ok(W.RuntimeRetirement.response_body ~conversion proof body)) in
    match result with
    |Ok(Ok body) when Mtime.compare(Eio.Time.Mono.now mono_clock)deadline<0->write output 200 body
    |Ok(Error(Store.Refused|Store.Sealed))->refuse output
    |Ok(Error Store.Busy)->write output 429 "{\"error\":\"Busy\"}"
    |Ok(Error Store.Unavailable)->write output 503 "{\"error\":\"Unavailable\"}"
    |Ok(Ok _)|Ok(Error Store.Unknown)|Error _->()
  let serve ~clock:_ ~mono_clock t connection =
    if Domain.self()<>t.owner then invalid_arg "checkpoint lane domain refused";
    if Socket.checkpoint_service_matches t.channel connection then
      let deadline=deadline mono_clock in
      try Eio.Fiber.first (fun()->
        Eio.Buf_write.with_flow connection(fun output->
          let input=Eio.Buf_read.of_flow ~max_size:4096 connection in
          ignore(Worker.with_job t.worker ~mono_clock ~deadline(fun job->
            match Request.read input with
            |`Eof->()|`Invalid _->refuse output
            |`Ok request->match W.request_length ~version:(Http.Request.version request)
              ~meth:(Http.Request.meth request) ~headers:(Http.Header.to_list(Http.Request.headers request)) with
              |None->refuse output
              |Some length->let body=Eio.Buf_read.take length input in
                if t.retirement then
                  (match t.conversion with
                  |None->refuse output
                  |Some conversion->match W.RuntimeRetirement.request ~conversion
                    ~path:(Http.Request.resource request)body with
                    |None->refuse output
                    |Some request->route_retirement t job ~mono_clock ~deadline output request)
                else
                match (match t.conversion with
                  |None->Wire.request ~path:(Http.Request.resource request) body
                  |Some conversion->W.Custodied.request ~conversion ~path:(Http.Request.resource request) body) with
                |None->refuse output|Some request->route t job ~mono_clock ~deadline output request))))
        (fun()->Eio.Time.Mono.sleep_until mono_clock deadline;raise Eio.Time.Timeout)
      with Eio.Time.Timeout|Eio.Buf_read.Buffer_limit_exceeded|End_of_file->()
  let run_owned ?stop ?(on_listening=fun()->()) ~shutdown_deadline ~report_close_error
      ~clock ~mono_clock ~sw t ~path =
    if Domain.self()<>t.owner then invalid_arg "checkpoint lane domain refused";
    let close_failed=ref false in
    let cleanup()=match close t ~mono_clock ~deadline:(shutdown_deadline()) with
      |Ok()->()|Error()->close_failed:=true in
    match Socket.listen_checkpoint ~sw ~path t.channel with
    |Error()->cleanup();Error()
    |Ok listener->
      Worker.protect_cleanup ~finally:cleanup (fun()->
        on_listening();Eio.Net.run_server ?stop ~max_connections:1
          ~on_error:(function Eio.Io _|End_of_file|Eio.Time.Timeout->()|exn->raise exn)
          listener(fun flow _->serve ~clock ~mono_clock t flow));
      if report_close_error && !close_failed then Error() else Ok()
  let run ?stop ?on_listening ~clock ~mono_clock ~sw t ~path =
    run_owned ?stop ?on_listening ~shutdown_deadline:(fun()->deadline mono_clock)
      ~report_close_error:false ~clock ~mono_clock ~sw t ~path
  let run_with_shutdown_deadline ?stop ?on_listening ~shutdown_deadline
      ~clock ~mono_clock ~sw t ~path =
    run_owned ?stop ?on_listening ~shutdown_deadline ~report_close_error:true
      ~clock ~mono_clock ~sw t ~path
end

let serve_cold_owned ~owner ~channel ~worker ~decode ~execute ~mono_clock connection =
  if Domain.self()<>owner then invalid_arg "checkpoint cold domain refused";
  if Socket.checkpoint_service_matches channel connection then
    let deadline=deadline mono_clock in
    try Eio.Fiber.first
      (fun ()->Eio.Buf_write.with_flow connection(fun output->
        let input=Eio.Buf_read.of_flow ~max_size:4096 connection in
        ignore(Worker.with_job worker ~mono_clock ~deadline(fun job->
          match Request.read input with
          |`Eof->()|`Invalid _->refuse output
          |`Ok request->match W.request_length ~version:(Http.Request.version request)
              ~meth:(Http.Request.meth request)
              ~headers:(Http.Header.to_list(Http.Request.headers request)) with
            |None->refuse output
            |Some length->let body=Eio.Buf_read.take length input in
              match decode ~path:(Http.Request.resource request) body with
              |None->refuse output
              |Some request->match Worker.submit job ~mono_clock ~deadline
                  (fun state->execute state ~mono_clock ~deadline request) with
                |Ok(Ok body) when Mtime.compare(Eio.Time.Mono.now mono_clock)deadline<0->write output 200 body
                |Ok(Error(S.Lanes.Refused|S.Lanes.Sealed))->refuse output
                |Ok(Error S.Lanes.Busy)->write output 429 "{\"error\":\"Busy\"}"
                |Ok(Error S.Lanes.Unavailable)->write output 503 "{\"error\":\"Unavailable\"}"
                |Ok(Ok _)|Ok(Error S.Lanes.Unknown)|Error _->()))))
      (fun ()->Eio.Time.Mono.sleep_until mono_clock deadline;raise Eio.Time.Timeout)
    with Eio.Time.Timeout|Eio.Buf_read.Buffer_limit_exceeded|End_of_file->()

module ColdRetirement = struct
  module Store=S.Lanes
  module R=Store.ColdRetirement
  module Wire=W.Retirement
  type state={custody:Private_custody.t;store:R.context;challenge:string}
  type t={worker:state Worker.t;identity:W.identity;conversion:string;
    channel:Socket.checkpoint_channel;owner:Domain.id;cleanup_failed:bool ref}
  let configure ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    let identity=W.{issuer;audience;runner_id} in
    if not(W.valid_identity identity) || String.length conversion<>32 ||
      Unix.geteuid()<>checkpoint_uid then Error() else
    match Socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
    |Error()->Error()
    |Ok channel->
      let cleanup_failed=ref false in
      let release custody=match Private_custody.close custody with
        |Ok()->()|Error _->cleanup_failed:=true in
      try match Worker.configure ~sw ~mono_clock ~deadline
        ~initialize:(fun ()->
          let anchor=match Private_local_file.validate_anchor ~path:anchor with
            |Ok anchor->anchor|Error _->raise Store_refused in
          let custody=match Private_custody.acquire anchor with
            |Ok custody->custody|Error _->raise Store_refused in
          let adopted=ref false in
          Worker.protect_cleanup ~finally:(fun ()->if not !adopted then release custody)(fun ()->
            let store=match R.configure ~database ~issuer ~audience ~runner_id
              ~custody ~conversion ~now:(fun ()->Eio.Time.Mono.now mono_clock) ~deadline with
              |Ok store->store|Error _->raise Store_refused in
            let complete=ref false in
            Worker.protect_cleanup ~finally:(fun ()->if not !complete then R.dispose store)(fun ()->
              let challenge=Mirage_crypto_rng.generate
                ~g:(Mirage_crypto_rng.create(module Mirage_crypto_rng_unix.Getentropy))32 in
              let state={custody;store;challenge} in
              complete:=true;adopted:=true;state)))
        ~dispose:(fun state->Worker.protect_cleanup ~finally:(fun ()->release state.custody)
          (fun ()->R.dispose state.store)) with
      |Error _->Error()
      |Ok worker->Ok{worker;identity;conversion;channel;owner=Domain.self();cleanup_failed}
      with Store_refused->Error()
  let close t ~mono_clock ~deadline=match Worker.close t.worker ~mono_clock ~deadline with
    |Ok() when not !(t.cleanup_failed)->Ok()|_->Error()
  let execute t state ~mono_clock ~deadline request =
    let (let*)=Result.bind in
    let now()=Eio.Time.Mono.now mono_clock in
    let* owner=R.owner state.store ~now ~deadline in
    let wire_owner=W.Lanes.{generation=owner.generation;digest=owner.digest;max_lanes=owner.max_lanes} in
    match request with
    |Wire.History key->
      let* original=R.history state.store ~key ~now ~deadline in
      (match original with
      |None->Error Store.Sealed
      |Some operation->
        let original_owner,frontier,local,checkpoint,nonce=R.original operation in
        let commitment,next=R.facts operation in
        let target (value:R.predecessor)=Wire.{key;retained=value.retained;floor=value.floor;digest=value.digest} in
        let commit=Wire.{challenge=state.challenge;
          owner=W.Lanes.{generation=original_owner.generation;digest=original_owner.digest;max_lanes=original_owner.max_lanes};
          frontier={sequence=frontier.sequence;digest=frontier.digest};target=target checkpoint;
          local=target local;nonce;operation=commitment;next_digest=next.digest} in
        Ok(Wire.request_body ~conversion:t.conversion(Wire.Commit commit)))
    |_->
    let* key=match request with
      |Wire.Inspect key->Ok key
      |Wire.History _->Error Store.Refused
      |Wire.Commit wire_commit->
        if not(Lanes.equal wire_commit.challenge state.challenge) || wire_commit.owner<>wire_owner
        then Error Store.Refused else
        let predecessor (target:Wire.target)=R.{retained=target.retained;floor=target.floor;digest=target.digest} in
        let frontier=R.{sequence=wire_commit.frontier.sequence;digest=wire_commit.frontier.digest} in
        let* operation=R.operation ~key:wire_commit.target.key ~owner ~frontier
          ~local:(predecessor wire_commit.local) ~checkpoint:(predecessor wire_commit.target) ~nonce:wire_commit.nonce in
        let commitment,next=R.facts operation in
        if not(Lanes.equal commitment wire_commit.operation && Lanes.equal next.digest wire_commit.next_digest)
        then Error Store.Refused else
        let* _=R.commit state.store ~now ~deadline operation in Ok wire_commit.target.key
      |Wire.Pair pair->
        let key=pair.pair_key and commitment=pair.pair_operation and frontier=pair.pair_frontier in
        if not(Lanes.equal pair.pair_challenge state.challenge) || pair.pair_owner<>wire_owner ||
          not(Lanes.equal pair.pair_identity(W.Lanes.owner_key t.identity)) ||
          String.length pair.pair_activation_lease<>32 then Error Store.Refused else
        let* historical=R.history state.store ~key ~now ~deadline in
        match historical with
        |None when key=String.make 32 '\000' && frontier.sequence=0L &&
          frontier.digest=String.make 32 '\000' &&
          Lanes.equal commitment (Wire.initial_pair_commitment
            ~identity:t.identity ~conversion:t.conversion wire_owner)->
          let* ()=R.pair_empty state.store ~now ~deadline ~expected:owner in Ok key
        |None->Error Store.Sealed
        |Some operation->let actual,next=R.facts operation in
          if not(Lanes.equal actual commitment) || next.sequence<>frontier.sequence ||
            not(Lanes.equal next.digest frontier.digest) then Error Store.Sealed else
          let* ()=R.complete state.store ~now ~deadline operation in Ok key in
    let* frontier,paired=R.frontier state.store ~now ~deadline in
    let* target=match R.predecessor state.store ~key ~now ~deadline with
      |Ok target->Ok target
      |Error Store.Sealed->
        let* historical=R.history state.store ~key ~now ~deadline in
        (match historical with
        |Some operation->let _,_,_,target,_=R.original operation in Ok target
        |None->Error Store.Sealed)
      |Error error->Error error in
    let* current_owner=R.owner state.store ~now ~deadline in
    if current_owner<>owner then Error Store.Unknown else
    let response=Wire.{owner_key=W.Lanes.owner_key t.identity;owner=wire_owner;
      challenge=state.challenge;frontier={sequence=frontier.sequence;digest=frontier.digest};
      target={key;retained=target.retained;floor=target.floor;digest=target.digest};paired} in
    Ok(Wire.response_body ~identity:t.identity ~conversion:t.conversion response)
  let serve ~clock:_ ~mono_clock t connection =
    serve_cold_owned ~owner:t.owner ~channel:t.channel ~worker:t.worker
      ~decode:(Wire.request ~conversion:t.conversion) ~execute:(execute t) ~mono_clock connection
  let run ?stop ?(on_listening=fun ()->()) ~clock ~mono_clock ~sw t ~path =
    if Domain.self()<>t.owner then invalid_arg "checkpoint retirement domain refused";
    match Socket.listen_checkpoint ~sw ~path t.channel with
    |Error()->ignore(close t ~mono_clock ~deadline:(deadline mono_clock));Error()
    |Ok listener->Worker.protect_cleanup
      ~finally:(fun ()->ignore(close t ~mono_clock ~deadline:(deadline mono_clock)))
      (fun ()->on_listening();Eio.Net.run_server ?stop ~max_connections:1
        ~on_error:(function Eio.Io _|End_of_file|Eio.Time.Timeout->()|exn->raise exn)
        listener(fun flow _->serve ~clock ~mono_clock t flow));Ok()
end

module Cold = struct
  module Store = S.Lanes
  module Wire = W.Cold
  type state = { custody:Private_custody.t; mutable store:Store.conversion_context;
    mutable converted:bool; challenge:string }
  type t = { worker:state Worker.t; identity:W.identity;
    channel:Socket.checkpoint_channel; owner:Domain.id; database:string;
    conversion:string; cleanup_failed:bool ref }
  let configure ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    let identity = W.{issuer;audience;runner_id} in
    if not (W.valid_identity identity) || String.length conversion <> 32 ||
        Unix.geteuid () <> checkpoint_uid then Error () else
    match Socket.checkpoint_channel ~checkpoint_uid ~service_uid ~channel_gid with
    | Error () -> Error ()
    | Ok channel ->
      let cleanup_failed = ref false in
      let release custody = match Private_custody.close custody with
        | Ok () -> () | Error _ -> cleanup_failed := true in
      try match Worker.configure ~sw ~mono_clock ~deadline
          ~initialize:(fun () ->
            let anchor = match Private_local_file.validate_anchor ~path:anchor with
              | Ok anchor -> anchor | Error _ -> raise Store_refused in
            let custody = match Private_custody.acquire anchor with
              | Ok custody -> custody | Error _ -> raise Store_refused in
            let adopted = ref false in
            Worker.protect_cleanup ~finally:(fun () -> if not !adopted then release custody)
              (fun () ->
                match Store.configure_conversion ~database ~issuer ~audience ~runner_id
                    ~custody ~conversion ~now:(fun () -> Eio.Time.Mono.now mono_clock) ~deadline with
                | Error _ -> raise Store_refused
                | Ok (store,converted) ->
                  let complete = ref false in
                  Worker.protect_cleanup
                    ~finally:(fun () -> if not !complete then Store.dispose_conversion store)
                    (fun () ->
                      let challenge = Mirage_crypto_rng.generate
                        ~g:(Mirage_crypto_rng.create (module Mirage_crypto_rng_unix.Getentropy)) 32 in
                      let state={custody;store;converted;challenge} in
                      complete := true; adopted := true; state)))
          ~dispose:(fun state -> Worker.protect_cleanup
            ~finally:(fun () -> release state.custody)
            (fun () -> Store.dispose_conversion state.store)) with
      | Error _ -> Error ()
      | Ok worker -> Ok {worker;identity;channel;owner=Domain.self ();database;
          conversion;cleanup_failed}
      with Store_refused -> Error ()
  let close t ~mono_clock ~deadline =
    match Worker.close t.worker ~mono_clock ~deadline with
    | Ok () when not !(t.cleanup_failed) -> Ok () | Ok () | Error _ -> Error ()
  let execute t state ~mono_clock ~deadline request =
    let (let*) = Result.bind in
    let now () = Eio.Time.Mono.now mono_clock in
    let* owner = Store.conversion_owner state.store ~now ~deadline in
    let* () = match request with
      | Wire.Inspect -> Ok ()
      | Wire.Commit (challenge,expected) ->
        if not (Lanes.equal challenge state.challenge) ||
            Lanes.owner_wire owner <> expected then Error Store.Refused
        else if state.converted then Ok ()
        else
          let* () = Store.convert_custodied ~database:t.database
            ~issuer:t.identity.issuer ~audience:t.identity.audience ~runner_id:t.identity.runner_id
            ~custody:state.custody ~conversion:t.conversion ~expected:owner ~now ~deadline in
          (* The old cold view is never reused after its schema marker commits. *)
          let* (replacement,converted) = Store.configure_conversion ~database:t.database
            ~issuer:t.identity.issuer ~audience:t.identity.audience ~runner_id:t.identity.runner_id
            ~custody:state.custody ~conversion:t.conversion ~now ~deadline in
          if not converted then (Store.dispose_conversion replacement; Error Store.Unknown)
          else (Store.dispose_conversion state.store; state.store <- replacement;
            state.converted <- true; Ok ()) in
    let* owner = Store.conversion_owner state.store ~now ~deadline in
    Ok (Wire.response_body ~identity:t.identity ~conversion:t.conversion
      ~challenge:state.challenge ~converted:state.converted (Lanes.owner_wire owner))
  let serve ~clock:_ ~mono_clock t connection =
    serve_cold_owned ~owner:t.owner ~channel:t.channel ~worker:t.worker
      ~decode:(Wire.request ~conversion:t.conversion)
      ~execute:(execute t) ~mono_clock connection
  let run ?stop ?(on_listening=fun () -> ()) ~clock ~mono_clock ~sw t ~path =
    if Domain.self () <> t.owner then invalid_arg "checkpoint cold domain refused";
    match Socket.listen_checkpoint ~sw ~path t.channel with
    | Error () -> ignore (close t ~mono_clock ~deadline:(deadline mono_clock)); Error ()
    | Ok listener ->
      Worker.protect_cleanup
        ~finally:(fun () -> ignore (close t ~mono_clock ~deadline:(deadline mono_clock)))
        (fun () -> on_listening (); Eio.Net.run_server ?stop ~max_connections:1
          ~on_error:(function Eio.Io _ | End_of_file | Eio.Time.Timeout -> () | exn -> raise exn)
          listener (fun flow _ -> serve ~clock ~mono_clock t flow)); Ok ()
end
