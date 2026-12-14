module L=Runner_activation_ledger
module W=Activation_worker
module C=Checkpoint_client
module Client=Runner_online_client
type error=Refused|Unavailable|Unknown|Busy|Deadline
type tls_profile=Runner_online_tls.client_profile
type facts={observation:Client.observation;resource:string;incarnation:string;epoch:int64}
type authority={owner:unit ref;attempt:L.online_attempt;registration:string;token:string;binding:string;facts:facts}
type checked={checked_facts:facts}
type state={context:L.online_context;mutable attempt:L.online_attempt option}
type t={identity:unit ref;domain:Domain.id;now:unit->Mtime.t;issuer:string;audience:string;runner:string;
  client:Client.t;checkpoint:C.t;mutable closed:bool;
  with_job:'a. deadline:Mtime.t->((state,error) result W.job->('a,error)result)->('a,error)result;
  submit:'a. (state,error) result W.job->deadline:Mtime.t->(state->'a)->('a,error)result;
  shutdown:deadline:Mtime.t->(unit,error)result}
let worker_error=function W.Closed->Refused|W.Busy->Busy|W.Deadline->Deadline
let ledger_error=function L.Refused|L.Invalid_configuration->Refused|L.Unavailable->Unavailable|L.Indeterminate->Unknown
let checkpoint_error=function C.Refused->Refused|C.Unavailable->Unavailable|C.Unknown->Unknown
let client_error=function Client.Refused->Refused|Client.Unavailable->Unavailable|Client.Unknown->Unknown|Client.Busy->Busy|Client.Deadline->Deadline
let activation_error=function L.Ordinary error->ledger_error error|L.Sealed->Refused
let (let*)=Result.bind
let initialization_error=function W.Deadline->Unknown|error->worker_error error
let tls_profile ~certificate_chain ~private_key ~trusted_id_cas ~id_dns_name ~id_certificate_sha256 =
  Result.map_error(fun()->Refused)(Runner_online_tls.client_profile ~certificate_chain ~private_key
    ~trusted_id_cas ~id_dns_name ~id_certificate_sha256)
let migrate_activation_database ~sw ~mono_clock ~deadline ~database =
  if Mtime.compare(Eio.Time.Mono.now mono_clock)deadline>=0 then Error Deadline else
  match W.configure ~sw ~mono_clock ~deadline ~initialize:(fun()->
    Result.map_error(function L.Migration_deadline->Deadline|L.Migration_error error->ledger_error error)
      (L.migrate_online_database ~database ~now:(fun()->Eio.Time.Mono.now mono_clock) ~deadline)) ~dispose:ignore with
    | Error error->Error(initialization_error error)
    | Ok worker->
      let outcome=match W.with_job worker ~mono_clock ~deadline(fun job->
        W.submit job ~mono_clock ~deadline Fun.id) with
        | Ok(Ok result)->result|Ok(Error error)|Error error->Error(initialization_error error) in
      let closed=Result.map_error initialization_error(W.close worker ~mono_clock ~deadline) in
      (match outcome with Error _->outcome|Ok()->closed)
let configure ~sw net ~mono_clock ~deadline ~id_address ~tls ~activation_database ~issuer ~audience ~runner_id
    ~socket ~checkpoint_uid ~service_uid ~channel_gid =
  let now()=Eio.Time.Mono.now mono_clock in
  let* client=Result.map_error client_error(Client.configure ~sw net ~mono_clock ~deadline
    ~address:id_address ~tls ~issuer ~audience ~runner_id) in
  let adopted=ref false in
  W.protect_cleanup ~finally:(fun()->if not !adopted then Client.close client)(fun()->
  match W.configure ~sw ~mono_clock ~deadline ~initialize:(fun()->
    Result.map (fun context->{context;attempt=None})
      (Result.map_error ledger_error
        (L.configure_online ~database:activation_database ~issuer ~audience ~runner_id ~now ~deadline)))
    ~dispose:(Result.iter(fun (state:state)->state.attempt<-None)) with
  | Error error->Error(initialization_error error)
  | Ok worker->
    let owned=ref false in
    W.protect_cleanup ~finally:(fun()->if not !owned then ignore(W.close worker ~mono_clock ~deadline))(fun()->
      let* ()=match W.with_job worker ~mono_clock ~deadline(fun job->
        W.submit job ~mono_clock ~deadline (Result.map(fun _->()))) with
        |Ok(Ok result)->result|Ok(Error error)|Error error->Error(initialization_error error) in
      let* checkpoint=match W.with_job worker ~mono_clock ~deadline(fun _->
        Result.map_error checkpoint_error(C.configure net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
          ~issuer ~audience ~runner_id)) with Ok result->result|Error error->Error(worker_error error) in
      let with_job ~deadline operation=match W.with_job worker ~mono_clock ~deadline operation with
        | Ok result->result|Error error->Error(worker_error error) in
      let submit job ~deadline operation=Result.map_error worker_error
        (W.submit job ~mono_clock ~deadline (fun initialized->operation(Result.get_ok initialized))) in
      let shutdown ~deadline=Result.map_error worker_error(W.close worker ~mono_clock ~deadline) in
      let result=Ok{identity=ref();domain=Domain.self();now;issuer;audience;runner=runner_id;client;checkpoint;closed=false;with_job;submit;shutdown} in
      owned:=true;adopted:=true;result)
  )
let admissible t deadline=not t.closed && t.domain=Domain.self() && Mtime.compare(t.now())deadline<0
let seal_unknown t=function Error Unknown as result->t.closed<-true;Client.close t.client;result|result->result
let identity observation =
  let facts=Client.facts observation in
  match Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet facts.token_identity with
  | Ok hashes when String.length hashes=64 -> Ok{L.registration_id=facts.registration;
      client_id=facts.client_id;subject=facts.subject;scopes=String.split_on_char ' ' facts.scopes;
      jti_hash=String.sub hashes 0 32;sid_hash=String.sub hashes 32 32}
  | _->Error Refused
let fresh t ~deadline ~operation ~registration ~token ~binding ?expected_token_identity () =
  Result.map_error client_error(Client.observe t.client ~deadline ~operation ~registration ~token
    ~binding_digest:binding ?expected_token_identity ())
let check_job t job ~deadline (authority:authority) =
  let* current=t.submit job ~deadline(fun state->match state.attempt with
    | Some attempt when attempt==authority.attempt ->Ok()|_->Error Refused) in
  let* ()=current in
  let* checkpoint=Result.map_error checkpoint_error(C.read t.checkpoint ~deadline) in
  let floor,digest=C.facts checkpoint in
  let* observation=fresh t ~deadline ~operation:Runner_online_wire.Check
    ~registration:authority.registration ~token:authority.token ~binding:authority.binding
    ~expected_token_identity:(Client.facts authority.facts.observation).token_identity () in
  let* principal=identity observation in
  let* validated=t.submit job ~deadline(fun state->
    if (match state.attempt with Some current->current!=authority.attempt|None->true)
      || floor<>L.online_epoch authority.attempt || digest<>L.online_digest authority.attempt then Error Refused
    else Result.map_error activation_error(L.check_online state.context ~deadline authority.attempt principal)) in
  let* ()=validated in
  if not(admissible t deadline) then Error Deadline else
  Ok{checked_facts={authority.facts with observation}}
let activate t ~deadline ~registration_id ~token ~resource ~incarnation =
  if not(admissible t deadline) then Error Refused else
  let mutation_submitted=ref false in
  let binding=Runner_online_wire.binding_digest ~issuer:t.issuer ~audience:t.audience ~runner:t.runner
    ~registration:registration_id ~resource ~incarnation ~token in
  t.with_job ~deadline(fun job->
    let* observed=fresh t ~deadline ~operation:Runner_online_wire.Activate
      ~registration:registration_id ~token ~binding () in
    let* principal=identity observed in
    let* checkpoint=Result.map_error checkpoint_error(C.read t.checkpoint ~deadline) in
    let checkpoint_floor,checkpoint_digest=C.facts checkpoint in
    mutation_submitted:=true;
    let* prepared=t.submit job ~deadline(fun state->
      let result=Result.map_error activation_error(L.prepare_online state.context ~deadline principal
        ~resource ~incarnation ~checkpoint_floor ~checkpoint_digest) in
      Result.map(fun attempt->state.attempt<-Some attempt;attempt) result) in
    let* attempt=prepared in
    let* advanced=Result.map_error(fun _->Unknown)(C.advance t.checkpoint ~deadline ~expected:checkpoint
      ~digest:(L.online_digest attempt)) in
    let checkpoint_floor,checkpoint_digest=C.facts advanced in
    let* activated=t.submit job ~deadline(fun state->Result.map_error activation_error
      (L.activate_online state.context ~deadline attempt ~checkpoint_floor ~checkpoint_digest)) in
    let* ()=activated in
    let authority={owner=t.identity;attempt;registration=registration_id;token;binding;
      facts={observation=observed;resource;incarnation;epoch=L.online_epoch attempt}} in
    let* checked=check_job t job ~deadline authority in
    Ok{authority with facts=checked.checked_facts})
  |> (function Error Deadline when !mutation_submitted->Error Unknown|result->result)
  |>seal_unknown t
let check t ~deadline (authority:authority)=
  if authority.owner!=t.identity || not(admissible t deadline) then Error Refused else
  t.with_job ~deadline(fun job->check_job t job ~deadline authority) |>seal_unknown t
let facts authority=authority.facts
let checked_facts checked=checked.checked_facts
let client_id facts=(Client.facts facts.observation).client_id
let subject facts=(Client.facts facts.observation).subject
let audience facts=(Client.facts facts.observation).audience
let scopes facts=String.split_on_char ' ' (Client.facts facts.observation).scopes
let runner_id facts=(Client.facts facts.observation).runner
let resource facts=facts.resource
let incarnation facts=facts.incarnation
let epoch facts=facts.epoch
let close t ~deadline=
  if t.domain<>Domain.self() then Error Refused else (
    t.closed<-true;Client.close t.client;
    let shutdown=ref None in
    let outcome=W.protect_cleanup ~finally:(fun()->shutdown:=Some(t.shutdown ~deadline))(fun()->
      t.with_job ~deadline(fun job->
        let* result=t.submit job ~deadline(fun state->match state.attempt with None->Ok()
          |Some attempt->Result.map_error activation_error(L.close_online state.context ~deadline attempt)) in result)) in
    match outcome,!shutdown with
    |Error Unknown,_->Error Unknown
    |_,Some(Error error)->Error error
    |_,Some(Ok())->outcome
    |_,None->Error Unavailable)

module Lanes = struct
  module Ledger=Runner_lane_ledger
  module Checkpoint=C.Lanes
  type purpose=Launch|Pty|Publish
  type lane={parent:unit ref;key:Ledger.key;registration:string;purpose:purpose;
             resource:string;incarnation:string;mutable attempt:Ledger.attempt option;
             mutable closed:bool;mutable sealed:bool;mutable client:Client.t option}
  type authority={parent:unit ref;lane:lane;attempt:Ledger.attempt;token:string;binding:string;facts:facts}
  type checked={facts:facts;purpose:purpose}
  type state={context:Ledger.context;mutable owner:Ledger.owner;custody:Private_custody.t option}
  type t={identity:unit ref;domain:Domain.id;now:unit->Mtime.t;issuer:string;audience:string;runner:string;
          client:Client.t;checkpoint:Checkpoint.t;retirement:bool;mutable closed:bool;lanes:(string,lane)Hashtbl.t;max_lanes:int;
          new_client:deadline:Mtime.t->(Client.t,error)result;
          with_job:'a. deadline:Mtime.t->((state,error)result W.job->('a,error)result)->('a,error)result;
          submit:'a. (state,error)result W.job->deadline:Mtime.t->(state->'a)->('a,error)result;
          shutdown:deadline:Mtime.t->(unit,error)result}
  let ledger_error=function Ledger.Refused|Ledger.Sealed->Refused|Ledger.Busy->Busy|
    Ledger.Unavailable->Unavailable|Ledger.Unknown->Unknown
  let checkpoint_error=function Checkpoint.Refused->Refused|Checkpoint.Busy->Busy|
    Checkpoint.Unavailable->Unavailable|Checkpoint.Unknown->Unknown
  let same_owner (local:Ledger.owner) (remote:Checkpoint_wire.Lanes.owner)=
    local.generation=remote.generation && local.digest=remote.digest && local.max_lanes=remote.max_lanes
  let convert_cold ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~anchor ~conversion =
    let module Cold = C.Cold in
    let cold_error = function Cold.Refused->Refused|Cold.Unavailable->Unavailable|Cold.Unknown->Unknown in
    let now () = Eio.Time.Mono.now mono_clock in
    (* The checkpoint process already owns its UID-local lease before the
       activation worker may acquire the second lease. *)
    let* peer = Result.map_error cold_error (Cold.configure net ~mono_clock ~deadline
      ~socket ~checkpoint_uid ~service_uid ~channel_gid ~issuer ~audience ~runner_id ~conversion) in
    let* before = Result.map_error cold_error (Cold.inspect peer ~deadline) in
    let cleanup_failed = ref false in
    let release custody = match Private_custody.close custody with
      |Ok ()->()|Error _->cleanup_failed:=true in
    match W.configure_owned ~sw ~mono_clock ~deadline
        ~initialize:(fun () ->
          let* checked_anchor = Result.map_error (fun _->Refused)
            (Private_local_file.validate_anchor ~path:anchor) in
          let* custody = Result.map_error (function Private_custody.Busy->Busy|
              Private_custody.Refused->Refused|Private_custody.Unavailable|Private_custody.Unsupported->Unavailable)
            (Private_custody.acquire checked_anchor) in
          let adopted=ref false in
          W.protect_cleanup ~finally:(fun ()->if not !adopted then release custody) (fun ()->
            let* (context,converted) = Result.map_error ledger_error
              (Ledger.configure_conversion ~database:activation_database ~issuer ~audience ~runner_id
                ~custody ~conversion ~now ~deadline) in
            let accepted=ref false in
            W.protect_cleanup
              ~finally:(fun ()->if not !accepted then Ledger.dispose_conversion context)
              (fun ()->
                let* owner=Result.map_error ledger_error (Ledger.conversion_owner context ~deadline) in
                if not (same_owner owner (Cold.owner_facts before)) then Error Refused
                else (let result=Ok (custody,context,converted,owner) in
                  accepted:=true;adopted:=true;result))))
        ~dispose:(Result.iter (fun (custody,context,_,_)->
          W.protect_cleanup ~finally:(fun ()->release custody)
            (fun ()->Ledger.dispose_conversion context))) with
    |Error error->Error (initialization_error error)
    |Ok worker->
      let possible_commit=ref false in
      let operation () =
        let* () = match W.with_job worker ~mono_clock ~deadline (fun job->
          W.submit job ~mono_clock ~deadline (Result.map (fun _->()))) with
          |Ok (Ok result)->result|Ok (Error error)|Error error->Error (initialization_error error) in
        possible_commit:=true;
        let* remote = Result.map_error cold_error (Cold.commit peer ~deadline ~expected:before) in
        let* local = match W.with_job worker ~mono_clock ~deadline (fun job->
          W.submit job ~mono_clock ~deadline (fun state->
            let* (custody,context,converted,owner)=state in
            let* ()=if converted then Ok () else Result.map_error ledger_error
              (Ledger.convert_custodied ~database:activation_database ~issuer ~audience ~runner_id
                ~custody ~conversion ~expected:owner ~now ~deadline) in
            (* Do not read through the old v2 conversion view after committing. *)
            let* (fresh,converted)=Result.map_error ledger_error
              (Ledger.configure_conversion ~database:activation_database ~issuer ~audience ~runner_id
                ~custody ~conversion ~now ~deadline) in
            W.protect_cleanup ~finally:(fun ()->Ledger.dispose_conversion fresh) (fun ()->
              let* owner=Result.map_error ledger_error (Ledger.conversion_owner fresh ~deadline) in
              if converted then Ok owner else Error Unknown))) with
          |Ok (Ok result)->result|Ok (Error error)|Error error->Error (worker_error error) in
        let* after=Result.map_error cold_error (Cold.inspect peer ~deadline) in
        if Cold.same_lease before remote && Cold.same_lease remote after &&
            Cold.converted remote && Cold.converted after &&
            same_owner local (Cold.owner_facts after) && Mtime.compare (now ()) deadline<0
        then Ok () else Error Unknown in
      W.protect_cleanup
        ~finally:(fun ()->ignore (W.close worker ~mono_clock ~deadline))
        (fun ()->
          let result=operation () in
          let closed=Result.map_error worker_error (W.close worker ~mono_clock ~deadline) in
          match result,closed with
          |Ok (),Ok () when not !cleanup_failed && Mtime.compare (now ()) deadline<0->Ok ()
          |Error error,_ when not !possible_commit->Error error
          |_->Error Unknown)
  let retirement_cold ~operation ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~anchor ~conversion =
    let module Cold=C.ColdRetirement in
    let module Local=Ledger.ColdRetirement in
    let cold_error=function Cold.Refused->Refused|Cold.Unavailable->Unavailable|Cold.Unknown->Unknown in
    let now()=Eio.Time.Mono.now mono_clock in
    let recipient=Domain.self() and zero=String.make 32 '\000' in
    let* peer=Result.map_error cold_error(Cold.configure net ~mono_clock ~deadline ~socket
      ~checkpoint_uid ~service_uid ~channel_gid ~issuer ~audience ~runner_id ~conversion) in
    let target=match operation with `Initial->zero|`Retire key|`Reconcile key->Ledger.key_digest key in
    let* before=Result.map_error cold_error(Cold.inspect peer ~deadline ~key:target) in
    let cleanup_failed=ref false in
    let release custody=match Private_custody.close custody with Ok()->()|Error _->cleanup_failed:=true in
    match W.configure_owned ~sw ~mono_clock ~deadline ~initialize:(fun ()->
      let* checked_anchor=Result.map_error(fun _->Refused)(Private_local_file.validate_anchor ~path:anchor) in
      let* custody=Result.map_error(function Private_custody.Busy->Busy|Private_custody.Refused->Refused|
        Private_custody.Unavailable|Private_custody.Unsupported->Unavailable)(Private_custody.acquire checked_anchor) in
      let adopted=ref false in
      W.protect_cleanup ~finally:(fun ()->if not !adopted then release custody)(fun ()->
        let* context=Result.map_error ledger_error(Local.configure ~database:activation_database
          ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline) in
        let accepted=ref false in
        W.protect_cleanup ~finally:(fun ()->if not !accepted then Local.dispose context)(fun ()->
          let state=Ok(custody,context) in accepted:=true;adopted:=true;state)))
      ~dispose:(Result.iter(fun(custody,context)->W.protect_cleanup ~finally:(fun ()->release custody)
        (fun ()->Local.dispose context))) with
    |Error error->Error(initialization_error error)
    |Ok worker->
      let possible=ref false in
      let operation()=match W.with_job worker ~mono_clock ~deadline(fun job->
        let submit action=match W.submit job ~mono_clock ~deadline(fun state->
          let* _,context=state in action context) with
          |Ok result->result|Error error->Error(worker_error error) in
        let mint context=
          let* witness=Result.map_error ledger_error(Local.witness context ~deadline) in
          Result.map_error ledger_error(Local.delivery witness ~recipient ~deadline) in
        let* owner=submit(fun context->
          let* owner=Result.map_error ledger_error(Local.owner context ~deadline) in
          if not(same_owner owner(Cold.facts before).owner) then Error Refused else
          Ok owner) in
        let* proposal,local_only=match operation with
          |`Initial->Ok(None,false)
          |`Retire key->
            let* local,nonce=submit(fun context->
              let* frontier,paired=Result.map_error ledger_error(Local.frontier context ~deadline) in
              let remote=Cold.facts before in
              if not paired || not remote.paired || frontier.sequence<>remote.frontier.sequence ||
                frontier.frontier_digest<>remote.frontier.digest then Error Refused else
              let* local=Result.map_error ledger_error(Local.predecessor context ~deadline key) in
              let* nonce=Result.map_error ledger_error(Ledger.fresh_id()) in Ok(local,nonce)) in
            Result.map(fun proposal->Some proposal,false)(Result.map_error cold_error
              (Cold.propose peer ~deadline ~expected:before ~key ~owner ~local ~nonce))
          |`Reconcile key->
            let* history=submit(fun context->Result.map_error ledger_error(Local.history context ~deadline key)) in
            (match history with
            |None->Result.map(fun proposal->Some proposal,false)
              (Result.map_error cold_error(Cold.recover peer ~deadline ~key))
            |Some local_operation->
              let _,prior,_,_,_=Ledger.retirement_original local_operation in
              let _,next=Ledger.retirement_facts local_operation in
              let actual=(Cold.facts before).frontier in
              let local_only=actual.sequence=prior.sequence && actual.digest=prior.frontier_digest in
              let* proposal=if local_only then Result.map_error cold_error
                  (Cold.recover_local peer ~deadline ~key local_operation)
                else if actual.sequence=next.sequence && actual.digest=next.frontier_digest then
                  Result.map_error cold_error(Cold.recover peer ~deadline ~key)
                else Error Refused in
              let* recovered=Result.map_error cold_error(Cold.local_operation peer proposal ~key) in
              if Ledger.retirement_facts recovered<>Ledger.retirement_facts local_operation then Error Refused
              else Ok(Some proposal,local_only)) in
        let* proof=submit mint in
        possible:=true;
        let* remote,expected_frontier=match operation,proposal with
          |`Initial,None->
            let* remote=Result.map_error cold_error(Cold.pair_initial_delivered peer ~deadline
              ~expected:before ~delivery:proof) in
            let* ()=submit(fun context->Result.map_error ledger_error
              (Local.pair_empty context ~deadline ~expected:owner)) in
            Ok(remote,Ledger.{sequence=0L;frontier_digest=zero})
          |(`Retire key|`Reconcile key),Some proposal->
            let* local_operation=Result.map_error cold_error(Cold.local_operation peer proposal ~key) in
            let* committed=match operation with
              |`Retire _->Result.map_error cold_error(Cold.commit_delivered peer ~deadline proposal ~delivery:proof)
              |`Reconcile _ when local_only->Result.map_error cold_error
                (Cold.commit_reconciled_delivered peer ~deadline proposal ~delivery:proof)
              |`Reconcile _->Ok before
              |`Initial->Error Refused in
            let _,next=Ledger.retirement_facts local_operation in
            let remote_facts=Cold.facts committed in
            if not(Cold.same_lease before committed) || remote_facts.frontier.sequence<>next.sequence ||
              remote_facts.frontier.digest<>next.frontier_digest then Error Unknown else
            let* ()=submit(fun context->
              let* actual=Result.map_error ledger_error(Local.commit context ~deadline local_operation) in
              if actual=next then Ok() else Error Unknown) in
            let* proof=submit mint in
            let* remote=Result.map_error cold_error(Cold.pair_delivered peer ~deadline proposal
              ~expected:committed ~delivery:proof) in
            let* ()=submit(fun context->Result.map_error ledger_error
              (Local.complete context ~deadline local_operation)) in Ok(remote,next)
          |_->Error Refused in
        let* after=Result.map_error cold_error(Cold.inspect peer ~deadline ~key:target) in
        let* ()=submit(fun context->
          let* current=Result.map_error ledger_error(Local.owner context ~deadline) in
          let* frontier,paired=Result.map_error ledger_error(Local.frontier context ~deadline) in
          if current=owner && paired && frontier=expected_frontier &&
            Cold.same_lease before remote && Cold.same_lease remote after &&
            (Cold.facts after).paired && same_owner current(Cold.facts after).owner &&
            (Cold.facts after).frontier=Checkpoint_wire.Retirement.{sequence=expected_frontier.sequence;
              digest=expected_frontier.frontier_digest}
          then Ok() else Error Unknown) in Ok()) with
        |Ok result->result|Error error->Error(worker_error error) in
      W.protect_cleanup ~finally:(fun ()->ignore(W.close worker ~mono_clock ~deadline))(fun ()->
        let result=operation() in
        let closed=W.close worker ~mono_clock ~deadline in
        match result,closed with
        |Ok(),Ok() when not !cleanup_failed && Mtime.compare(now())deadline<0->Ok()
        |Error error,_ when not !possible->Error error
        |_->Error Unknown)

  let pair_retirement_cold ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    retirement_cold ~operation:`Initial ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion
  let retire_cold ~key ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    retirement_cold ~operation:(`Retire key) ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion
  let reconcile_retirement_cold ~key ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion =
    retirement_cold ~operation:(`Reconcile key) ~sw net ~mono_clock ~deadline ~activation_database
      ~issuer ~audience ~runner_id ~socket ~checkpoint_uid ~service_uid ~channel_gid ~anchor ~conversion

  let admissible t deadline=not t.closed && t.domain=Domain.self() && Mtime.compare(t.now())deadline<0
  let close_importer (lane:lane)=Option.iter Client.close lane.client;lane.client<-None
  let seal_all t=t.closed<-true;Client.close t.client;
    Hashtbl.iter(fun _ lane->lane.sealed<-true;close_importer lane)t.lanes
  let migrate_activation_database ~sw ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
      ~checkpoint_floor ~checkpoint_digest ~max_lanes =
    let now()=Eio.Time.Mono.now mono_clock in
    match W.configure ~sw ~mono_clock ~deadline ~initialize:(fun()->
      Result.map_error ledger_error(Ledger.migrate_cold ~database ~issuer ~audience ~runner_id
        ~expected:Ledger.{floor=checkpoint_floor;digest=checkpoint_digest} ~max_lanes ~now ~deadline)) ~dispose:ignore with
    |Error error->Error(initialization_error error)
    |Ok worker->let result=match W.with_job worker ~mono_clock ~deadline(fun job->W.submit job ~mono_clock ~deadline Fun.id) with
      |Ok(Ok result)->result|Ok(Error error)|Error error->Error(initialization_error error) in
      let closed=Result.map_error initialization_error(W.close worker ~mono_clock ~deadline) in
      (match result with Error _->result|Ok()->closed)
  let delivery t job ~deadline ~prepared =
    if not t.retirement then Ok None else
    let recipient=Domain.self() in
    let* result=t.submit job ~deadline(fun state->Result.map_error ledger_error
      (Ledger.retirement_delivery_witness state.context ~recipient ~prepared ~deadline)) in
    Result.map Option.some result
  let owner_gate t job ~deadline =
    let result=
      let* witness=delivery t job ~deadline ~prepared:None in
      let* remote=Result.map_error checkpoint_error(Checkpoint.read_owner ?witness t.checkpoint ~deadline) in
      let* local=t.submit job ~deadline(fun state->
        let* current=Result.map_error ledger_error(Ledger.context_owner state.context ~deadline) in
        if not(same_owner current(Checkpoint.owner_facts remote)) ||
          current.generation<>state.owner.generation || current.digest<>state.owner.digest ||
          current.max_lanes<>state.owner.max_lanes then Error Refused else Ok()) in
      let* ()=local in Ok remote in
    (match result with Error(Refused|Unknown|Unavailable)->seal_all t|_->());result
  let takeover t job ~deadline =
    let* remote=owner_gate t job ~deadline in
    let* prepared=t.submit job ~deadline(fun state->
      let* nonce=Result.map_error ledger_error(Ledger.fresh_id()) in
      let identity=Ledger.owner_digest ~issuer:t.issuer ~audience:t.audience ~runner_id:t.runner in
      if state.owner.generation=Int64.max_int then Error Refused else
      let* digest=Result.map_error ledger_error(Ledger.owner_commitment ~identity
        ~generation:(Int64.succ state.owner.generation) ~predecessor:state.owner.digest ~nonce
        ~max_lanes:state.owner.max_lanes) in
      Result.map_error ledger_error(Ledger.prepare_context_owner state.context ~deadline ~expected:state.owner ~digest)) in
    let* prepared=prepared in
    let* witness=delivery t job ~deadline ~prepared:(Some prepared) in
    let* advanced=Result.map_error(fun _->Unknown)(Checkpoint.advance_owner ?witness t.checkpoint ~deadline
      ~expected:remote ~digest:prepared.digest) in
    if not(same_owner prepared(Checkpoint.owner_facts advanced)) then Error Unknown else
    let* activated=t.submit job ~deadline(fun state->
      let* ()=Result.map_error ledger_error(Ledger.activate_context_owner state.context ~deadline ~expected:prepared) in
      state.owner<-prepared;Ok()) in
    let* ()=activated in
    let* _=owner_gate t job ~deadline in
    if admissible t deadline then Ok() else Error Unknown
  let configure_with ~retirement ~profile ~sw net ~mono_clock ~deadline ~id_address ~tls ~activation_database
      ~issuer ~audience ~runner_id ~max_lanes ~socket ~checkpoint_uid ~service_uid ~channel_gid =
    if max_lanes<1 || max_lanes>256 then Error Refused else
    let now()=Eio.Time.Mono.now mono_clock in
    let* client=Result.map_error client_error(Client.configure ~sw net ~mono_clock ~deadline
      ~address:id_address ~tls ~issuer ~audience ~runner_id) in
    let adopted=ref false in
    let cleanup_failed=ref false in
    let release custody=match Private_custody.close custody with
      |Ok()->()|Error _->cleanup_failed:=true in
    W.protect_cleanup ~finally:(fun()->if not !adopted then Client.close client)(fun()->
      let* retired_checkpoint=if not retirement then Ok None else match profile with
        |None->Error Refused
        |Some(_,conversion)->Result.map Option.some(Result.map_error checkpoint_error
          (Checkpoint.configure_retirement net ~mono_clock ~deadline ~socket ~checkpoint_uid
            ~service_uid ~channel_gid ~issuer ~audience ~runner_id ~conversion)) in
      match W.configure_owned ~sw ~mono_clock ~deadline ~initialize:(fun()->
        let* custody=match profile with
          |None->Ok None
          |Some(anchor,_)->
            let* anchor=Result.map_error(fun _->Refused)(Private_local_file.validate_anchor ~path:anchor) in
            Result.map (fun custody->Some custody)(Result.map_error(function Private_custody.Busy->Busy|
              Private_custody.Refused->Refused|Private_custody.Unavailable|Private_custody.Unsupported->Unavailable)
              (Private_custody.acquire anchor)) in
        let accepted=ref false in
        W.protect_cleanup ~finally:(fun()->if not !accepted then Option.iter release custody)(fun()->
        let* context=Result.map_error ledger_error(match profile,custody with
          |None,None->Ledger.configure ~database:activation_database ~issuer ~audience ~runner_id ~now ~deadline
          |Some(_,conversion),Some custody->(match retired_checkpoint with
            |None->Ledger.configure_custodied ~database:activation_database
              ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline
            |Some checkpoint->match Checkpoint.retirement_frontier checkpoint with
              |None->Error Ledger.Refused
              |Some frontier->Ledger.configure_retirement ~database:activation_database
                ~issuer ~audience ~runner_id ~custody ~conversion ~now ~deadline
                ~frontier:Ledger.{sequence=frontier.sequence;frontier_digest=frontier.digest})
          |_->Error Ledger.Refused) in
        let context_accepted=ref false in
        W.protect_cleanup ~finally:(fun()->if not !context_accepted then Ledger.dispose_context context)(fun()->
        let* owner=Result.map_error ledger_error(Ledger.context_owner context ~deadline) in
        if owner.max_lanes<>max_lanes then Error Refused else
          (let result=Ok{context;owner;custody} in
            accepted:=true;context_accepted:=true;result))) )
        ~dispose:(Result.iter(fun state->W.protect_cleanup
          ~finally:(fun()->Option.iter release state.custody)(fun()->Ledger.dispose_context state.context))) with
      |Error error->Error(initialization_error error)
      |Ok worker->
        let owned=ref false in
        W.protect_cleanup ~finally:(fun()->if not !owned then ignore(W.close worker ~mono_clock ~deadline))(fun()->
          let* ()=match W.with_job worker ~mono_clock ~deadline(fun job->
            W.submit job ~mono_clock ~deadline(Result.map(fun _->()))) with
            |Ok(Ok result)->result|Ok(Error error)|Error error->Error(initialization_error error) in
          let* checkpoint=match retired_checkpoint with Some checkpoint->Ok checkpoint|None->
            Result.map_error checkpoint_error(match profile with
            |None->Checkpoint.configure net ~mono_clock ~deadline
              ~socket ~checkpoint_uid ~service_uid ~channel_gid ~issuer ~audience ~runner_id
            |Some(_,conversion)->Checkpoint.configure_custodied net ~mono_clock ~deadline
              ~socket ~checkpoint_uid ~service_uid ~channel_gid ~issuer ~audience ~runner_id ~conversion) in
          let with_job ~deadline operation=match W.with_job worker ~mono_clock ~deadline operation with
            |Ok result->result|Error error->Error(worker_error error) in
          let submit job ~deadline operation=Result.map_error worker_error
            (W.submit job ~mono_clock ~deadline(fun state->operation(Result.get_ok state))) in
          let shutdown ~deadline=
            let* ()=Result.map_error worker_error(W.close worker ~mono_clock ~deadline) in
            if !cleanup_failed then Error Unavailable else Ok() in
          let new_client ~deadline=Result.map_error client_error(Client.configure ~sw net ~mono_clock ~deadline
            ~address:id_address ~tls ~issuer ~audience ~runner_id) in
          let t={identity=ref();domain=Domain.self();now;issuer;audience;runner=runner_id;client;checkpoint;retirement;
                 closed=false;lanes=Hashtbl.create max_lanes;max_lanes;new_client;with_job;submit;shutdown} in
          let result=t.with_job ~deadline(fun job->takeover t job ~deadline) in
          match result with Error error->seal_all t;Error(if error=Deadline then Unknown else error)
          |Ok()->let result=Ok t in owned:=true;adopted:=true;result))
  let configure ~sw net ~mono_clock ~deadline ~id_address ~tls ~activation_database
      ~issuer ~audience ~runner_id ~max_lanes ~socket ~checkpoint_uid ~service_uid ~channel_gid =
    configure_with ~retirement:false ~profile:None ~sw net ~mono_clock ~deadline ~id_address ~tls ~activation_database
      ~issuer ~audience ~runner_id ~max_lanes ~socket ~checkpoint_uid ~service_uid ~channel_gid
  let configure_custodied ~sw net ~mono_clock ~deadline ~id_address ~tls ~activation_database
      ~issuer ~audience ~runner_id ~max_lanes ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~anchor ~conversion =
    if String.length conversion<>32 then Error Refused else
    configure_with ~retirement:false ~profile:(Some(anchor,conversion)) ~sw net ~mono_clock ~deadline ~id_address ~tls
      ~activation_database ~issuer ~audience ~runner_id ~max_lanes ~socket ~checkpoint_uid ~service_uid ~channel_gid
  let configure_retirement ~sw net ~mono_clock ~deadline ~id_address ~tls ~activation_database
      ~issuer ~audience ~runner_id ~max_lanes ~socket ~checkpoint_uid ~service_uid ~channel_gid
      ~anchor ~conversion =
    if String.length conversion<>32 then Error Refused else
    configure_with ~retirement:true ~profile:(Some(anchor,conversion)) ~sw net ~mono_clock ~deadline
      ~id_address ~tls ~activation_database ~issuer ~audience ~runner_id ~max_lanes ~socket
      ~checkpoint_uid ~service_uid ~channel_gid
  let publication_prefix="seuil-publication:"
  let encoded_resource purpose resource=match purpose with
    |Publish->publication_prefix ^ Digestif.SHA256.(to_hex (digest_string resource))
    |Launch|Pty->resource
  let open_lane t ~deadline ~registration_id ~purpose ~resource ~incarnation =
    if purpose<>Publish && String.starts_with ~prefix:publication_prefix resource then Error Refused else
    if purpose=Publish && (String.length resource=0 || String.length resource>128
      || not(Seuil_id_client.Tlv.printable resource)) then Error Refused else
    if not(admissible t deadline) then Error Refused else
    let* key=Result.map_error ledger_error(Ledger.key ~issuer:t.issuer ~audience:t.audience ~runner_id:t.runner
      ~registration_id ~purpose:(match purpose with Launch->Ledger.Launch|Pty|Publish->Ledger.Pty)
      ~resource:(encoded_resource purpose resource) ~incarnation) in
    let digest=Ledger.key_digest key in
    match Hashtbl.find_opt t.lanes digest with
    |Some lane when lane.closed || lane.sealed->Error Refused
    |Some lane->Ok lane
    |None when Hashtbl.length t.lanes>=t.max_lanes->Error Busy
    |None->t.with_job ~deadline(fun job->
      let* _=owner_gate t job ~deadline in
      let lane={parent=t.identity;key;registration=registration_id;purpose;resource;incarnation;
                attempt=None;closed=false;sealed=false;client=None} in
      let* retained=t.submit job ~deadline(fun state->Result.map_error ledger_error
        (Ledger.retain_context_lane state.context ~deadline ~owner:state.owner key)) in
      (match retained with
      |Error Unknown->lane.sealed<-true;Hashtbl.add t.lanes digest lane
      |_->());
      let* _=retained in
      (* Concrete importer allocation follows durable bounded key admission. *)
      Hashtbl.add t.lanes digest lane;
      let published=ref false in
      W.protect_cleanup ~finally:(fun()->if not !published then
        (lane.sealed<-true;close_importer lane))(fun()->
      let opened=t.new_client ~deadline in
      (match opened with Ok client->lane.client<-Some client|Error _->lane.sealed<-true);
      match opened with Error _->Error Unknown|Ok _->
        if admissible t deadline then(published:=true;Ok lane) else Error Unknown))
  let valid_lane t (lane:lane)=lane.parent==t.identity && not lane.closed && not lane.sealed
  let fresh t ~deadline ~operation (lane:lane) ~token ~binding ?expected_token_identity () =
    let* client=match lane.client with Some client->Ok client|None->Error Refused in
    let* observed=Result.map_error client_error(Client.observe client ~deadline ~operation
      ~registration:lane.registration ~token ~binding_digest:binding ?expected_token_identity ()) in
    let expected=match lane.purpose with Launch->["runner:create"]|Pty->["pty:read";"pty:write"]
      |Publish->["runner:publish"] in
    if String.split_on_char ' '(Client.facts observed).scopes=expected then Ok observed else Error Refused
  let check_job ?(on_observation=(fun()->())) t job ~deadline (authority:authority) =
    let lane=authority.lane in
    if not(valid_lane t lane) || (match lane.attempt with Some attempt->attempt!=authority.attempt|None->true)
    then Error Refused else
    let* owner=owner_gate t job ~deadline in
    let* witness=delivery t job ~deadline ~prepared:None in
    let* checkpoint=Result.map_error checkpoint_error(Checkpoint.read_lane ?witness t.checkpoint ~deadline ~owner
      ~key:(Ledger.key_digest lane.key)) in
    let checkpoint=Checkpoint.lane_facts checkpoint in
    on_observation();
    let* observation=fresh t ~deadline ~operation:Runner_online_wire.Check lane ~token:authority.token
      ~binding:authority.binding ~expected_token_identity:(Client.facts authority.facts.observation).token_identity () in
    let* checked=t.submit job ~deadline(fun state->Result.map_error ledger_error
      (Ledger.check_context_lane state.context ~deadline ~owner:state.owner authority.attempt
        ~checkpoint:Ledger.{floor=checkpoint.floor;digest=checkpoint.digest})) in
    let* ()=checked in
    if admissible t deadline then Ok{facts={authority.facts with observation};purpose=lane.purpose} else Error Deadline
  let seal_lane t (lane:lane) result =
    (match result with Error Unknown->lane.sealed<-true;close_importer lane|_->());
    if t.closed then lane.sealed<-true;result
  let activate t ~deadline (lane:lane) ~token =
    if not(admissible t deadline && valid_lane t lane) then Error Refused else
    let mutated=ref false in
    let binding=Runner_online_wire.binding_digest ~issuer:t.issuer ~audience:t.audience ~runner:t.runner
      ~registration:lane.registration ~resource:lane.resource ~incarnation:lane.incarnation ~token in
    let completed=ref false in
    W.protect_cleanup ~finally:(fun()->if !mutated && not !completed then(lane.sealed<-true;close_importer lane))(fun()->
    let result=t.with_job ~deadline(fun job->
      let* owner=owner_gate t job ~deadline in
      let* observed=fresh t ~deadline ~operation:Runner_online_wire.Activate lane ~token ~binding () in
      let* principal=identity observed in
      let* witness=delivery t job ~deadline ~prepared:None in
      let* predecessor=Result.map_error checkpoint_error(Checkpoint.read_lane ?witness t.checkpoint ~deadline ~owner
        ~key:(Ledger.key_digest lane.key)) in
      let expected=Checkpoint.lane_facts predecessor in
      let* prepared=t.submit job ~deadline(fun state->
        let* attempt_id=Result.map_error ledger_error(Ledger.fresh_id()) in
        mutated:=true;
        let* attempt=Result.map_error ledger_error(Ledger.prepare_context_lane state.context ~deadline
          ~owner:state.owner lane.key ~expected:Ledger.{floor=expected.floor;digest=expected.digest}
          ~attempt_id ~subject:principal.subject ~scopes:(String.concat " " principal.scopes)
          ~jti_hash:principal.jti_hash ~sid_hash:principal.sid_hash) in
        lane.attempt<-Some attempt;Ok attempt) in
      let* attempt=prepared in
      let* witness=delivery t job ~deadline ~prepared:None in
      let* advanced=Result.map_error(fun _->Unknown)
        (Checkpoint.advance_lane ?witness t.checkpoint ~deadline ~expected:predecessor
          ~digest:(Ledger.attempt_facts attempt).digest) in
      let snapshot=Checkpoint.lane_facts advanced in
      let* activated=t.submit job ~deadline(fun state->Result.map_error ledger_error
        (Ledger.activate_context_lane state.context ~deadline ~owner:state.owner attempt
          ~checkpoint:Ledger.{floor=snapshot.floor;digest=snapshot.digest})) in
      let* ()=activated in
      let authority={parent=t.identity;lane;attempt;token;binding;
        facts={observation=observed;resource=lane.resource;incarnation=lane.incarnation;epoch=snapshot.floor}} in
      let* checked=check_job t job ~deadline authority in Ok{authority with facts=checked.facts}) in
    match result with Ok _->completed:=true;result|Error _ when !mutated->Error Unknown|_->result)
    |>seal_lane t lane
  let check t ~deadline (authority:authority)=
    if authority.parent!=t.identity || not(admissible t deadline) then Error Refused else
    let entered=ref false and returned=ref false in
    W.protect_cleanup ~finally:(fun()->if !entered && not !returned then
      (authority.lane.sealed<-true;close_importer authority.lane))(fun()->
      let result=t.with_job ~deadline(fun job->
        check_job ~on_observation:(fun()->entered:=true) t job ~deadline authority) in
      let result=match result with Error Deadline when !entered->Error Unknown|_->result in
      returned:=(match result with Error Unknown->false|_->true);
      seal_lane t authority.lane result)
  let facts (authority:authority)=authority.facts
  let checked_facts (checked:checked)=checked.facts
  let checked_purpose (checked:checked)=checked.purpose
  let close_lane t ~deadline (lane:lane)=
    if not(admissible t deadline && valid_lane t lane) then Error Refused else
    W.protect_cleanup ~finally:(fun()->lane.closed<-true;close_importer lane)(fun()->
    let result=t.with_job ~deadline(fun job->
      let* _=owner_gate t job ~deadline in
      let* result=t.submit job ~deadline(fun state->match lane.attempt with
        |None->Ok()|Some attempt->Result.map_error ledger_error
          (Ledger.terminalize_context_lane state.context ~deadline ~owner:state.owner attempt)) in result) in
    seal_lane t lane result)
  let close t ~deadline =
    if t.domain<>Domain.self() then Error Refused else
    let shutdown=ref None in
    let result=W.protect_cleanup ~finally:(fun()->seal_all t;shutdown:=Some(t.shutdown ~deadline))(fun()->
      if t.closed then Error Refused else t.with_job ~deadline(fun job->takeover t job ~deadline)) in
    match result,!shutdown with
    |Error Unknown,_->Error Unknown|_,Some(Error error)->Error error|_,Some(Ok())->result|_,None->Error Unavailable
end
