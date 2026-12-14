module Public_issuance = Seuil_id_store.Runner_issuance
module I = struct
  include Runner_activation_ledger
  let subject (principal:verified_principal)=principal.claims.sub
  let client_id (principal:verified_principal)=principal.claims.client_id
  let audience (principal:verified_principal)=principal.claims.aud
  let scopes (principal:verified_principal)=principal.claims.scope
  let runner_id (principal:verified_principal)=principal.runner
end
module C = Checkpoint_client
module W = Activation_worker
type error = Refused | Unavailable | Unknown | Busy | Deadline
type verification = {ledger:I.verification_context;
  retained_issuer:Public_issuance.issuer_context option;now:unit->Mtime.t}
type state = { context : verification; mutable attempt : I.activation_attempt option;
  mutable active : bool; mutable resource : string; mutable incarnation : string }
type evidence = { context : unit ref; attempt : I.activation_attempt;
  principal : I.verified_principal; resource : string; incarnation : string }
type t = { checkpoint : C.t; runner : string; identity : unit ref;
  with_job : 'a. deadline:Mtime.t ->
    ((state,error) result W.job -> ('a,error) result) -> ('a,error) result;
  submit : 'a. (state,error) result W.job -> deadline:Mtime.t -> (state -> 'a) -> ('a,error) result;
  shutdown : deadline:Mtime.t -> (unit,error) result }
let worker_error = function W.Busy -> Busy | W.Closed -> Refused | W.Deadline -> Deadline
let issuer_error = function
  | I.Refused | I.Invalid_configuration -> Refused
  | I.Unavailable -> Unavailable | I.Indeterminate -> Unknown
let activation_error = function I.Ordinary error -> issuer_error error | I.Sealed -> Refused
let checkpoint_error = function C.Refused -> Refused | C.Unavailable -> Unavailable | C.Unknown -> Unknown
let bind result next = match result with Ok value -> next value | Error error -> Error error
let equal_digest a b = String.length a=32 && String.length b=32 &&
  Digestif.SHA256.equal (Digestif.SHA256.of_raw_string a) (Digestif.SHA256.of_raw_string b)
let verify_live context ~deadline ~registration_id ~runner_id ~token =
  I.verify_live_before context.ledger ~now:context.now ~deadline ~registration_id ~runner_id ~token
let prepare_activation context ~deadline principal ~resource ~incarnation ~checkpoint_floor ~checkpoint_digest =
  I.bind_activation_deadline context.ledger ~now:context.now ~deadline;
  I.prepare_activation_context context.ledger principal ~resource ~incarnation ~checkpoint_floor ~checkpoint_digest
let activate_prepared context ~deadline attempt ~checkpoint_floor ~checkpoint_digest =
  I.bind_activation_deadline context.ledger ~now:context.now ~deadline;
  I.activate_prepared_context context.ledger attempt ~checkpoint_floor ~checkpoint_digest
let check_activation context ~deadline attempt =
  I.bind_activation_deadline context.ledger ~now:context.now ~deadline;
  I.check_activation_context context.ledger attempt
let close_activation context ~deadline attempt =
  I.bind_activation_deadline context.ledger ~now:context.now ~deadline;
  I.close_activation_context context.ledger attempt
let configure_context ~sw net ~mono_clock ~deadline ~issuer ~audience ~runner_id
    ~initialize ~socket ~checkpoint_uid ~service_uid ~channel_gid =
  if not (Checkpoint_wire.valid_identity {issuer;audience;runner_id}) then Error Refused else
    match W.configure ~sw ~mono_clock ~deadline
      ~initialize:(fun () -> match initialize () with
        | Error error -> Error(issuer_error error)
        | Ok context ->
          (match I.take_custody context.ledger ~runner_id ~now:context.now ~deadline with
           | Error error->Error(issuer_error error)
           | Ok()->Ok{context;attempt=None;active=false;resource="";incarnation=""}))
      ~dispose:(Result.iter(fun (state:state) -> state.attempt <- None)) with
    | Error W.Deadline -> Error Unknown
    | Error error -> Error (worker_error error)
    | Ok worker ->
      let adopted=ref false in
      W.protect_cleanup ~finally:(fun () -> if not !adopted then
        ignore (W.close worker ~mono_clock ~deadline)) (fun () ->
      bind (match W.with_job worker ~mono_clock ~deadline(fun job->
        W.submit job ~mono_clock ~deadline (Result.map(fun _->()))) with
        |Ok(Ok result)->result|Ok(Error W.Deadline)|Error W.Deadline->Error Unknown
        |Ok(Error error)|Error error->Error(worker_error error)) (fun () ->
      let configured = W.with_job worker ~mono_clock ~deadline (fun _ ->
        C.configure net ~mono_clock ~deadline ~socket ~checkpoint_uid ~service_uid ~channel_gid
          ~issuer ~audience ~runner_id) in
      let failure error = Error error in
      (match configured with
       | Error error -> failure (worker_error error)
       | Ok (Error error) -> failure (checkpoint_error error)
       | Ok (Ok checkpoint) ->
         let with_job ~deadline operation = match W.with_job worker ~mono_clock ~deadline operation with
           | Ok result -> result | Error error -> Error (worker_error error) in
         let submit job ~deadline operation = Result.map_error worker_error
           (W.submit job ~mono_clock ~deadline(fun initialized->operation(Result.get_ok initialized))) in
         let shutdown ~deadline = Result.map_error worker_error (W.close worker ~mono_clock ~deadline) in
         adopted:=true;
         Ok {checkpoint;runner=runner_id;identity=ref ();
           with_job;submit;shutdown})))
let configure ~sw net ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
    ~registry ~signing_key ~trusted_keys ~socket ~checkpoint_uid ~service_uid ~channel_gid =
  configure_context ~sw net ~mono_clock ~deadline ~issuer ~audience ~runner_id
    ~initialize:(fun () -> match Public_issuance.configure_before
      ~now:(fun () -> Eio.Time.Mono.now mono_clock) ~deadline
      ~database ~issuer ~audience ~registry ~signing_key ~trusted_keys with
      | Error _->Error I.Refused
      | Ok retained_issuer->Result.map(fun ledger->{ledger;retained_issuer=Some retained_issuer;
          now=(fun()->Eio.Time.Mono.now mono_clock)})
          (I.configure_verifier_before ~now:(fun () -> Eio.Time.Mono.now mono_clock)
            ~deadline ~database ~issuer ~audience ~trusted_keys))
    ~socket ~checkpoint_uid ~service_uid ~channel_gid
let configure_verifier ~sw net ~mono_clock ~deadline ~database ~issuer ~audience ~runner_id
    ~trusted_keys ~socket ~checkpoint_uid ~service_uid ~channel_gid =
  configure_context ~sw net ~mono_clock ~deadline ~issuer ~audience ~runner_id
    ~initialize:(fun () -> Result.map (fun ledger->{ledger;retained_issuer=None;
      now=(fun()->Eio.Time.Mono.now mono_clock)})
      (I.configure_verifier_before ~now:(fun () -> Eio.Time.Mono.now mono_clock)
        ~deadline ~database ~issuer ~audience ~trusted_keys))
    ~socket ~checkpoint_uid ~service_uid ~channel_gid
let check_job t job ~deadline ~expected =
  bind (Result.map_error checkpoint_error (C.read t.checkpoint ~deadline)) (fun observed ->
    let floor,digest=C.facts observed in
    bind (t.submit job ~deadline (fun state -> match state.attempt with
      | None -> Error Refused
      | Some attempt when (match expected with Some old -> old != attempt | None -> false) -> Error Refused
      | Some attempt ->
        Result.map_error activation_error (check_activation state.context ~deadline attempt)
        |> fun result -> bind result (fun principal ->
          if floor=I.activation_epoch attempt && equal_digest digest (I.activation_digest attempt)
          then Ok {context=t.identity;attempt;principal;resource=state.resource;incarnation=state.incarnation}
          else Error Refused)))
      (fun checked -> checked))
let check t ~deadline = t.with_job ~deadline (fun job ->
  Result.map (fun _ -> ()) (check_job t job ~deadline ~expected:None))
let check_evidence t ~deadline evidence =
  if evidence.context != t.identity then Error Refused else
  t.with_job ~deadline (fun job -> check_job t job ~deadline ~expected:(Some evidence.attempt))
let activate_evidence t ~deadline ~registration_id ~runner_id ~token ~resource ~incarnation =
  if runner_id<>t.runner then Error Refused else
  t.with_job ~deadline (fun job ->
    bind (t.submit job ~deadline (fun state ->
      Result.map_error issuer_error (verify_live state.context ~deadline ~registration_id ~runner_id ~token)
      |> Result.map (fun _ -> ()))) (fun verified ->
    bind verified (fun _ ->
    bind (Result.map_error checkpoint_error (C.read t.checkpoint ~deadline)) (fun observed ->
    let checkpoint_floor,checkpoint_digest=C.facts observed in
    bind (t.submit job ~deadline (fun state ->
      bind (Result.map_error issuer_error (verify_live state.context ~deadline ~registration_id ~runner_id ~token)) (fun principal ->
        bind (Result.map_error activation_error (prepare_activation state.context ~deadline principal ~resource ~incarnation
          ~checkpoint_floor ~checkpoint_digest)) (fun attempt ->
          state.attempt <- Some attempt;
          state.active <- false;
          state.resource <- resource;
          state.incarnation <- incarnation;
          Ok (I.activation_epoch attempt,I.activation_digest attempt))))) (fun prepared ->
    bind prepared (fun (epoch,digest) ->
    match C.advance t.checkpoint ~deadline ~expected:observed ~digest with
    | Error _ -> Error Unknown
    | Ok advanced ->
      let floor,actual_digest=C.facts advanced in
      if floor<>epoch || not (equal_digest actual_digest digest) then Error Unknown else
      bind (t.submit job ~deadline (fun state -> match state.attempt with
        | None -> Error Unknown
        | Some attempt -> Result.map_error activation_error
          (activate_prepared state.context ~deadline attempt ~checkpoint_floor:floor ~checkpoint_digest:actual_digest)
          |> Result.map (fun () -> state.active <- true)))
        (fun activated -> bind activated (fun () -> check_job t job ~deadline ~expected:None))))))))
let activate t ~deadline ~registration_id ~runner_id ~token ~resource ~incarnation =
  Result.map (fun _ -> ())
    (activate_evidence t ~deadline ~registration_id ~runner_id ~token ~resource ~incarnation)
let subject evidence = I.subject evidence.principal
let client_id evidence = I.client_id evidence.principal
let audience evidence = I.audience evidence.principal
let scopes evidence = I.scopes evidence.principal
let runner_id evidence = I.runner_id evidence.principal
let resource evidence = evidence.resource
let incarnation evidence = evidence.incarnation
let epoch evidence = I.activation_epoch evidence.attempt
let close t ~deadline =
  let shutdown=ref (Error Unavailable) in
  let outcome=W.protect_cleanup ~finally:(fun () -> shutdown:=t.shutdown ~deadline) (fun () ->
    t.with_job ~deadline (fun job ->
    bind (t.submit job ~deadline (fun state -> match state.attempt with
      | None -> Ok ()
      | Some _ when not state.active -> Error Refused
      | Some attempt -> Result.map_error activation_error (close_activation state.context ~deadline attempt)))
      (fun result -> result))) in
  match outcome with Error error -> Error error | Ok () -> !shutdown
