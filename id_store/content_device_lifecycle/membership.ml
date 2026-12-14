module L = Seuil_content_device.Lifecycle
module Core = Core

type t = Core.t
type add
type revoke
type recover
type compact_request = Compact_request of Core.maintenance
type cleanup_request = Cleanup_request of Core.maintenance

type runner_facts = { runner : string; resource : string; incarnation : string }

type error =
  | Invalid_input
  | Conflict
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate

module type RUNNER_AUTHORITY = sig
  type t
  val check_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (runner_facts, error) result
end

module type OWNER_AUTHORITY = sig
  type add_confirmation
  type revoke_confirmation
  type recover_confirmation
  type abort_confirmation
  type observation
  type compact_confirmation
  type cleanup_confirmation
  type approval
  val authorize_add_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> add_confirmation -> (string * approval, error) result
  val authorize_revoke_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> revoke_confirmation -> (string * approval, error) result
  val authorize_recover_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> recover_confirmation -> (string * approval, error) result
  val authorize_abort_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> abort_confirmation -> (string * approval, error) result
  val authorize_observation_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> observation -> (string * approval, error) result
  val authorize_compact_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> compact_confirmation -> (string * approval, error) result
  val authorize_cleanup_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> cleanup_confirmation -> (string * approval, error) result
  val consume_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> approval -> (string, error) result
  val approval_matches : approval -> L.intent -> bool
  val approval_matches_compact : approval -> compact_request -> bool
  val approval_matches_cleanup : approval -> cleanup_request -> bool
end

let map_core = function
  | Core.Invalid_input -> Invalid_input
  | Conflict -> Conflict
  | Refused -> Refused
  | Deadline -> Deadline
  | Unavailable -> Unavailable
  | Indeterminate -> Indeterminate

let to_core = function
  | Invalid_input -> Core.Invalid_input
  | Conflict -> Core.Conflict
  | Refused -> Core.Refused
  | Deadline -> Core.Deadline
  | Unavailable -> Core.Unavailable
  | Indeterminate -> Core.Indeterminate

let ( let* ) = Result.bind

module Runner_online = struct
  module R = Seuil_id_http.Runner_online_authority
  type authority = { context : R.Lanes.t; authority : R.Lanes.authority }
  type t = authority

  let authority ~context authority = { context; authority }

  let check_before ~now ~deadline retained =
    if Mtime.compare (now ()) deadline >= 0 then Error Deadline
    else
      match R.Lanes.check retained.context ~deadline retained.authority with
      | Error R.Deadline -> Error Deadline
      | Error R.Refused -> Error Refused
      | Error R.Unknown -> Error Indeterminate
      | Error (R.Busy | R.Unavailable) -> Error Unavailable
      | Ok checked ->
          if Mtime.compare (now ()) deadline >= 0 then Error Deadline
          else
            let facts = R.Lanes.checked_facts checked in
            Ok { runner = R.runner_id facts; resource = R.resource facts;
                 incarnation = R.incarnation facts }
end

type passkey_request_options = {
  challenge : string; rp_id : string; allow_credential_id : string;
  timeout_ms : int; user_verification : [ `Required ];
}
type passkey_response = { credential_id : string; assertion : Seuil.assertion }

module type PINNED_OWNER_CREDENTIAL = sig
  type t
  type error
  type advance = Advanced | Stale_or_inactive | Indeterminate
  val lookup_pinned_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    (string * string * Seuil.stored_credential, error) result
  val advance_sign_count_before : now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    credential_id:string -> previous:int -> next:int -> (advance,error) result
end

module Passkey (Credentials : PINNED_OWNER_CREDENTIAL) = struct
  type ceremony = { subject:string; credential_id:string;
    credential:Seuil.stored_credential; challenge:string;
    digest:Seuil.token_digest; relying_party:Seuil.relying_party;
    intent_digest:string; now:unit->Mtime.t; deadline:Mtime.t;
    origin:Domain.id; mutable live:bool; mutable consumed:bool }
  type confirmation = { subject:string; intent_digest:string; used:bool Atomic.t }
  type add_ceremony = Add_ceremony of ceremony
  type revoke_ceremony = Revoke_ceremony of ceremony
  type recover_ceremony = Recover_ceremony of ceremony
  type abort_ceremony = Abort_ceremony of ceremony
  type observation_ceremony = Observation_ceremony of ceremony
  type compact_ceremony = Compact_ceremony of ceremony
  type cleanup_ceremony = Cleanup_ceremony of ceremony
  type add_confirmation = Add_confirmation of confirmation
  type revoke_confirmation = Revoke_confirmation of confirmation
  type recover_confirmation = Recover_confirmation of confirmation
  type abort_confirmation = Abort_confirmation of confirmation
  type observation = Observation of confirmation
  type compact_confirmation = Compact_confirmation of confirmation
  type cleanup_confirmation = Cleanup_confirmation of confirmation

  let retained_deadline a b = if Mtime.compare b a < 0 then b else a
  let seconds t = Int64.to_float (Mtime.to_uint64_ns t) /. 1_000_000_000.
  let lookup ~now ~deadline credentials =
    match Credentials.lookup_pinned_before ~now ~deadline credentials with
    | Ok value -> Ok value | Error _ -> Error Unavailable
  let begin_ expected wrap ~now ~deadline credentials ~relying_party intent =
    if Mtime.compare (now ()) deadline >= 0 || L.operation intent <> expected
    then Error Invalid_input
    else
      let* subject, credential_id, credential = lookup ~now ~deadline credentials in
      if subject <> L.owner_subject intent then Error Refused else
      let relying_party = { relying_party with Seuil.require_user_verification=true } in
      let challenge = try Ok (Mirage_crypto_rng.generate 32) with _ -> Error Unavailable in
      let* challenge = challenge in
      let span = Mtime.span (now ()) deadline in
      let ms = Int64.div (Mtime.Span.to_uint64_ns span) 1_000_000L in
      if ms <= 0L then Error Deadline else
      let timeout_ms = if ms > Int64.of_int max_int then max_int else Int64.to_int ms in
      let ceremony = { subject; credential_id; credential; challenge;
        digest=Seuil.hash_token challenge; relying_party;
        intent_digest=L.intent_digest intent; now; deadline; origin=Domain.self ();
        live=true; consumed=false } in
      Ok ({ challenge; rp_id=relying_party.rp_id; allow_credential_id=credential_id;
            timeout_ms; user_verification=`Required }, wrap ceremony)
  let begin_add_before = begin_ L.Add (fun x -> Add_ceremony x)
  let begin_revoke_before = begin_ L.Revoke (fun x -> Revoke_ceremony x)
  let begin_recover_before = begin_ L.Recover (fun x -> Recover_ceremony x)
  let begin_abort_before ~now ~deadline credentials ~relying_party intent =
    begin_ (L.operation intent) (fun x -> Abort_ceremony x) ~now ~deadline credentials ~relying_party intent
  let begin_observation_before ~now ~deadline credentials ~relying_party intent =
    begin_ (L.operation intent) (fun x -> Observation_ceremony x) ~now ~deadline credentials ~relying_party intent

  let begin_maintenance wrap ~binding ~now ~deadline credentials ~relying_party =
    let* subject, credential_id, credential = lookup ~now ~deadline credentials in
    if Mtime.compare (now ()) deadline >= 0 then Error Deadline else
    let relying_party = { relying_party with Seuil.require_user_verification=true } in
    let* challenge = try Ok (Mirage_crypto_rng.generate 32) with _ -> Error Unavailable in
    let span = Mtime.span (now ()) deadline in
    let ms = Int64.div (Mtime.Span.to_uint64_ns span) 1_000_000L in
    if ms <= 0L then Error Deadline else
    let timeout_ms = if ms > Int64.of_int max_int then max_int else Int64.to_int ms in
    let ceremony = { subject; credential_id; credential; challenge;
      digest=Seuil.hash_token challenge; relying_party; intent_digest=binding;
      now; deadline; origin=Domain.self (); live=true; consumed=false } in
    Ok ({ challenge; rp_id=relying_party.rp_id; allow_credential_id=credential_id;
          timeout_ms; user_verification=`Required }, wrap ceremony)

  let begin_compact_before ~now ~deadline credentials ~relying_party
      (Compact_request request) =
    begin_maintenance (fun x -> Compact_ceremony x)
      ~binding:(Core.maintenance_binding "compact-audit" request)
      ~now ~deadline credentials ~relying_party

  let begin_cleanup_before ~now ~deadline credentials ~relying_party
      (Cleanup_request request) =
    begin_maintenance (fun x -> Cleanup_ceremony x)
      ~binding:(Core.maintenance_binding "cleanup-status" request)
      ~now ~deadline credentials ~relying_party

  let finish_ unwrap wrap ~deadline credentials wrapped (response : passkey_response) =
    let ceremony = unwrap wrapped in
    let was_live = ceremony.live in ceremony.live <- false;
    let deadline = retained_deadline ceremony.deadline deadline in
    if not was_live || ceremony.origin <> Domain.self () || Mtime.compare (ceremony.now ()) deadline >= 0
    then Error Refused else
    let* subject, current_id, current = lookup ~now:ceremony.now ~deadline credentials in
    if subject<>ceremony.subject || current_id<>ceremony.credential_id ||
       response.credential_id<>ceremony.credential_id ||
       current.public_key<>ceremony.credential.public_key ||
       current.sign_count<>ceremony.credential.sign_count then Error Refused else
    let module Challenge = struct
      type binding = Seuil.relying_party
      type challenge_ref = unit
      let find digest = if Seuil.token_matches digest ceremony.digest then
          Some ((),ceremony.relying_party,ceremony.digest) else None
      let expiry () = Some (seconds deadline)
      let consume_challenge () = if ceremony.consumed then Seuil.Not_consumed
        else (ceremony.consumed<-true; Seuil.Consumed)
    end in
    let* accepted = Seuil.assertion_ceremony_read (module Challenge)
        ceremony.relying_party ceremony.credential response.assertion
        (seconds (ceremony.now ())) |> Result.map_error (fun _ -> Refused) in
    match Credentials.advance_sign_count_before ~now:ceremony.now ~deadline credentials
            ~credential_id:ceremony.credential_id ~previous:ceremony.credential.sign_count
            ~next:accepted.new_sign_count with
    | Ok Credentials.Advanced -> wrap {subject=ceremony.subject;
        intent_digest=ceremony.intent_digest;used=Atomic.make false} |> Result.ok
    | Ok Credentials.Stale_or_inactive -> Error Refused
    | Ok Credentials.Indeterminate | Error _ -> Error Indeterminate
  let finish_add_before = finish_ (fun (Add_ceremony x)->x) (fun x->Add_confirmation x)
  let finish_revoke_before = finish_ (fun (Revoke_ceremony x)->x) (fun x->Revoke_confirmation x)
  let finish_recover_before = finish_ (fun (Recover_ceremony x)->x) (fun x->Recover_confirmation x)
  let finish_abort_before = finish_ (fun (Abort_ceremony x)->x) (fun x->Abort_confirmation x)
  let finish_observation_before = finish_ (fun (Observation_ceremony x)->x) (fun x->Observation x)
  let finish_compact_before = finish_ (fun (Compact_ceremony x)->x) (fun x->Compact_confirmation x)
  let finish_cleanup_before = finish_ (fun (Cleanup_ceremony x)->x) (fun x->Cleanup_confirmation x)

  module Authority = struct
    type nonrec add_confirmation=add_confirmation
    type nonrec revoke_confirmation=revoke_confirmation
    type nonrec recover_confirmation=recover_confirmation
    type nonrec abort_confirmation=abort_confirmation
    type nonrec observation=observation
    type nonrec compact_confirmation=compact_confirmation
    type nonrec cleanup_confirmation=cleanup_confirmation
    type approval=confirmation
    let authorize c = if Atomic.get c.used then Error Refused else Ok(c.subject,c)
    let authorize_add_before ~now:_ ~deadline:_ (Add_confirmation c)=authorize c
    let authorize_revoke_before ~now:_ ~deadline:_ (Revoke_confirmation c)=authorize c
    let authorize_recover_before ~now:_ ~deadline:_ (Recover_confirmation c)=authorize c
    let authorize_abort_before ~now:_ ~deadline:_ (Abort_confirmation c)=authorize c
    let authorize_observation_before ~now:_ ~deadline:_ (Observation c)=authorize c
    let authorize_compact_before ~now:_ ~deadline:_ (Compact_confirmation c)=authorize c
    let authorize_cleanup_before ~now:_ ~deadline:_ (Cleanup_confirmation c)=authorize c
    let consume_before ~now ~deadline c =
      if Mtime.compare (now ()) deadline >= 0 then Error Deadline
      else if Atomic.compare_and_set c.used false true then Ok c.subject else Error Refused
    let approval_matches c intent = String.equal c.intent_digest (L.intent_digest intent)
    let approval_matches_compact c (Compact_request request) =
      String.equal c.intent_digest (Core.maintenance_binding "compact-audit" request)
    let approval_matches_cleanup c (Cleanup_request request) =
      String.equal c.intent_digest (Core.maintenance_binding "cleanup-status" request)
  end
end

module Make (Runner : RUNNER_AUTHORITY) (Owner : OWNER_AUTHORITY) = struct
  type 'operation prepared = {
    core : Core.prepared;
    intent : L.intent;
    owner_subject : string;
  }

  let configure_before ~now ~deadline ~path =
    Result.map_error map_core (Core.configure_before ~now ~deadline ~path)

  let compact_request_before ~now ~deadline context =
    Result.map (fun request -> Compact_request request)
      (Result.map_error map_core
         (Core.compact_request_before ~now ~deadline context))

  let cleanup_request_before ~now ~deadline context =
    Result.map (fun request -> Cleanup_request request)
      (Result.map_error map_core
         (Core.cleanup_request_before ~now ~deadline context))

  let exact_runner intent facts =
    facts.runner = L.runner intent && facts.resource = L.resource intent
    && facts.incarnation = L.incarnation intent

  let prepare operation authorize ~now ~deadline context ~runner ~owner intent =
    if L.operation intent <> operation then Error Invalid_input
    else
      let* facts = Runner.check_before ~now ~deadline runner in
      let* () = if exact_runner intent facts then Ok () else Error Refused in
      let* subject, approval = authorize ~now ~deadline owner in
      let* () = if subject = L.owner_subject intent then Ok () else Error Refused in
      let* () = if Owner.approval_matches approval intent then Ok () else Error Refused in
      let* consumed = Owner.consume_before ~now ~deadline approval in
      let* () = if consumed = subject then Ok () else Error Refused in
      let* core =
        Result.map_error map_core (Core.prepare_before ~now ~deadline context intent)
      in
      Ok { core; intent; owner_subject = subject }

  let prepare_add_before = prepare L.Add Owner.authorize_add_before
  let prepare_revoke_before = prepare L.Revoke Owner.authorize_revoke_before
  let prepare_recover_before = prepare L.Recover Owner.authorize_recover_before

  let resume operation ~now ~deadline context ~runner intent offer =
    if L.operation intent <> operation then Error Invalid_input
    else
      let* facts = Runner.check_before ~now ~deadline runner in
      let* () = if exact_runner intent facts then Ok () else Error Refused in
      let* core =
        Result.map_error map_core
          (Core.resume_before ~now ~deadline context intent offer)
      in
      Ok { core; intent; owner_subject = L.owner_subject intent }

  let resume_add_before = resume L.Add
  let resume_revoke_before = resume L.Revoke
  let resume_recover_before = resume L.Recover

  let check_runner ~now ~deadline runner prepared =
    let* facts = Runner.check_before ~now ~deadline runner in
    if exact_runner prepared.intent facts then Ok () else Error Refused

  let claim_delivery_before ~now ~deadline context ~runner prepared offer =
    let* () = check_runner ~now ~deadline runner prepared in
    Result.map_error map_core
      (Core.claim_delivery_before ~now ~deadline context prepared.core offer)

  let terminal_retry ~now ~deadline context prepared =
    Result.map_error map_core
      (Core.status_before ~now ~deadline context prepared.intent)

  let commit perform ~now ~deadline context ~runner prepared =
    let* () = check_runner ~now ~deadline runner prepared in
    let* existing = terminal_retry ~now ~deadline context prepared in
    match existing with
    | (L.Committed _ | L.Aborted _ | L.Revoked _) as terminal -> Ok terminal
    | L.Missing | L.Expired _ -> Error Refused
    | L.Pending _ ->
        perform (fun () ->
            Result.map_error to_core
              (check_runner ~now ~deadline runner prepared))

  let commit_add_before ~now ~deadline context ~runner prepared ~public_key =
    commit
      (fun authorize -> Result.map_error map_core
          (Core.commit_add_before ~now ~deadline context prepared.core
             ~authorize ~public_key))
      ~now ~deadline context ~runner prepared

  let commit_revoke_before ~now ~deadline context ~runner prepared =
    commit
      (fun authorize -> Result.map_error map_core
          (Core.commit_revoke_before ~now ~deadline context prepared.core
             ~authorize))
      ~now ~deadline context ~runner prepared

  let commit_recover_before ~now ~deadline context ~runner prepared ~public_key =
    commit
      (fun authorize -> Result.map_error map_core
          (Core.commit_recover_before ~now ~deadline context prepared.core
             ~authorize ~public_key))
      ~now ~deadline context ~runner prepared

  let abort_before ~now ~deadline context ~runner ~owner prepared =
    let* () = check_runner ~now ~deadline runner prepared in
    let* subject, approval = Owner.authorize_abort_before ~now ~deadline owner in
    let* () = if subject = prepared.owner_subject then Ok () else Error Refused in
    let* () = if Owner.approval_matches approval prepared.intent then Ok () else Error Refused in
    let* consumed = Owner.consume_before ~now ~deadline approval in
    let* () = if consumed = prepared.owner_subject then Ok () else Error Refused in
    let authorize () =
      Result.map_error to_core (check_runner ~now ~deadline runner prepared)
    in
    Result.map_error map_core
      (Core.abort_before ~now ~deadline context prepared.core ~authorize)

  let status_before ~now ~deadline context ~runner ~owner intent =
    let* facts = Runner.check_before ~now ~deadline runner in
    let* () = if exact_runner intent facts then Ok () else Error Refused in
    let* subject, approval = Owner.authorize_observation_before ~now ~deadline owner in
    let* () = if subject = L.owner_subject intent then Ok () else Error Refused in
    let* () = if Owner.approval_matches approval intent then Ok () else Error Refused in
    let* consumed = Owner.consume_before ~now ~deadline approval in
    let* () = if consumed = subject then Ok () else Error Refused in
    Result.map_error map_core (Core.status_before ~now ~deadline context intent)

  let compact_audit_before ~now ~deadline context ~runner ~owner
      ((Compact_request request) as maintenance) =
    let* facts = Runner.check_before ~now ~deadline runner in
    let* subject, approval = Owner.authorize_compact_before ~now ~deadline owner in
    let* () = if Owner.approval_matches_compact approval maintenance then Ok () else Error Refused in
    let* consumed = Owner.consume_before ~now ~deadline approval in
    let* () = if consumed = subject then Ok () else Error Refused in
    Result.map_error map_core
      (Core.compact_audit_before ~now ~deadline context ~request ~runner:facts.runner
         ~resource:facts.resource ~incarnation:facts.incarnation
         ~owner_subject:subject)

  let cleanup_status_before ~now ~deadline context ~runner ~owner
      ((Cleanup_request request) as maintenance) =
    let* facts = Runner.check_before ~now ~deadline runner in
    let* subject, approval = Owner.authorize_cleanup_before ~now ~deadline owner in
    let* () = if Owner.approval_matches_cleanup approval maintenance then Ok () else Error Refused in
    let* consumed = Owner.consume_before ~now ~deadline approval in
    let* () = if consumed = subject then Ok () else Error Refused in
    Result.map_error map_core
      (Core.cleanup_status_before ~now ~deadline context ~request ~runner:facts.runner
         ~resource:facts.resource ~incarnation:facts.incarnation
         ~owner_subject:subject)
end
