module R = Seuil_id_http.Runner_online_authority
module O = Seuil_content_device_online.Runner_authority
module S = Core

type t = S.t
type intent = S.intent

type prepared = {
  store : S.prepared;
  online : O.t;
  context : R.Lanes.t;
  authority : R.Lanes.authority;
  original_now : unit -> Mtime.t;
  original_deadline : Mtime.t;
}

type confirmation = S.confirmation
type ceremony = S.ceremony
type membership = S.membership
type scope = Seuil_content_device.Grant.scope = Read | Input | Restore

type state =
  | Missing
  | Pending of int64
  | Active of membership
  | Expired of int64
  | Revoked of int64

type error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
  | Conflict

type passkey_request_options = {
  challenge : string;
  rp_id : string;
  allow_credential_id : string;
  timeout_ms : int;
  user_verification : [ `Required ];
}

type passkey_response = { credential_id : string; assertion : Seuil.assertion }

module type PINNED_OWNER_CREDENTIAL = sig
  type t
  type error
  type advance = Advanced | Stale_or_inactive | Indeterminate

  val lookup_pinned_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (string * Seuil.stored_credential, error) result

  val advance_sign_count_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    credential_id:string ->
    previous:int ->
    next:int ->
    (advance, error) result
end

let ( let* ) = Result.bind

let budget ~now ~deadline =
  if Mtime.compare (now ()) deadline >= 0 then Error Deadline else Ok ()

type scalar = Integer | Text | Blob

type predicate =
  | Equal_integer of string * int64
  | Integer_between of string * int64 * int64
  | Length_between of string * int * int
  | Length_equal of string * int
  | Integer_kind of string
  | Greater_than of string * string
  | Difference_at_most of string * string * int64
  | Integer_one_of of string * int64 list
  | Text_one_of of string * string list
  | And of predicate list

type reference = { table : string; column : string }

type column = {
  name : string;
  scalar : scalar;
  primary_key : bool;
  unique : bool;
  nullable : bool;
  default_integer : int64 option;
  reference : reference option;
  checks : predicate list;
}

type table = { name : string; columns : column list }
type value = Integer_value of int64
type initial_row = { table : string; values : value list }

module type PROVISION_STORAGE = sig
  type transaction

  val with_empty_private_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    path:string ->
    (transaction -> (unit, error) result) ->
    (unit, error) result

  val define_table : transaction -> table -> (unit, error) result
  val insert_initial : transaction -> initial_row -> (unit, error) result
end

module Provision (Storage : PROVISION_STORAGE) = struct
  let column ?(primary_key = false) ?(unique = false) ?(nullable = false)
      ?default_integer ?reference ?(checks = []) name scalar =
    {
      name;
      scalar;
      primary_key;
      unique;
      nullable;
      default_integer;
      reference;
      checks;
    }

  let tables =
    [
      {
        name = "content_grant_version";
        columns =
          [ column ~checks:[ Equal_integer ("version", 2L) ] "version" Integer ];
      };
      {
        name = "content_grant_approvals";
        columns =
          [
            column ~primary_key:true
              ~checks:[ Length_between ("id", 1, 64) ]
              "id" Text;
            column ~checks:[ Length_between ("subject", 1, 128) ] "subject" Text;
            column ~checks:[ Length_between ("device", 1, 64) ] "device" Text;
            column ~checks:[ Length_between ("runner", 1, 64) ] "runner" Text;
            column
              ~checks:[ Length_between ("resource", 1, 64) ]
              "resource" Text;
            column
              ~checks:[ Length_between ("incarnation", 1, 64) ]
              "incarnation" Text;
            column ~checks:[ Length_between ("suite", 1, 64) ] "suite" Text;
            column ~checks:[ Length_equal ("commitment", 32) ] "commitment" Blob;
            column
              ~checks:[ Length_between ("public_key", 1, 8192) ]
              "public_key" Blob;
            column
              ~checks:[ Integer_between ("scopes", 1L, 7L) ]
              "scopes" Integer;
            column
              ~checks:
                [
                  And
                    [
                      Integer_kind "generation";
                      Integer_between ("generation", 1L, 9_007_199_254_740_991L);
                    ];
                ]
              "generation" Integer;
            column
              ~checks:
                [
                  And
                    [
                      Integer_kind "issued_us";
                      Integer_between ("issued_us", 0L, Int64.max_int);
                    ];
                ]
              "issued_us" Integer;
            column
              ~checks:
                [
                  And
                    [
                      Integer_kind "expires_us";
                      Greater_than ("expires_us", "issued_us");
                      Difference_at_most ("expires_us", "issued_us", 60_000_000L);
                    ];
                ]
              "expires_us" Integer;
            column ~default_integer:0L
              ~checks:[ Integer_one_of ("consumed", [ 0L; 1L ]) ]
              "consumed" Integer;
            column ~default_integer:0L
              ~checks:[ Integer_one_of ("revoked", [ 0L; 1L ]) ]
              "revoked" Integer;
          ];
      };
      {
        name = "content_grants";
        columns =
          [
            column ~primary_key:true
              ~checks:[ Length_between ("id", 1, 64) ]
              "id" Text;
            column ~unique:true
              ~reference:{ table = "content_grant_approvals"; column = "id" }
              "approval" Text;
            column ~default_integer:0L
              ~checks:[ Integer_one_of ("revoked", [ 0L; 1L ]) ]
              "revoked" Integer;
          ];
      };
      {
        name = "content_grant_audit";
        columns =
          [
            column ~primary_key:true ~nullable:true "number" Integer;
            column "approval" Text;
            column
              ~checks:
                [
                  Text_one_of ("action", [ "approved"; "consumed"; "revoked" ]);
                ]
              "action" Text;
            column "actor_uid" Integer;
          ];
      };
      {
        name = "recovery_clock";
        columns =
          [
            column ~primary_key:true ~nullable:true
              ~checks:[ Equal_integer ("id", 1L) ]
              "id" Integer;
            column
              ~checks:
                [
                  And
                    [
                      Integer_kind "high_water_us";
                      Integer_between ("high_water_us", 0L, Int64.max_int);
                    ];
                ]
              "high_water_us" Integer;
          ];
      };
      {
        name = "content_lifecycle_state";
        columns =
          [
            column ~primary_key:true ~checks:[ Equal_integer ("id", 1L) ] "id" Integer;
            column ~checks:[ And [ Integer_kind "generation"; Integer_between ("generation", 0L, Int64.max_int) ] ] "generation" Integer;
            column ~checks:[ And [ Integer_kind "client_version"; Integer_between ("client_version", 0L, Int64.max_int) ] ] "client_version" Integer;
            column ~checks:[ And [ Integer_kind "sender_key_epoch"; Integer_between ("sender_key_epoch", 0L, Int64.max_int) ] ] "sender_key_epoch" Integer;
            column ~checks:[ And [ Integer_kind "recovery_counter"; Integer_between ("recovery_counter", 0L, Int64.max_int) ] ] "recovery_counter" Integer;
          ];
      };
      {
        name = "content_lifecycle_actors";
        columns =
          [ column ~primary_key:true "runner" Text;
            column ~primary_key:true "resource" Text;
            column ~primary_key:true "incarnation" Text;
            column ~primary_key:true "owner_subject" Text ];
      };
      {
        name = "content_lifecycle_intents";
        columns =
          [
            column ~primary_key:true ~checks:[ Length_between ("id", 1, 64) ] "id" Text;
            column ~unique:true "canonical" Blob;
            column ~unique:true ~checks:[ Length_equal ("digest", 32) ] "digest" Blob;
            column ~checks:[ Text_one_of ("operation", [ "add"; "revoke"; "recover" ]) ] "operation" Text;
            column ~checks:[ Length_between ("owner_subject", 1, 128) ] "owner_subject" Text;
            column ~checks:[ Length_between ("runner", 1, 64) ] "runner" Text;
            column ~checks:[ Length_between ("resource", 1, 64) ] "resource" Text;
            column ~checks:[ Length_between ("incarnation", 1, 64) ] "incarnation" Text;
            column ~checks:[ Length_between ("device", 1, 64) ] "device" Text;
            column ~checks:[ Length_equal ("key_digest", 32) ] "key_digest" Blob;
            column "predecessor_generation" Integer;
            column "predecessor_version" Integer;
            column "predecessor_epoch" Integer;
            column "proposed_generation" Integer;
            column "proposed_version" Integer;
            column "proposed_epoch" Integer;
            column ~nullable:true "old_counter" Integer;
            column ~nullable:true "new_counter" Integer;
            column ~checks:[ Length_equal ("offer_digest", 32) ] "offer_digest" Blob;
            column "expires_us" Integer;
            column ~default_integer:0L ~checks:[ Integer_between ("delivery_claims", 0L, 16L) ] "delivery_claims" Integer;
            column ~checks:[ Text_one_of ("phase", [ "pending"; "committed"; "aborted" ]) ] "phase" Text;
            column "created_us" Integer;
            column ~nullable:true "terminal_us" Integer;
          ];
      };
      {
        name = "content_lifecycle_audit";
        columns =
          [
            column ~primary_key:true ~nullable:true "number" Integer;
            column "intent" Text;
            column ~checks:[ Text_one_of ("action", [ "prepared"; "delivered"; "committed"; "revoked"; "aborted"; "compacted" ]) ] "action" Text;
            column ~checks:[ And [ Integer_kind "at_us"; Integer_between ("at_us", 0L, Int64.max_int) ] ] "at_us" Integer;
          ];
      };
    ]

  let initial_rows =
    [
      { table = "content_grant_version"; values = [ Integer_value 2L ] };
      {
        table = "recovery_clock";
        values = [ Integer_value 1L; Integer_value 0L ];
      };
      {
        table = "content_lifecycle_state";
        values =
          [ Integer_value 1L; Integer_value 0L; Integer_value 0L;
            Integer_value 0L; Integer_value 0L ];
      };
    ]

  let apply ~now ~deadline transaction operations operation =
    List.fold_left
      (fun result value ->
        let* () = result in
        let* () = budget ~now ~deadline in
        operation transaction value)
      (Ok ()) operations

  let provision_before ~now ~deadline ~path =
    let* () = budget ~now ~deadline in
    Storage.with_empty_private_before ~now ~deadline ~path (fun transaction ->
        let* () =
          apply ~now ~deadline transaction tables Storage.define_table
        in
        let* () =
          apply ~now ~deadline transaction initial_rows Storage.insert_initial
        in
        budget ~now ~deadline)
end

let store_error = function
  | S.Invalid_input -> Invalid_input
  | S.Refused -> Refused
  | S.Deadline -> Deadline
  | S.Unavailable -> Unavailable
  | S.Indeterminate -> Indeterminate
  | S.Conflict -> Conflict

let online_error = function
  | Seuil_content_device.Grant.Invalid_input -> Invalid_input
  | Seuil_content_device.Grant.Refused -> Refused
  | Seuil_content_device.Grant.Deadline -> Deadline
  | Seuil_content_device.Grant.Unavailable -> Unavailable
  | Seuil_content_device.Grant.Indeterminate -> Indeterminate

let intent ~id ~device ~suite ~public_key ~scopes =
  Result.map_error store_error (S.intent ~id ~device ~suite ~public_key ~scopes)

let configure_before ~now ~deadline ~path =
  Result.map_error store_error (S.configure_before ~now ~deadline ~path)

let facts_before ~now ~deadline context authority =
  let* () = budget ~now ~deadline in
  let* checked =
    Result.map_error
      (function
        | R.Deadline -> Deadline
        | R.Refused -> Refused
        | R.Unavailable | R.Unknown | R.Busy -> Unavailable)
      (R.Lanes.check context ~deadline authority)
  in
  let facts = R.Lanes.checked_facts checked in
  let* () = budget ~now ~deadline in
  Ok facts

let identity facts =
  S.identity ~subject:(R.subject facts) ~runner:(R.runner_id facts)
    ~resource:(R.resource facts) ~incarnation:(R.incarnation facts)

let scope_name = function
  | Seuil_content_device.Grant.Read -> "pty:read"
  | Seuil_content_device.Grant.Input -> "pty:write"
  | Seuil_content_device.Grant.Restore -> "runner:create"

let authorize_scopes facts intent =
  if
    List.for_all
      (fun scope -> List.mem (scope_name scope) (R.scopes facts))
      (S.requested_scopes intent)
  then Ok ()
  else Error Refused

let prepare_before ~now ~deadline store ~context ~authority intent =
  let* facts = facts_before ~now ~deadline context authority in
  let* () = authorize_scopes facts intent in
  let* prepared =
    Result.map_error store_error
      (S.prepare_before ~now ~deadline store ~identity:(identity facts) intent)
  in
  let* online =
    Result.map_error online_error
      (O.bind_before ~now ~deadline ~context ~authority
         ~binding:(S.prepared_binding prepared))
  in
  Ok
    {
      store = prepared;
      online;
      context;
      authority;
      original_now = now;
      original_deadline = deadline;
    }

let original_budget prepared ~deadline =
  let deadline =
    if Mtime.compare deadline prepared.original_deadline < 0 then deadline
    else prepared.original_deadline
  in
  Result.map
    (fun () -> (prepared.original_now, deadline))
    (budget ~now:prepared.original_now ~deadline)

let confirm_local_before ~now ~deadline store prepared =
  let _ = now in
  let* now, deadline = original_budget prepared ~deadline in
  let* _ =
    Result.map_error online_error
      (O.check_before ~now ~deadline prepared.online)
  in
  Result.map_error store_error
    (S.confirm_local_before ~now ~deadline store prepared.store)

let begin_local_before ~now ~deadline store prepared =
  let _ = now in
  let* now, deadline = original_budget prepared ~deadline in
  let* _ =
    Result.map_error online_error
      (O.check_before ~now ~deadline prepared.online)
  in
  Result.map_error store_error
    (S.begin_local_before ~now ~deadline store prepared.store)

let progress_local_before ~deadline ceremony =
  Result.map_error store_error (S.progress_local_before ~deadline ceremony)

let cancel_local = S.cancel_local

let approve_before ~now ~deadline store prepared confirmation =
  let _ = now in
  let* now, deadline = original_budget prepared ~deadline in
  let* _ =
    Result.map_error online_error
      (O.check_before ~now ~deadline prepared.online)
  in
  let committed =
    Result.map_error store_error
      (S.approve_before ~now ~deadline store prepared.store confirmation)
  in
  match committed with
  | Error error -> Error error
  | Ok membership -> (
      match O.check_before ~now ~deadline prepared.online with
      | Ok _ -> Ok membership
      | Error _ -> Error Indeterminate)

let status_before ~now ~deadline store ~context ~authority intent =
  let* facts = facts_before ~now ~deadline context authority in
  let* () = authorize_scopes facts intent in
  Result.map_error store_error
    (S.status_before ~now ~deadline store ~identity:(identity facts) intent)
  |> Result.map (function
       | S.Missing -> Missing
       | S.Pending generation -> Pending generation
       | S.Active membership -> Active membership
       | S.Expired generation -> Expired generation
       | S.Revoked generation -> Revoked generation)

let revoke_before ~now ~deadline store ~context ~authority intent =
  let* facts = facts_before ~now ~deadline context authority in
  let* () = authorize_scopes facts intent in
  let result =
    Result.map_error store_error
      (S.revoke_before ~now ~deadline store ~identity:(identity facts) intent)
  in
  match result with
  | Error error -> Error error
  | Ok () -> (
      match facts_before ~now ~deadline context authority with
      | Ok _ -> Ok ()
      | Error _ -> Error Indeterminate)

module Passkey (Credentials : PINNED_OWNER_CREDENTIAL) = struct
  type pair_operation = prepared

  type revoke_operation = {
    store : S.revoke_prepared;
    online : O.t;
    context : R.Lanes.t;
    authority : R.Lanes.authority;
  }

  type challenge = {
    plaintext : string;
    digest : Seuil.token_digest;
    relying_party : Seuil.relying_party;
    expiry : float;
    mutable consumed : bool;
  }

  type pair_ceremony = {
    pair : pair_operation;
    credential_id : string;
    credential : Seuil.stored_credential;
    challenge : challenge;
    origin_domain : Domain.id;
    now : unit -> Mtime.t;
    deadline : Mtime.t;
    mutable live : bool;
  }

  type revoke_ceremony = {
    revoke : revoke_operation;
    credential_id : string;
    credential : Seuil.stored_credential;
    challenge : challenge;
    origin_domain : Domain.id;
    now : unit -> Mtime.t;
    deadline : Mtime.t;
    mutable live : bool;
  }

  type pair_confirmation = {
    pair_ceremony : pair_ceremony;
    store_confirmation : S.confirmation;
    used : bool Atomic.t;
  }

  type revoke_confirmation = {
    revoke_ceremony : revoke_ceremony;
    used : bool Atomic.t;
  }

  let mtime_seconds instant =
    Int64.to_float (Mtime.to_uint64_ns instant) /. 1_000_000_000.

  let retained_deadline original supplied =
    if Mtime.compare supplied original < 0 then supplied else original

  let timeout_ms ~now ~deadline =
    let instant = now () in
    if Mtime.compare instant deadline >= 0 then Error Deadline
    else
      let span = Mtime.span instant deadline in
      let milliseconds = Int64.div (Mtime.Span.to_uint64_ns span) 1_000_000L in
      if milliseconds <= 0L then Error Deadline
      else
        Ok
          (if milliseconds > Int64.of_int max_int then max_int
           else Int64.to_int milliseconds)

  let fresh_challenge () =
    try Ok (Mirage_crypto_rng.generate 32) with _ -> Error Unavailable

  let required_rp (rp : Seuil.relying_party) =
    { rp with require_user_verification = true }

  let lookup ~now ~deadline credentials =
    match Credentials.lookup_pinned_before ~now ~deadline credentials with
    | Ok value -> Ok value
    | Error _ -> Error Unavailable

  let make_challenge ~now ~deadline relying_party =
    let* plaintext = fresh_challenge () in
    Ok
      {
        plaintext;
        digest = Seuil.hash_token plaintext;
        relying_party;
        expiry = mtime_seconds deadline;
        consumed = false;
      }

  let options ~now ~deadline credential_id challenge =
    let* timeout_ms = timeout_ms ~now ~deadline in
    Ok
      {
        challenge = challenge.plaintext;
        rp_id = challenge.relying_party.rp_id;
        allow_credential_id = credential_id;
        timeout_ms;
        user_verification = `Required;
      }

  let begin_pair_before ~now ~deadline credentials _store ~relying_party
      (pair : prepared) =
    let* () = budget ~now ~deadline in
    let* _ =
      Result.map_error online_error (O.check_before ~now ~deadline pair.online)
    in
    let* credential_id, credential = lookup ~now ~deadline credentials in
    let relying_party = required_rp relying_party in
    let* challenge = make_challenge ~now ~deadline relying_party in
    let* request = options ~now ~deadline credential_id challenge in
    Ok
      ( request,
        {
          pair;
          credential_id;
          credential;
          challenge;
          origin_domain = Domain.self ();
          now;
          deadline;
          live = true;
        } )

  let begin_revoke_before ~now ~deadline credentials store ~relying_party
      ~context ~authority intent =
    let* facts = facts_before ~now ~deadline context authority in
    let* () = authorize_scopes facts intent in
    let* prepared =
      Result.map_error store_error
        (S.prepare_revoke_before ~now ~deadline store ~identity:(identity facts)
           intent)
    in
    let* online =
      Result.map_error online_error
        (O.bind_before ~now ~deadline ~context ~authority
           ~binding:(S.revoke_prepared_binding prepared))
    in
    let* credential_id, credential = lookup ~now ~deadline credentials in
    let relying_party = required_rp relying_party in
    let* challenge = make_challenge ~now ~deadline relying_party in
    let* request = options ~now ~deadline credential_id challenge in
    Ok
      ( request,
        {
          revoke = { store = prepared; online; context; authority };
          credential_id;
          credential;
          challenge;
          origin_domain = Domain.self ();
          now;
          deadline;
          live = true;
        } )

  let cancel_pair (ceremony : pair_ceremony) = ceremony.live <- false
  let cancel_revoke (ceremony : revoke_ceremony) = ceremony.live <- false

  let verify ~deadline credentials ~credential_id
      ~(credential : Seuil.stored_credential) ~challenge ~origin_domain ~now
      (response : passkey_response) =
    if origin_domain <> Domain.self () then Error Refused
    else
      let* current_id, (current : Seuil.stored_credential) =
        lookup ~now ~deadline credentials
      in
      if
        response.credential_id <> credential_id
        || current_id <> credential_id
        || current.public_key <> credential.public_key
        || current.sign_count <> credential.sign_count
      then Error Refused
      else
        let module Challenge_store = struct
          type binding = Seuil.relying_party
          type challenge_ref = unit

          let find digest =
            if Seuil.token_matches digest challenge.digest then
              Some ((), challenge.relying_party, challenge.digest)
            else None

          let expiry () = Some challenge.expiry

          let consume_challenge () =
            if challenge.consumed then Seuil.Not_consumed
            else (
              challenge.consumed <- true;
              Seuil.Consumed)
        end in
        let* accepted =
          Seuil.assertion_ceremony_read
            (module Challenge_store)
            challenge.relying_party credential response.assertion
            (mtime_seconds (now ()))
          |> Result.map_error (fun _ -> Refused)
        in
        match
          Credentials.advance_sign_count_before ~now ~deadline credentials
            ~credential_id ~previous:credential.sign_count
            ~next:accepted.new_sign_count
        with
        | Ok Credentials.Advanced -> Ok ()
        | Ok Credentials.Stale_or_inactive -> Error Refused
        | Ok Credentials.Indeterminate | Error _ -> Error Indeterminate

  let finish_pair_before ~deadline credentials (ceremony : pair_ceremony)
      response =
    let live = ceremony.live in
    ceremony.live <- false;
    if not live then Error Refused
    else
      let deadline = retained_deadline ceremony.deadline deadline in
      let* () = budget ~now:ceremony.now ~deadline in
      let* () =
        verify ~deadline credentials ~credential_id:ceremony.credential_id
          ~credential:ceremony.credential ~challenge:ceremony.challenge
          ~origin_domain:ceremony.origin_domain ~now:ceremony.now response
      in
      let* store_confirmation =
        Result.map_error store_error
          (S.confirm_passkey_before ~now:ceremony.now ~deadline
             ceremony.pair.store)
      in
      Ok
        {
          pair_ceremony = ceremony;
          store_confirmation;
          used = Atomic.make false;
        }

  let finish_revoke_before ~deadline credentials (ceremony : revoke_ceremony)
      response =
    let live = ceremony.live in
    ceremony.live <- false;
    if not live then Error Refused
    else
      let deadline = retained_deadline ceremony.deadline deadline in
      let* () = budget ~now:ceremony.now ~deadline in
      let* () =
        verify ~deadline credentials ~credential_id:ceremony.credential_id
          ~credential:ceremony.credential ~challenge:ceremony.challenge
          ~origin_domain:ceremony.origin_domain ~now:ceremony.now response
      in
      Ok { revoke_ceremony = ceremony; used = Atomic.make false }

  let approve_before ~deadline store (confirmation : pair_confirmation) =
    if not (Atomic.compare_and_set confirmation.used false true) then
      Error Refused
    else
      let ceremony = confirmation.pair_ceremony in
      let deadline = retained_deadline ceremony.deadline deadline in
      if ceremony.origin_domain <> Domain.self () then Error Refused
      else
        let* () = budget ~now:ceremony.now ~deadline in
        let* _ =
          Result.map_error online_error
            (O.check_before ~now:ceremony.now ~deadline ceremony.pair.online)
        in
        let mutated =
          Result.map_error store_error
            (S.approve_before ~now:ceremony.now ~deadline store
               ceremony.pair.store confirmation.store_confirmation)
        in
        match mutated with
        | Error error -> Error error
        | Ok membership -> (
            match
              O.check_before ~now:ceremony.now ~deadline ceremony.pair.online
            with
            | Ok _ -> Ok membership
            | Error _ -> Error Indeterminate)

  let revoke_before ~deadline store (confirmation : revoke_confirmation) =
    if not (Atomic.compare_and_set confirmation.used false true) then
      Error Refused
    else
      let ceremony = confirmation.revoke_ceremony in
      let deadline = retained_deadline ceremony.deadline deadline in
      if ceremony.origin_domain <> Domain.self () then Error Refused
      else
        let* () = budget ~now:ceremony.now ~deadline in
        let* _ =
          Result.map_error online_error
            (O.check_before ~now:ceremony.now ~deadline ceremony.revoke.online)
        in
        let mutated =
          Result.map_error store_error
            (S.revoke_prepared_before ~now:ceremony.now ~deadline store
               ceremony.revoke.store)
        in
        match mutated with
        | Error error -> Error error
        | Ok () -> (
            match
              O.check_before ~now:ceremony.now ~deadline ceremony.revoke.online
            with
            | Ok _ -> Ok ()
            | Error _ -> Error Indeterminate)
end

let id = S.membership_id
let binding = S.membership_binding
