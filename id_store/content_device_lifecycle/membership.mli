(** Owner- and runner-authorized content-device lifecycle facade. *)

type t
(** Pinned handle to one exact private content-grant v2 store. *)
type add
(** Phantom operation tag for an Add preparation. *)
type revoke
(** Phantom operation tag for a Revoke preparation. *)
type recover
(** Phantom operation tag for a Recover preparation. *)
type compact_request
(** Store-, cutoff- and bound-specific audit-compaction request. *)
type cleanup_request
(** Store-, cutoff- and bound-specific terminal-cleanup request. *)

type runner_facts = {
  runner : string;
  resource : string;
  incarnation : string;
}
(** Fresh comparison facts returned by an opaque runner authority adapter. *)

type error =
  | Invalid_input
  | Conflict
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
(** Closed lifecycle refusal categories. *)

(** Consumer-supplied authority boundary that performs a fresh runner check
    and returns comparison facts, never a reusable authorization token. *)
module type RUNNER_AUTHORITY = sig
  type t
  (** Consumer-owned opaque runner authority. *)

  val check_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (runner_facts, error) result
  (** Perform a fresh exact runner check. Facts confer no reusable authority. *)
end

(** Consumer-supplied owner-authentication boundary. Operation-specific proofs
    are converted to exact, single-use approvals; implementations must not let
    proofs or approvals cross operations or canonical intents. *)
module type OWNER_AUTHORITY = sig
  type add_confirmation
  (** Opaque fresh owner proof restricted to Add. *)
  type revoke_confirmation
  (** Opaque fresh owner proof restricted to Revoke. *)
  type recover_confirmation
  (** Opaque fresh owner proof restricted to Recover. *)
  type abort_confirmation
  (** Opaque fresh owner proof restricted to Abort. *)
  type observation
  (** Opaque fresh owner proof restricted to status reads. *)
  type compact_confirmation
  (** Opaque fresh owner proof restricted to one exact compaction request. *)
  type cleanup_confirmation
  (** Opaque fresh owner proof restricted to one exact cleanup request. *)
  type approval
  (** Retained single-use approval bound to one canonical intent. *)

  val authorize_add_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    add_confirmation ->
    (string * approval, error) result
  (** Authenticate Add and return the owner subject with its retained proof. *)

  val authorize_revoke_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> revoke_confirmation ->
    (string * approval, error) result
  (** Authenticate Revoke and return the owner subject with its retained proof. *)

  val authorize_recover_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> recover_confirmation ->
    (string * approval, error) result
  (** Authenticate Recover and return the owner subject with its retained proof. *)

  val authorize_abort_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> abort_confirmation ->
    (string * approval, error) result
  (** Authenticate Abort and return the owner subject with its retained proof. *)

  val authorize_observation_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> observation ->
    (string * approval, error) result
  (** Authenticate one read-only observation. *)

  val authorize_compact_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> compact_confirmation ->
    (string * approval, error) result
  (** Authenticate one exact audit-compaction request. *)

  val authorize_cleanup_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> cleanup_confirmation ->
    (string * approval, error) result
  (** Authenticate one exact terminal-cleanup request. *)

  val consume_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    approval ->
    (string, error) result
  (** Consume the exact retained approval once at a mutation or observation. *)

  val approval_matches : approval -> Seuil_content_device.Lifecycle.intent -> bool
  (** Check that the retained proof binds the exact canonical intent. *)
  val approval_matches_compact : approval -> compact_request -> bool
  (** Check exact compact operation, store, cutoff and bound binding. *)
  val approval_matches_cleanup : approval -> cleanup_request -> bool
  (** Check exact cleanup operation, store, cutoff and bound binding. *)
end

(** Adapter from the canonical online runner-lane authority to
    {!RUNNER_AUTHORITY}; every lifecycle use still performs a fresh lane
    check. *)
module Runner_online : sig
  type authority
  (** Opaque retained online-lane authority, rechecked on every use. *)
  type t = authority
  (** The runner authority consumed by {!RUNNER_AUTHORITY}. *)

  val authority :
    context:Seuil_id_http.Runner_online_authority.Lanes.t ->
    Seuil_id_http.Runner_online_authority.Lanes.authority -> authority
  (** Retain one opaque canonical lane authority for fresh checks. *)

  include RUNNER_AUTHORITY with type t := t
end

type passkey_request_options = {
  challenge : string;
  rp_id : string;
  allow_credential_id : string;
  timeout_ms : int;
  user_verification : [ `Required ];
}
(** Browser-facing assertion options with mandatory user verification. *)

type passkey_response = { credential_id : string; assertion : Seuil.assertion }
(** Exact credential identifier and authenticator assertion returned by a
    browser. *)

(** Minimal consumer-owned credential-store boundary required by the Passkey
    adapter. Seuil reads one pinned active credential and advances its sign
    counter atomically without exposing storage details. *)
module type PINNED_OWNER_CREDENTIAL = sig
  type t
  (** Consumer-owned pinned credential store handle. *)
  type error
  (** Consumer-private storage error, collapsed at this boundary. *)
  type advance = Advanced | Stale_or_inactive | Indeterminate
  (** Atomic sign-counter update outcome. *)

  val lookup_pinned_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    (string * string * Seuil.stored_credential, error) result
  (** Return authenticated subject, credential id and current pinned credential. *)

  val advance_sign_count_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> credential_id:string ->
    previous:int -> next:int -> (advance, error) result
  (** Advance exactly [previous] to [next], refusing stale credentials. *)
end

(** WebAuthn owner-authority adapter. It produces operation-specific opaque
    ceremonies and confirmations and exposes an {!OWNER_AUTHORITY} module;
    browser responses themselves never authorize lifecycle storage directly. *)
module Passkey (Credentials : PINNED_OWNER_CREDENTIAL) : sig
  type add_ceremony
  (** Live Add assertion ceremony. *)
  type revoke_ceremony
  (** Live Revoke assertion ceremony. *)
  type recover_ceremony
  (** Live Recover assertion ceremony. *)
  type abort_ceremony
  (** Live Abort assertion ceremony. *)
  type observation_ceremony
  (** Live read-only observation assertion ceremony. *)
  type add_confirmation
  (** Single-use verified Add confirmation. *)
  type revoke_confirmation
  (** Single-use verified Revoke confirmation. *)
  type recover_confirmation
  (** Single-use verified Recover confirmation. *)
  type abort_confirmation
  (** Single-use verified Abort confirmation. *)
  type observation
  (** Single-use verified observation proof. *)
  type compact_ceremony
  (** Live exact audit-compaction assertion ceremony. *)
  type cleanup_ceremony
  (** Live exact terminal-cleanup assertion ceremony. *)
  type compact_confirmation
  (** Single-use verified exact compaction confirmation. *)
  type cleanup_confirmation
  (** Single-use verified exact cleanup confirmation. *)

  val begin_add_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party ->
    Seuil_content_device.Lifecycle.intent ->
    (passkey_request_options * add_ceremony, error) result
  (** Begin owner verification bound to the exact Add intent. *)
  val begin_revoke_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party ->
    Seuil_content_device.Lifecycle.intent ->
    (passkey_request_options * revoke_ceremony, error) result
  (** Begin owner verification bound to the exact Revoke intent. *)
  val begin_recover_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party ->
    Seuil_content_device.Lifecycle.intent ->
    (passkey_request_options * recover_ceremony, error) result
  (** Begin owner verification bound to the exact Recover intent. *)
  val begin_abort_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party ->
    Seuil_content_device.Lifecycle.intent ->
    (passkey_request_options * abort_ceremony, error) result
  (** Begin owner verification bound to the exact intent being aborted. *)
  val begin_observation_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party ->
    Seuil_content_device.Lifecycle.intent ->
    (passkey_request_options * observation_ceremony, error) result
  (** Begin owner verification for exact read-only reconciliation. *)
  val begin_compact_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party -> compact_request ->
    (passkey_request_options * compact_ceremony, error) result
  (** Begin owner verification bound to one exact compaction request. *)
  val begin_cleanup_before : now:(unit -> Mtime.t) -> deadline:Mtime.t ->
    Credentials.t -> relying_party:Seuil.relying_party -> cleanup_request ->
    (passkey_request_options * cleanup_ceremony, error) result
  (** Begin owner verification bound to one exact cleanup request. *)

  val finish_add_before : deadline:Mtime.t -> Credentials.t -> add_ceremony -> passkey_response -> (add_confirmation,error) result
  (** Verify and consume one Add assertion ceremony. *)
  val finish_revoke_before : deadline:Mtime.t -> Credentials.t -> revoke_ceremony -> passkey_response -> (revoke_confirmation,error) result
  (** Verify and consume one Revoke assertion ceremony. *)
  val finish_recover_before : deadline:Mtime.t -> Credentials.t -> recover_ceremony -> passkey_response -> (recover_confirmation,error) result
  (** Verify and consume one Recover assertion ceremony. *)
  val finish_abort_before : deadline:Mtime.t -> Credentials.t -> abort_ceremony -> passkey_response -> (abort_confirmation,error) result
  (** Verify and consume one Abort assertion ceremony. *)
  val finish_observation_before : deadline:Mtime.t -> Credentials.t -> observation_ceremony -> passkey_response -> (observation,error) result
  (** Verify and consume one observation assertion ceremony. *)
  val finish_compact_before : deadline:Mtime.t -> Credentials.t -> compact_ceremony -> passkey_response -> (compact_confirmation,error) result
  (** Verify and consume one compaction assertion ceremony. *)
  val finish_cleanup_before : deadline:Mtime.t -> Credentials.t -> cleanup_ceremony -> passkey_response -> (cleanup_confirmation,error) result
  (** Verify and consume one cleanup assertion ceremony. *)

  module Authority : OWNER_AUTHORITY
    with type add_confirmation = add_confirmation
     and type revoke_confirmation = revoke_confirmation
     and type recover_confirmation = recover_confirmation
     and type abort_confirmation = abort_confirmation
     and type observation = observation
     and type compact_confirmation = compact_confirmation
     and type cleanup_confirmation = cleanup_confirmation
  (** Owner-authority adapter over the operation-specific confirmations above. *)
end

(** Lifecycle facade joining fresh runner authority, operation-specific owner
    authority and one exact private content-grant v2 store. No caller receives
    raw SQL, stored approval authority or a reusable mutation capability. *)
module Make (Runner : RUNNER_AUTHORITY) (Owner : OWNER_AUTHORITY) : sig
  type 'operation prepared
  (** Restart-reconstructible capability for one exact durable Pending row.
      Owner authentication was consumed by the original prepare and is never
      stored or reconstructed; commit remains transactionally one-shot. *)

  val configure_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> path:string -> (t, error) result
  (** Configure one exact content-grant v2 store. *)

  val compact_request_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    (compact_request, error) result
  (** Mint the exact current store/cutoff/retention compaction request. *)

  val cleanup_request_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    (cleanup_request, error) result
  (** Mint the exact current store/cutoff/retention cleanup request. *)

  val prepare_add_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.add_confirmation ->
    Seuil_content_device.Lifecycle.intent ->
    (add prepared, error) result
  (** Fresh owner UP+UV and runner authority create or recover exact Pending. *)

  val prepare_revoke_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.revoke_confirmation ->
    Seuil_content_device.Lifecycle.intent ->
    (revoke prepared, error) result
  (** Prepare exact Revoke under fresh owner and runner authority. *)

  val prepare_recover_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.recover_confirmation ->
    Seuil_content_device.Lifecycle.intent ->
    (recover prepared, error) result
  (** Prepare future-only Recover under a surviving fresh runner and owner
      UP+UV. This is unrelated to [Grant.Make.recover_before]. *)

  val resume_add_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> runner:Runner.t ->
    Seuil_content_device.Lifecycle.intent ->
    Seuil_content_device.Lifecycle.opaque_offer ->
    (add prepared, error) result
  (** Reopen only the exact non-expired Add Pending with matching offer and a
      fresh exact runner check. *)

  val resume_revoke_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> runner:Runner.t ->
    Seuil_content_device.Lifecycle.intent ->
    Seuil_content_device.Lifecycle.opaque_offer ->
    (revoke prepared, error) result
  (** Reopen only the exact non-expired Revoke Pending with matching offer and
      a fresh exact runner check. *)

  val resume_recover_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> runner:Runner.t ->
    Seuil_content_device.Lifecycle.intent ->
    Seuil_content_device.Lifecycle.opaque_offer ->
    (recover prepared, error) result
  (** Reopen only the exact non-expired Recover Pending with matching offer and
      a fresh exact runner check. *)

  val claim_delivery_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> 'operation prepared ->
    Seuil_content_device.Lifecycle.opaque_offer ->
    (Seuil_content_device.Lifecycle.relay_metadata, error) result
  (** Authenticated bounded delivery observation. It is not commit authority. *)

  val commit_add_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> add prepared -> public_key:string ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Freshly recheck runner authority and commit the durable owner-approved
      Add exactly once. A terminal retry is read-only status. *)

  val commit_revoke_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> revoke prepared ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Atomically commit the durable owner-approved exact Revoke. *)

  val commit_recover_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> recover prepared -> public_key:string ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Atomically commit the durable owner-approved future-only Recover. *)

  val abort_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.abort_confirmation -> 'operation prepared ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Fresh owner UP+UV and runner authority terminalize this Pending target;
      the runner is checked before store entry and the exact confirmation is
      consumed even when an existing terminal result is returned. Abort
      creates no second intent. *)

  val status_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.observation ->
    Seuil_content_device.Lifecycle.intent ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Fresh authenticated secret-free read-only reconciliation. *)

  val compact_audit_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.compact_confirmation -> compact_request ->
    (int, error) result
  (** Explicit authorized cold audit compaction. No normal open or lifecycle
      mutation calls it automatically. Its confirmation cannot be substituted
      by observation or cleanup authority. *)

  val cleanup_status_before :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    runner:Runner.t -> owner:Owner.cleanup_confirmation -> cleanup_request ->
    (int, error) result
  (** Explicit authorized cold cleanup of terminal status older than 30 days.
      Pending and unexpired terminal status are never deleted; observation or
      compaction authority cannot substitute for its exact confirmation. *)
end
