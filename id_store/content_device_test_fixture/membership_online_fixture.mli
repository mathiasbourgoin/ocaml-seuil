(** Test-only genuine online PTY authority fixture.

    This module is installed only by [seuil-id-test-fixtures]. It consumes one
    bounded, caller-supplied metadata frame; no frame producer is included in
    this package. It is not a production authority constructor. *)

type t
(** One owned online-lane context and its current genuine PTY authority. *)

type slot = A | B
type error = Invalid_input | Refused | Busy | Deadline | Unavailable | Unknown

type commissioning_error =
  [ `Invalid_input
  | `Refused
  | `Busy
  | `Deadline
  | `Unavailable
  | `Unknown
  | `Indeterminate
  | `Conflict ]

type response_delivery =
  | Deliver
  | Lose_response_after_commit
  | Membership_indeterminate
(** Closed test-only delivery control. [Lose_response_after_commit] returns
    [`Indeterminate] only after the genuine Membership passkey activation has
    returned success. It simulates a dropped caller response; it does not
    inject or claim an internal Membership postcheck failure.
    [Membership_indeterminate] is a closed dependency-result fixture routed
    through the production error mapper; it does not perform or claim a
    membership commit. *)

type commissioning_request = {
  id : string;
  device : string;
  suite : string;
  public_key : string;
  scopes : Seuil_content_device.Grant.scope list;
}
(** Public membership data for one fixture-only commissioning operation. *)

module type PUBLIC_OBSERVATION = sig
  type artifact

  val derive :
    Seuil_id_http.Runner_online_authority.facts -> (artifact, error) result
  (** Trusted producer adapter for one immutable public artifact. Seuil passes
      only exact live lane facts and cannot prove the adapter's durable-store
      provenance; that remains the consumer's separate obligation. The
      adapter receives no membership store, authority or mutation continuation. *)

  val canonical_public_bytes : artifact -> string
  (** Complete canonical public bytes. Empty or oversized artifacts refuse. *)
end

module type COMMISSIONING = sig
  type pending
  type approval

  val prepare : unit -> (string * pending, error) result
  (** Reserve the request in the fixture's genuine store and return its complete
      public observation artifact. No membership is active yet. *)

  val compare_complete :
    pending -> expected:string -> (approval, error) result
  (** Compare the independently supplied complete artifact. A match creates an
      opaque approval bound to this operation and original deadline. *)

  val commit :
    pending -> approval ->
    (Seuil_content_device_membership.Membership.membership, error) result
  (** Consume the exact approval once and commit the prepared membership. *)
end

val with_commissioning :
  t ->
  (module PUBLIC_OBSERVATION) ->
  commissioning_request ->
  ((module COMMISSIONING) -> ('a, error) result) ->
  ('a, error) result
(** Create one callback-scoped generative split-phase operation over a trusted
    producer observation. Seuil guarantees opacity, complete canonical-byte
    comparison, rederivation and exact commit gating, not adapter provenance.
    Values from a different
    invocation are type-incompatible. Runtime checks additionally refuse
    artifact substitution, replay, stale lane authority and elapsed original
    deadlines. *)

module type OBSERVED_PASSKEY_COMMISSIONING = sig
  type pending
  type observation_approval
  type passkey_approval
  type durable_intent

  val prepare :
    unit ->
    (string *
     Seuil_content_device_membership.Membership.passkey_request_options *
     pending * durable_intent, commissioning_error)
    result
  (** Prepare one bootstrap intent and one fresh UP+UV passkey challenge. The
      returned string is the complete public observation to compare outside
      this module. Preparation does not activate a membership. *)

  val compare_complete :
    pending -> expected:string -> (observation_approval, commissioning_error) result
  (** Strictly compare the complete externally supplied observation. *)

  val finish_passkey :
    pending ->
    Seuil_content_device_membership.Membership.passkey_response ->
    (passkey_approval, commissioning_error) result
  (** Verify and consume the fresh challenge. User presence and user
      verification are required by the underlying Membership passkey API. *)

  val commit :
    pending -> observation_approval -> passkey_approval ->
    (Seuil_content_device_membership.Membership.membership, commissioning_error) result
  (** Consume both approvals and perform the sole membership activation. A
      possible commit is reported as [`Indeterminate] and is never retried. *)

  val status :
    deadline:Mtime.t -> durable_intent ->
    (Seuil_content_device_membership.Membership.state, commissioning_error) result
  (** Reconcile the exact original intent using fresh lane authority and a
      fresh complete observation derivation. The supplied deadline is a new
      reconciliation budget, not renewal of mutation authority. This operation
      cannot mutate. *)
end

val with_observed_passkey_commissioning :
  t ->
  (module PUBLIC_OBSERVATION) ->
  (module Seuil_content_device_membership.Membership.PINNED_OWNER_CREDENTIAL
     with type t = 'credentials) ->
  credentials:'credentials ->
  relying_party:Seuil.relying_party ->
  response_delivery:response_delivery ->
  commissioning_request ->
  ((module OBSERVED_PASSKEY_COMMISSIONING) -> ('a, commissioning_error) result) ->
  ('a, commissioning_error) result
(** Create one callback-scoped, generative bootstrap operation joining the
    trusted full observation and a fresh owner-passkey assertion before one
    activation. It is deliberately not rotation or recovery: active or
    historical membership conflicts are preserved by the production store. *)

type evidence_inputs = {
  request_packet : string;
  audit_log : string;
  stdout : string;
  stderr : string;
}
(** Caller-owned captures. They are copied into the bounded inspection scope;
    the fixture never returns them. *)

type evidence_policy

val evidence_policy : forbidden:string list -> (evidence_policy, error) result
(** A bounded declarative inspection policy. Forbidden byte strings must be
    non-empty and individually bounded; the fixture scans every evidence
    surface internally and never exposes its raw contents. *)

val with_pty_before_inspected :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  mono_clock:_ Eio.Time.Mono.t ->
  deadline:Mtime.t ->
  input:_ Eio.Flow.source ->
  slot:slot ->
  store_path:string ->
  evidence:evidence_inputs ->
  policy:evidence_policy ->
  (t -> (unit, error) result) ->
  (unit, error) result
(** As [with_pty_before], with one size- and deadline-bounded inspection after
    the consumer finishes and before lane/store cleanup. Database, journal,
    WAL and SHM are read only after their captured identities are rechecked.
    Any forbidden byte string on any surface refuses the operation. *)

val with_pty_before :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  mono_clock:_ Eio.Time.Mono.t ->
  deadline:Mtime.t ->
  input:_ Eio.Flow.source ->
  slot:slot ->
  store_path:string ->
  (t -> (unit, error) result) ->
  (unit, error) result
(** Read one private metadata frame, provision an empty membership store,
    acquire and activate the selected genuine PTY lane, call the consumer, and
    close the owned lane context and remove the exact fixture store before
    returning. The original absolute [deadline] bounds authority work. Cleanup
    uses one fixed 250ms grace derived only after work ends; it cannot authorize
    another operation or turn an elapsed operation into success. Cleanup never
    unlinks a missing or identity-replaced store object. A cleanup refusal is
    [Unavailable] for typed returns; an exception is always re-raised with its
    original backtrace after cleanup has been attempted. The authority uses a
    fixed canonical slot target: A uses
    [runner-a/terminal-a/00000000000000000000000000000001], and B uses
    [runner-b/terminal-b/00000000000000000000000000000002]. Downstream
    consumers can feed that exact binding to typed target APIs without
    translation. *)

val context : t -> Seuil_id_http.Runner_online_authority.Lanes.t
(** The owned genuine context. It is valid only during [with_pty_before]. *)

val authority : t -> Seuil_id_http.Runner_online_authority.Lanes.authority
(** The current genuine PTY authority. *)

val store_path : t -> string
(** The validated, fixture-owned empty membership-store path. *)

val replace_pty_before :
  t ->
  deadline:Mtime.t ->
  (Seuil_id_http.Runner_online_authority.Lanes.authority, error) result
(** Activate a replacement for the exact PTY lane. On success the authority
    returned by an earlier [authority t] call becomes stale, and both the
    returned value and subsequent [authority t] calls are current. This
    operation exists only to exercise stale/replaced-authority refusal in
    downstream tests. *)
