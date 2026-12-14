(** Durable owner consent. Descriptors and snapshots are comparison data only.
*)

type error = Grant.error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
      (** Typed fail-closed outcomes; Indeterminate requires observation before
          retry. *)

type sessions =
  | Include_future
  | Existing of string list
      (** Explicit consent to future logical sessions, or canonical nonempty IDs
          (at most 256). *)

type descriptor = {
  subject : string;
  runner : string;
  runner_identity : string;
  device : string;
  suite : string;
  commitment : string;
  scopes : Grant.scope list;
  project : string option;
  sessions : sessions;
}
(** Parent binding. Subject is printable 1..128 bytes; identifiers follow
    Grant's ASCII 1..64 grammar. Runner identity and commitment are raw 32-byte
    values. Scopes are nonempty, sorted, distinct Grant permissions. A project
    is an authenticated project ID, never a display label. Parents do not carry
    transport invitation expiry or a monotonic clock deadline. *)

type key = { subject : string; runner : string; device : string }
(** Namespace of a durable parent; runner and device are not globally unique. *)

type snapshot = { descriptor : descriptor; generation : int64; active : bool }
(** Durable comparison state. Inactive tombstones preserve generation. *)

type mutation =
  | Approve
  | Replace
  | Revoke
      (** First approval, explicit replacement (including reauthorization), or
          revocation. *)

type intent
(** Opaque complete canonical owner-consent intent. *)

val intent :
  mutation:mutation -> predecessor:int64 -> descriptor -> (intent, error) result
(** Validate the complete descriptor. Approve requires predecessor zero;
    Replace/Revoke require a positive predecessor below 9007199254740991. *)

val intent_digest : intent -> string
(** Raw SHA-256 over a distinct versioned domain and the complete canonical
    intent. *)

val intent_descriptor : intent -> descriptor
(** Validated fields included in the exact owner intent. Comparison data only;
    adapters must join these fields to their authenticated routing identity. *)

val key : descriptor -> key
(** Extract comparison identity; this does not authenticate a parent. *)

val snapshot :
  descriptor -> generation:int64 -> active:bool -> (snapshot, error) result
(** Validate descriptor and positive generation within the exact JS integer
    range. *)

val encode_snapshot : snapshot -> (string, error) result
(** Canonical versioned persistence bytes after validating the snapshot. *)

val decode_snapshot : string -> (snapshot, error) result
(** Validated versioned persistence codec; no authority is constructed. *)

type runner_facts = {
  owner : string;
  runner_id : string;
  identity : string;
  inventory : (string * string option) list;
}
(** Fresh authenticated owner and stable runner identity with current logical
    IDs/projects. *)

type device_facts = {
  device_id : string;
  device_suite : string;
  key_commitment : string;
}
(** Fresh authenticated device identity and committed key, without key material.
*)

type target_facts = {
  target_owner : string;
  target_runner : string;
  target_identity : string;
  logical_id : string;
  target_project : string option;
  resource : string;
  incarnation : string;
}
(** Trusted current target lineage and exact physical incarnation. *)

val derive_challenge :
  snapshot ->
  target:target_facts ->
  scopes:Grant.scope list ->
  (string, error) result
(** Validated raw32 operation-binding digest for fresh derive possession.
    Validates grammar only; this does not check parent liveness or target
    policy. Comparison data only; obtain a separate unpredictable single-use
    nonce, prove possession cryptographically, and consume it before the engine
    lock. *)

val recovery_challenge : snapshot -> (string, error) result
(** Validated raw32 recovery binding. Distinct from derive; never a nonce,
    authenticated proof, or reusable authority. The engine uses these helpers.
*)

(** Trusted authenticated adapters. Each operation must fetch current authority
    under the supplied original deadline. Device possession requires its own
    fresh, single-use cryptographic nonce bound to the supplied digest: this
    deterministic digest alone is not a random nonce. Target owner, stable
    identity, project and lineage must originate at the trusted runner. *)
module type AUTHORITY = sig
  type owner
  (** Opaque owner approval proof. *)

  type runner
  (** Opaque authenticated runner source. *)

  type device
  (** Opaque fresh device possession proof. *)

  type target
  (** Opaque current target authority. *)

  val runner_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    runner ->
    (runner_facts, error) result
  (** Current owner, raw stable identity, and authoritative logical inventory.
  *)

  val owner_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    digest:string ->
    owner ->
    (string, error) result
  (** Consume a fresh authenticated approval of precisely this digest. *)

  val device_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    challenge:string ->
    device ->
    (device_facts, error) result
  (** Consume fresh possession bound to this operation-specific challenge. *)

  val target_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    target ->
    (target_facts, error) result
  (** Current physical incarnation and authenticated logical lineage. *)
end

(** Explicit durable serialization adapter. There is no library in-memory
    production default. All parent writers and protected effects must share this
    serialization domain, including across processes. *)
module type STORE = sig
  type t
  (** Explicit durable store instance. *)

  type transaction
  (** Live callback-scoped serialization handle. *)

  val with_transaction_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (transaction -> ('a, error) result) ->
    ('a, error) result
  (** Serialize all writers and effects across processes. The handle must refuse
      use outside this callback. Any uncertain commit returns Indeterminate. *)

  val lookup_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    transaction ->
    key:key ->
    (snapshot option, error) result
  (** Read current comparison state while the transaction handle is live. *)

  val compare_and_set_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    transaction ->
    key:key ->
    expected:int64 ->
    replacement:snapshot ->
    (unit, error) result
  (** Zero means absent. Require replacement generation exactly expected+1,
      preserve its key, and retain tombstones so generation never resets. *)
end

module Make (A : AUTHORITY) (S : STORE) : sig
  type context
  (** Process-local engine/store identity; never persisted. *)

  type child
  (** Opaque exact target lease bound to its engine and durable parent
      generation. *)

  val create : S.t -> context
  (** New process-local engine identity for an explicitly supplied store. *)

  val mutate_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    context ->
    intent:intent ->
    owner:A.owner ->
    runner:A.runner ->
    (snapshot, error) result
  (** Authenticate current runner/inventory and consume exact owner approval
      under the transaction before monotone CAS. *)

  val derive_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    context ->
    key:key ->
    scopes:Grant.scope list ->
    lease:Mtime.span ->
    runner:A.runner ->
    device:A.device ->
    target:A.target ->
    (child, error) result
  (** Fresh exact target and device possession, canonical nonempty scope subset,
      and positive lease at most 60 seconds. *)

  val with_child_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    context ->
    child ->
    runner:A.runner ->
    target:A.target ->
    (Grant.binding -> ('a, error) result) ->
    ('a, error) result
  (** Rejoin active parent generation, exact target, current stable runner,
      scopes, project and logical lineage, then check lease immediately before
      execution. Execute the actual effect under store serialization. Enqueuing
      unchecked later work does not meet this contract. A late outcome is
      Indeterminate. *)

  val recover_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    context ->
    key:key ->
    runner:A.runner ->
    device:A.device ->
    (descriptor -> ('a, error) result) ->
    ('a, error) result
  (** Fresh bootstrap sealing only. Invitation expiry and channel replay state
      are deliberately absent from this durable consent API. *)
end
