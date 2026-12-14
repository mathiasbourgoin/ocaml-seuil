(** Private version-two lane identity and durable transition primitives. These
    comparison facts are not ID verification or admission authority. *)

type purpose = Launch | Pty
type key

type owner = {
  generation : int64;
  digest : string;
  max_lanes : int;
  issuer : string;
  audience : string;
  runner : string;
}

type snapshot = { floor : int64; digest : string }
type error = Refused | Busy | Unavailable | Unknown | Sealed
type attempt
type context

val key :
  issuer:string ->
  audience:string ->
  runner_id:string ->
  registration_id:string ->
  purpose:purpose ->
  resource:string ->
  incarnation:string ->
  (key, error) result
(** Construct only from trusted configuration and genuine ID facts. All seven
    tuple fields are committed; resource names alone never identify custody. *)

val key_digest : key -> string
(** Versioned commitment to the complete trusted lane tuple. *)

type retirement_frontier = { sequence : int64; frontier_digest : string }
type retirement_predecessor = { retained : bool; floor : int64; digest : string }
type retirement
(** Stable paired retirement identity, not authentication or mutation authority. *)

val retirement_commitment : key -> owner:owner ->
  frontier:retirement_frontier -> local:retirement_predecessor ->
  checkpoint:retirement_predecessor -> nonce:string -> (retirement,error) result
(** Commit both actual per-store predecessors and the full owner/key tuple.
    Fresh ephemeral lease challenges are deliberately excluded: reconciliation
    after restart must preserve this durable operation under newly held custody.
    Absent predecessors must be canonical zero; at least one store retains a key. *)

val retirement_facts : retirement -> string * retirement_frontier
(** Durable operation and successor frontier comparison facts only. *)

val retirement_predecessors : retirement -> retirement_predecessor * retirement_predecessor
(** Separate local/checkpoint comparison projections; retained counts need not
    match, and a zero absent checkpoint is not a released capacity slot. *)
val retirement_original : retirement -> owner * retirement_frontier *
  retirement_predecessor * retirement_predecessor * string
(** Original persisted comparison facts for explicit restart reconstruction.
    These facts grant neither custody nor current-frontier authority. *)

val owner_digest :
  issuer:string -> audience:string -> runner_id:string -> string
(** Versioned commitment to the immutable owner identity. *)

val zero_digest : string
(** Canonical all-zero predecessor for a previously absent lane. *)

val fresh_id : unit -> (string, error) result
(** Generate a bounded private attempt nonce using the existing entropy source.
*)

val owner_commitment :
  identity:string ->
  generation:int64 ->
  predecessor:string ->
  nonce:string ->
  max_lanes:int ->
  (string, error) result
(** Bind owner generation, predecessor, nonce and configured capacity. *)

val attempt_commitment :
  key ->
  owner_generation:int64 ->
  epoch:int64 ->
  predecessor_digest:string ->
  attempt_id:string ->
  subject:string ->
  scopes:string ->
  jti_hash:string ->
  sid_hash:string ->
  (string, error) result
(** Bind one lane transition to its owner and genuine ID comparison facts. *)

val read_owner :
  Connection.t ->
  issuer:string ->
  audience:string ->
  runner_id:string ->
  (owner, error) result
(** Read active ownership only under the exact immutable configured identity. *)

val read_lane : Connection.t -> key -> (snapshot, error) result
(** Read a retained lane predecessor, or the zero predecessor for an absent key.
*)

val retain_lane : Connection.t -> owner:owner -> key -> (snapshot, error) result
(** Call inside the owner-checked immediate transaction. Capacity counts every
    retained key; this module never deletes or evicts a key. *)

val prepare_owner :
  Connection.t -> expected:owner -> digest:string -> (owner, error) result
(** Burn the next global generation and invalidate every prior lane attempt. A
    prepared owner cannot be automatically adopted after interrupted CAS. *)

val activate_owner : Connection.t -> expected:owner -> (unit, error) result
(** Complete only the exact prepared owner transition. *)

val seal_owner :
  Connection.t ->
  issuer:string ->
  audience:string ->
  runner_id:string ->
  (unit, error) result
(** Seal the exact owner and all its nonterminal attempts. *)

val seal_lane : Connection.t -> key -> (unit, error) result
(** Seal only this retained key and its nonterminal attempts. *)

val prepare_lane :
  Connection.t ->
  owner:owner ->
  key ->
  expected:snapshot ->
  attempt_id:string ->
  subject:string ->
  scopes:string ->
  jti_hash:string ->
  sid_hash:string ->
  (attempt, error) result
(** Burn one lane predecessor and retain its prepared attempt atomically. *)

val attempt_facts : attempt -> snapshot
(** Comparison snapshot of an opaque attempt; not authentication authority. *)

val activate_lane :
  Connection.t ->
  owner:owner ->
  attempt ->
  checkpoint:snapshot ->
  (unit, error) result
(** Activate only the matching prepared attempt and checkpoint commitment. *)

val check_lane :
  Connection.t ->
  owner:owner ->
  attempt ->
  checkpoint:snapshot ->
  (unit, error) result
(** Check current owner, lane and attempt against the checkpoint snapshot. *)

val terminalize_lane :
  Connection.t -> owner:owner -> attempt -> (unit, error) result
(** All transition primitives require the caller's one owned immediate
    transaction and fresh genuine ID verification. An opaque attempt alone
    cannot authenticate or authorize a runner action. *)

val migrate_cold :
  database:string ->
  issuer:string ->
  audience:string ->
  runner_id:string ->
  expected:snapshot ->
  max_lanes:int ->
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  (unit, error) result
(** Explicit exact-layout conversion of inactive v1 custody under one budget. *)

val configure :
  database:string ->
  issuer:string ->
  audience:string ->
  runner_id:string ->
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  (context, error) result
(** Retain domain, location and identity only after bounded v2 validation. *)

val provision_empty_custodied : database:string -> issuer:string ->
  audience:string -> runner_id:string -> max_lanes:int -> custody:Private_custody.t ->
  conversion:string -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
(** Explicit direct strict-v3 initialization of a precreated canonical empty file
    under actual owner-Domain custody. Empty predicate and all initial schema/rows
    share one immediate transaction. Existing stores always refuse; no reset,
    migration, owner takeover or lane admission. Possible commit/postcommit failure
    is Unknown. Caller retains custody through actual connection disposal. *)

val context_owner : context -> deadline:Mtime.t -> (owner, error) result
(** Freshly read the exact owner on a per-call owned connection. *)

val prepare_context_owner :
  context ->
  deadline:Mtime.t ->
  expected:owner ->
  digest:string ->
  (owner, error) result
(** Perform bounded owner preparation inside one owned immediate transaction. *)

val activate_context_owner :
  context -> deadline:Mtime.t -> expected:owner -> (unit, error) result
(** Complete the matching owner preparation under the original call budget. *)

val retain_context_lane :
  context -> deadline:Mtime.t -> owner:owner -> key -> (snapshot, error) result
(** Admit a retained key only after fresh owner validation and capacity checks.
*)

val prepare_context_lane :
  context ->
  deadline:Mtime.t ->
  owner:owner ->
  key ->
  expected:snapshot ->
  attempt_id:string ->
  subject:string ->
  scopes:string ->
  jti_hash:string ->
  sid_hash:string ->
  (attempt, error) result
(** Atomically prepare one identity-bound lane using genuine ID facts. *)

val activate_context_lane :
  context ->
  deadline:Mtime.t ->
  owner:owner ->
  attempt ->
  checkpoint:snapshot ->
  (unit, error) result
(** Bounded completion of one exact lane/checkpoint transition. *)

val check_context_lane :
  context ->
  deadline:Mtime.t ->
  owner:owner ->
  attempt ->
  checkpoint:snapshot ->
  (unit, error) result
(** Bounded fresh local state check after remote checkpoint and ID observation.
*)

val terminalize_context_lane :
  context -> deadline:Mtime.t -> owner:owner -> attempt -> (unit, error) result
(** Close one current attempt without deleting or releasing its retained key. *)

val seal_context_lane :
  context -> deadline:Mtime.t -> key -> (unit, error) result
(** Seal this lane only after freshly checking its immutable owner identity. *)

val close_context_owner : context -> deadline:Mtime.t -> (unit, error) result
(** Seal all owner lanes durably, then close the local context. *)

val dispose_context : context -> unit
(** Closed domain/location/identity-bound wrappers. Each action opens one owned
    connection under its original budget, performs one immediate transaction,
    closes it and rechecks successful delivery. No callback or SQL is public. *)

val configure_custodied : database:string -> issuer:string -> audience:string ->
  runner_id:string -> custody:Private_custody.t -> conversion:string ->
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> (context, error) result
(** Configure only strict version-three history under current owned custody.
    The worker owns the lease until actual disposal; this context never unlocks. *)

val configure_retirement : database:string -> issuer:string -> audience:string ->
  runner_id:string -> custody:Private_custody.t -> conversion:string ->
  frontier:retirement_frontier -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (context,error) result
(** Strict v4 metadata requires a completed exact frontier and current custody.
    Every transaction freshly rechecks it and every lane path refuses retired.
    Internal orchestration must independently prove matching actual peer custody
    before supplying comparison facts; this local constructor is not that proof. *)

type pair_witness
(** Opaque fresh SQL projection produced only by the leased v4 owner context. *)
val retirement_witness : context -> deadline:Mtime.t -> (pair_witness,error) result
(** Recheck actual held custody, strict layout and durable completed frontier in
    the owned Domain/transaction before projecting one original-budget witness. *)
val witness_facts : pair_witness -> deadline:Mtime.t ->
  ((string * owner * retirement_frontier * string),error) result
(** Private UID-channel projection: configured tuple commitment, actual frontier
    current owner and context lease-cycle nonce. Extraction performs fresh owned
    SQL, custody and Domain checks; disposed, changed-owner or stale-frontier
    contexts refuse. Facts are not token or ID authority, cannot be constructed
    by callers, and refuse expired or renewed caller budgets. Peer challenge
    freshness still requires the actual server to check every request. *)

type delivery_witness
(** One-use private Worker-to-recipient proof, invalidated by every subsequent
    owned transaction and disposal; it is not reusable ID authority. *)
val retirement_delivery_witness : context -> recipient:Domain.id -> prepared:owner option ->
  deadline:Mtime.t -> (delivery_witness,error) result
(** Fresh actual owner/frontier/custody read under the original budget.
    Prepared is reserved for the exact successor takeover operation. *)
val delivery_matches_conversion : delivery_witness -> conversion:string -> bool
(** Comparison with the producer's actual retained custody conversion; not
    freshness or authority by itself. *)
val consume_delivery : delivery_witness -> now:Mtime.t -> deadline:Mtime.t ->
  ((string * owner * bool * retirement_frontier * string),error) result
(** Consume once even on refusal, in the designated recipient Domain and UID. *)
val delivery_check : delivery_witness -> now:Mtime.t -> deadline:Mtime.t -> (unit,error) result
(** Private transport revalidation before write and after possible effects;
    callers must map a post-effect failure to Unknown, never pre-effect Refused. *)

val convert_custodied : database:string -> issuer:string -> audience:string ->
  runner_id:string -> custody:Private_custody.t -> conversion:string ->
  expected:owner -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
(** Explicit guarded version-two to version-three conversion of the exact owner.
    All histories remain untouched. Peer custody/readiness belongs to the
    orchestration layer; this private primitive alone does not convert a pair. *)

type conversion_context
(** Opaque cold-only inspection context; cannot be used for lane authority. *)

val configure_conversion : database:string -> issuer:string -> audience:string ->
  runner_id:string -> custody:Private_custody.t -> conversion:string ->
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> ((conversion_context * bool),error) result
(** Explicit cold-only inspection of matching v3 or exact v2 under a lease.
    Ordinary startup never falls back or automatically reconciles. *)

val conversion_owner : conversion_context -> deadline:Mtime.t -> (owner,error) result
(** Read the preserved exact owner under current cold custody, without effects. *)

val dispose_conversion : conversion_context -> unit
(** Close cold inspection metadata in its owner Domain; worker retains lease. *)

module ColdRetirement : sig
  type t
  type witness
  val witness : t -> deadline:Mtime.t -> (witness,error)result
  (** Mint a cold observation only under actual owned custody and fresh SQL. *)
  val witness_facts : witness -> deadline:Mtime.t ->
    ((string * owner * retirement_frontier * bool * string),error)result
  (** Re-enter the original cold context and verify owner/frontier/custody and
      Domain before projection. Allows incomplete successor facts solely for
      explicit reconciliation, never normal lane authority. *)
  type delivery
  (** Distinct cold-only one-use transport proof; cannot satisfy runtime APIs. *)
  val delivery : witness -> recipient:Domain.id -> deadline:Mtime.t -> (delivery,error)result
  (** Fresh owned SQL plus shared lease/context stamps before transfer. *)
  val delivery_matches_conversion : delivery -> conversion:string -> bool
  (** Compare the actual local cold context conversion without exposing it. *)
  val consume_delivery : delivery -> now:Mtime.t -> deadline:Mtime.t ->
    ((string * owner * retirement_frontier * bool * string),error)result
  (** One-use original-budget consumption, including refusal. *)
  val delivery_check : delivery -> now:Mtime.t -> deadline:Mtime.t -> (unit,error)result
  (** Fixed cold transport guard before bytes and after possible effects. *)
  val configure : database:string -> issuer:string -> audience:string ->
    runner_id:string -> custody:Private_custody.t -> conversion:string ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (t,error) result
  (** Strict v4 cold-only context. It cannot satisfy any runtime authority API. *)
  val upgrade : database:string -> issuer:string -> audience:string ->
    runner_id:string -> custody:Private_custody.t -> conversion:string ->
    expected:owner -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
  (** Explicit exact v3 conversion under actual cold custody. Every history row
      survives; unresolved Prepared attempts refuse and readiness starts unpaired. *)
  val frontier : t -> deadline:Mtime.t -> ((retirement_frontier * bool),error) result
  (** Fresh durable frontier and pair-completion comparison facts, not readiness authority. *)
  val owner : t -> deadline:Mtime.t -> (owner,error) result
  (** Fresh exact active owner; sealed or Prepared uncertainty refuses. *)
  val predecessor : t -> deadline:Mtime.t -> key -> (retirement_predecessor,error) result
  (** Read the exact retained target without treating it as authentication authority. *)
  val usable_capacity : t -> deadline:Mtime.t -> (int,error) result
  (** Count retained nonretired keys; permanent historical growth is not compacted. *)
  val dispose : t -> unit
  (** Dispose metadata only; actual lease stays with its Domain-affine worker owner. *)
  val commit : t -> deadline:Mtime.t -> retirement -> (retirement_frontier,error) result
  (** Recompute the stable commitment, compare current owner/local predecessor
      and frontier, then persist all original operation facts atomically.
      This private local primitive is not proof of remote pair completion. *)
  val complete : t -> deadline:Mtime.t -> retirement -> (unit,error) result
  (** Complete only the exact persisted operation and current successor frontier;
      orchestration must separately demonstrate fresh matching peer custody. *)
  val history : t -> deadline:Mtime.t -> key -> (retirement option,error) result
  (** Reconstruct and recompute the original stable operation from durable facts
      after restart. Historical comparison is not an admissible lane snapshot. *)
  val pair_empty : t -> deadline:Mtime.t -> expected:owner -> (unit,error) result
  (** Initial empty-frontier completion only, with fresh exact owner comparison.
      This private primitive cannot replace the real paired readiness exchange. *)
end
