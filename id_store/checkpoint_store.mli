(** Private checkpoint-process persistence. Values are comparison facts only. *)
type t
type snapshot = { floor : int64; digest : string }
type error = Refused | Unavailable | Unknown | Sealed
val configure : database:string -> issuer:string -> audience:string ->
  runner_id:string -> (t, error) result
(** Open only an existing exact-profile checkpoint with the configured identity;
    pin its location and creating Domain. Never initialize or reconcile it. *)
val read : t -> (snapshot, error) result
(** Revalidate location and schema, then read comparison facts in the owner Domain.
    Facts alone are not activation authority. *)
val advance : t -> expected:snapshot -> digest:string -> (snapshot, error) result
(** Compare the exact predecessor and commit one strictly newer floor before
    returning it. Ambiguous commit returns [Unknown], never a success snapshot. *)
val close : t -> unit
(** Dispose the owner-Domain handle. Foreign-Domain calls do not alter custody. *)

module Lanes : sig
  type t
  type owner = { generation : int64; digest : string; max_lanes : int }
  type lane = { owner_generation : int64; key : string; floor : int64; digest : string }
  type error = Refused | Busy | Unavailable | Unknown | Sealed

  val provision_empty_custodied : database:string -> issuer:string ->
    audience:string -> runner_id:string -> max_lanes:int -> custody:Private_custody.t ->
    conversion:string -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
  (** Explicit direct strict-v3 initialization of a precreated canonical empty
      checkpoint under real custody. Predicate, schema and rows share one immediate
      transaction; repeat/foreign/partial stores refuse without reset. No peer pair
      authority or owner takeover. Possible commit/postcommit failure is Unknown;
      caller retains custody through connection disposal. *)

  val migrate_cold : database:string -> issuer:string -> audience:string ->
    runner_id:string -> expected:snapshot -> max_lanes:int ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
  (** Explicit conversion of an existing version-one checkpoint with the exact
      supplied predecessor. Never automatic, never resets its historical floor.
      The caller must separately establish cold local custody. *)

  val configure : database:string -> issuer:string -> audience:string ->
    runner_id:string -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (t,error) result
  val read_owner : t -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (owner,error) result
  val advance_owner : t -> expected:owner -> digest:string ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (owner,error) result
  (** Owner-wide CAS increments the generation. It does not delete retained
      lane keys, reset their floors, or release capacity. *)
  val read_lane : t -> owner:owner -> key:string ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (lane,error) result
  (** Exact owner comparison is fresh in the same transaction. An unseen key
      reports floor zero without retaining it or freeing any other key. *)
  val advance_lane : t -> owner:owner -> expected:lane -> digest:string ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (lane,error) result
  (** Owner check, retained-capacity admission and lane CAS are one immediate
      transaction. Unknown lane mutation is not proof of failure or absence. *)
  val close : t -> unit
  val configure_custodied : database:string -> issuer:string -> audience:string ->
    runner_id:string -> custody:Private_custody.t -> conversion:string ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (t,error) result
  (** Strict version-three configuration under a worker-owned current lease.
      Closing the store does not release that lease before worker disposal. *)
  val configure_retirement : database:string -> issuer:string -> audience:string ->
    runner_id:string -> custody:Private_custody.t -> conversion:string ->
    frontier:(int64 * string) -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (t,error) result
  (** Strict v4 runtime metadata pins an exact completed frontier and freshly
      rechecks it before every owner/lane action. The internal orchestration must
      first establish matching actual activation custody/frontier; ordinary
      caller-supplied comparison facts are not pair authority. *)
  val convert_custodied : database:string -> issuer:string -> audience:string ->
    runner_id:string -> custody:Private_custody.t -> conversion:string -> expected:owner ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
  (** Explicit exact-owner version-two conversion preserving every history row.
      Pair readiness/conversion belongs to the guarded orchestration layer. *)
  type conversion_context
  (** Opaque cold-only state, not a context accepted by owner/lane mutations. *)
  val configure_conversion : database:string -> issuer:string -> audience:string ->
    runner_id:string -> custody:Private_custody.t -> conversion:string ->
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> ((conversion_context * bool),error) result
  (** Cold-only inspection: true means existing matching v3, false exact v2.
      Other layouts/errors never fall back. Ordinary startup never calls this. *)
  val conversion_owner : conversion_context -> now:(unit -> Mtime.t) ->
    deadline:Mtime.t -> (owner,error) result
  (** Read preserved owner facts under the held cold lease, without mutation. *)
  val dispose_conversion : conversion_context -> unit
  (** Dispose only cold metadata; worker owns actual lease release. *)

  module ColdRetirement : sig
    type context
    type predecessor = { retained:bool; floor:int64; digest:string }
    type frontier = { sequence:int64; digest:string }
    type operation
    val operation : key:string -> owner:owner -> frontier:frontier ->
      local:predecessor -> checkpoint:predecessor -> nonce:string -> (operation,error) result
    (** Stable original operation, not authority. Excludes ephemeral challenges,
        binds both actual predecessors and refuses two absent target records. *)
    val facts : operation -> string * frontier
    (** Durable commitment and successor frontier comparison facts. *)
    val original : operation -> owner * frontier * predecessor * predecessor * string
    (** Original persisted comparison facts for explicit restart reconciliation;
        never a current owner, readiness or lane authority projection. *)
    val configure : database:string -> issuer:string -> audience:string ->
      runner_id:string -> custody:Private_custody.t -> conversion:string ->
      now:(unit -> Mtime.t) -> deadline:Mtime.t -> (context,error) result
    (** Strict v4 cold-only context; not a normal owner/lane mutation handle. *)
    val upgrade : database:string -> issuer:string -> audience:string ->
      runner_id:string -> custody:Private_custody.t -> conversion:string -> expected:owner ->
      now:(unit -> Mtime.t) -> deadline:Mtime.t -> (unit,error) result
    (** Explicit exact v3 conversion preserving every old row; starts unpaired. *)
    val owner : context -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (owner,error) result
    (** Fresh configured owner comparison under the held cold lease. *)
    val frontier : context -> now:(unit -> Mtime.t) -> deadline:Mtime.t ->
      ((frontier * bool),error) result
    (** Fresh durable frontier and local completion bit, never peer authority. *)
    val predecessor : context -> key:string -> now:(unit -> Mtime.t) ->
      deadline:Mtime.t -> (predecessor,error) result
    (** Retired refuses; an unretained key returns canonical zero without retention. *)
    val usable_capacity : context -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> (int,error) result
    (** Count nonretired checkpoint rows, independently of activation retained count. *)
    val commit : context -> now:(unit -> Mtime.t) -> deadline:Mtime.t ->
      operation -> (frontier,error) result
    (** Recompute exact operation and current owner/checkpoint predecessor before
        permanent marker and incomplete frontier commit. Remote facts require
        independent orchestration validation; historical success is not readiness. *)
    val complete : context -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> operation -> (unit,error) result
    (** Complete only the exact persisted marker and current successor frontier. *)
    val pair_empty : context -> now:(unit -> Mtime.t) -> deadline:Mtime.t -> expected:owner -> (unit,error) result
    (** Initial empty-frontier local completion; never replaces paired lease proof. *)
    val history : context -> key:string -> now:(unit -> Mtime.t) ->
      deadline:Mtime.t -> (operation option,error) result
    (** Reconstruct and verify the immutable persisted operation after restart.
        This historical fact is not current-frontier or authority evidence. *)

    val dispose : context -> unit
    (** Metadata disposal only, without releasing the worker-owned actual lease. *)
  end
end
