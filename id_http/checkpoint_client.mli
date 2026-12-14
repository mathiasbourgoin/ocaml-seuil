(** Service-private authenticated checkpoint observations, not activation authority. *)
type t
type observation
type error = Refused | Unavailable | Unknown
val configure : [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> socket:string ->
  checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
  issuer:string -> audience:string -> runner_id:string -> (t, error) result
val read : t -> deadline:Mtime.t -> (observation, error) result
val advance : t -> deadline:Mtime.t -> expected:observation -> digest:string ->
  (observation, error) result
val facts : observation -> int64 * string
(** Ordinary comparison projection; no constructor or token/secret getter. *)

module Lanes : sig
  type error=Refused|Unavailable|Unknown|Busy
  type t
  type owner
  type lane
  val configure : [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    issuer:string -> audience:string -> runner_id:string -> (t,error) result
  val configure_custodied : [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    issuer:string -> audience:string -> runner_id:string -> conversion:string -> (t,error) result
  (** Only strict version-three replies under the configured conversion join.
      A version-two peer cannot satisfy guarded readiness. *)
  val configure_retirement : [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int -> issuer:string ->
    audience:string -> runner_id:string -> conversion:string -> (t,error) result
  (** Strict v4 readiness is comparison-only. Each operation subsequently needs
      a fresh one-use actual Worker delivery proof under its original deadline. *)
  val retirement_frontier : t -> Checkpoint_wire.Retirement.frontier option
  (** Startup comparison only; the peer freshly checks it on every operation. *)
  val read_owner : ?witness:Runner_lane_ledger.delivery_witness -> t -> deadline:Mtime.t -> (owner,error) result
  val advance_owner : ?witness:Runner_lane_ledger.delivery_witness -> t -> deadline:Mtime.t -> expected:owner -> digest:string -> (owner,error) result
  val read_lane : ?witness:Runner_lane_ledger.delivery_witness -> t -> deadline:Mtime.t -> owner:owner -> key:string -> (lane,error) result
  val advance_lane : ?witness:Runner_lane_ledger.delivery_witness -> t -> deadline:Mtime.t -> expected:lane -> digest:string -> (lane,error) result
  val owner_facts : owner -> Checkpoint_wire.Lanes.owner
  val lane_facts : lane -> Checkpoint_wire.Lanes.lane
end

module ColdRetirement : sig
  type error=Refused|Unavailable|Unknown
  type t
  type observation
  type proposal
  val configure : [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    issuer:string -> audience:string -> runner_id:string -> conversion:string -> (t,error)result
  (** Explicit strict-v4 cold peer; legacy replies cannot satisfy its grammar. *)
  val inspect : t -> deadline:Mtime.t -> key:string -> (observation,error)result
  (** Fresh owned peer observation; not authority or capacity reservation. *)
  val facts : observation -> Checkpoint_wire.Retirement.response
  (** Ordinary current comparison projection under the client's configured tuple. *)
  val recover : t -> deadline:Mtime.t -> key:Runner_lane_ledger.key -> (proposal,error)result
  (** Explicit persisted checkpoint operation reconstruction under a fresh peer
      lease. Historical facts are not current paired readiness or authority. *)
  val local_operation : t -> proposal -> key:Runner_lane_ledger.key ->
    (Runner_lane_ledger.retirement,error)result
  (** Recompute the complete original operation from the durable receipt. *)
  val same_lease : observation -> observation -> bool
  (** Compare actual peer challenge within the same private client context. *)
  val propose : t -> deadline:Mtime.t -> expected:observation ->
    key:Runner_lane_ledger.key -> owner:Runner_lane_ledger.owner ->
    local:Runner_lane_ledger.retirement_predecessor -> nonce:string -> (proposal,error)result
  (** Construct the stable operation only after a fresh matching peer inspection.
      Authoritative SQL commit independently recomputes all supplied facts. *)
  val commit : t -> deadline:Mtime.t -> proposal -> (observation,error)result
  (** Possible remote mutation with uncertain output classified Unknown. *)
  val commit_delivered : t -> deadline:Mtime.t -> proposal ->
    delivery:Runner_lane_ledger.ColdRetirement.delivery -> (observation,error)result
  (** Worker-owned variant binds actual local conversion, active owner and
      completed predecessor frontier before bytes. The reservation must remain
      held until local reconciliation; possible-effect invalidation is Unknown. *)
  val recover_local : t -> deadline:Mtime.t -> key:Runner_lane_ledger.key ->
    Runner_lane_ledger.retirement -> (proposal,error)result
  (** Reconstruct an activation-only persisted operation only against the exact
      fresh checkpoint predecessor. No new nonce or frontier is substituted. *)
  val commit_reconciled_delivered : t -> deadline:Mtime.t -> proposal ->
    delivery:Runner_lane_ledger.ColdRetirement.delivery -> (observation,error)result
  (** Explicit local-only recovery may carry the exact incomplete local successor.
      The owned orchestrator must first read and match its durable operation. *)
  val pair_initial : t -> deadline:Mtime.t -> expected:observation ->
    witness:Runner_lane_ledger.ColdRetirement.witness -> (observation,error)result
  (** Explicit initial empty-frontier completion using fresh actual activation
      custody. The caller must complete and reobserve the local pair afterward. *)
  val pair_initial_delivered : t -> deadline:Mtime.t -> expected:observation ->
    delivery:Runner_lane_ledger.ColdRetirement.delivery -> (observation,error)result
  (** Same operation with a one-use proof minted in the actual owned Worker
      for this recipient Domain; extraction never runs foreign SQL. *)
  val pair : t -> deadline:Mtime.t -> proposal -> expected:observation ->
    witness:Runner_lane_ledger.ColdRetirement.witness -> (observation,error)result
  (** Explicit completion requires fresh actual activation cold custody/SQL
      evidence bound to the owner, successor frontier and original deadline.
      It never automatically reconciles or grants normal runtime readiness. *)
  val pair_delivered : t -> deadline:Mtime.t -> proposal -> expected:observation ->
    delivery:Runner_lane_ledger.ColdRetirement.delivery -> (observation,error)result
  (** Worker-minted variant; the reservation remains owned by the orchestrator. *)
end

module Cold : sig
  type error = Refused | Unavailable | Unknown
  type t
  type observation
  val configure : [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    issuer:string -> audience:string -> runner_id:string -> conversion:string -> (t,error) result
  (** Explicit cold-only peer; checks the complete retained tuple and commitment. *)
  val inspect : t -> deadline:Mtime.t -> (observation,error) result
  (** Read fresh held-custody readiness under the caller's original deadline. *)
  val commit : t -> deadline:Mtime.t -> expected:observation -> (observation,error) result
  (** Context-owned predecessor and challenge; uncertain delivery is Unknown. *)
  val owner_facts : observation -> Checkpoint_wire.Lanes.owner
  (** Ordinary full predecessor comparison, not authority. *)
  val converted : observation -> bool
  (** Whether the strict peer reports a completed version-three conversion. *)
  val same_lease : observation -> observation -> bool
  (** Opaque same-context fresh-challenge comparison. A restarted peer cannot
      satisfy final delivery using only unchanged durable owner facts. *)
end
