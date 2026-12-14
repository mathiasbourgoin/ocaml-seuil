(** Supported opaque runner-local authority backed by fresh online ID observations.
    Checkpoint-first/live-ID/final-local observations are ordered, not atomic. *)
type t
type authority
type checked
type facts
type tls_profile
type error = Refused | Unavailable | Unknown | Busy | Deadline
val migrate_activation_database : sw:Eio.Switch.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  database:string -> (unit,error) result
val tls_profile : certificate_chain:X509.Certificate.t list ->
  private_key:X509.Private_key.t -> trusted_id_cas:X509.Certificate.t list ->
  id_dns_name:string -> id_certificate_sha256:string -> (tls_profile,error) result
val configure : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  id_address:Eio.Net.Sockaddr.stream -> tls:tls_profile ->
  activation_database:string -> issuer:string -> audience:string -> runner_id:string ->
  socket:string -> checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
  (t,error) result
val activate : t -> deadline:Mtime.t -> registration_id:string ->
  token:string -> resource:string -> incarnation:string -> (authority,error) result
val check : t -> deadline:Mtime.t -> authority -> (checked,error) result
val facts : authority -> facts
val checked_facts : checked -> facts
val client_id : facts -> string
val subject : facts -> string
val audience : facts -> string
val scopes : facts -> string list
val runner_id : facts -> string
val resource : facts -> string
val incarnation : facts -> string
val epoch : facts -> int64
val close : t -> deadline:Mtime.t -> (unit,error) result

module Lanes : sig
  type t
  type lane
  type authority
  type checked
  type purpose = Launch | Pty | Publish
  (** [Publish] is a separate online capability for previously sealed output.
      It does not authorize PTY access or session launch. *)
  val convert_cold : sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> activation_database:string ->
    issuer:string -> audience:string -> runner_id:string -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (unit,error) result
  (** Explicit checkpoint-first paired cold conversion/reconciliation. Both
      UID-local leases are actually held, exact owner facts and commitment join,
      and all history is preserved. Possible partial commit is Unknown; ordinary
      configure never calls this operation. No distributed atomicity is claimed. *)
  val pair_retirement_cold : sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> activation_database:string ->
    issuer:string -> audience:string -> runner_id:string -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (unit,error)result
  (** Explicit initial strict-v4 pairing only. One actual owned Worker reservation
      spans delivery mint, checkpoint RPC and local reconciliation; no upgrade,
      normal activation or automatic retry is performed. *)
  val retire_cold : key:Runner_lane_ledger.key -> sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> activation_database:string ->
    issuer:string -> audience:string -> runner_id:string -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (unit,error)result
  (** Explicit checkpoint-first permanent retirement under both actual cold
      leases. One reservation spans the original-budget paired operation;
      possible partial effects are Unknown, never automatic retry. *)
  val reconcile_retirement_cold : key:Runner_lane_ledger.key -> sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> activation_database:string ->
    issuer:string -> audience:string -> runner_id:string -> socket:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (unit,error)result
  (** Explicit reconstruction of a persisted checkpoint operation under fresh
      custody. Historical receipts cannot authorize a later current frontier. *)
  val migrate_activation_database : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t ->
    deadline:Mtime.t -> database:string -> issuer:string -> audience:string -> runner_id:string ->
    checkpoint_floor:int64 -> checkpoint_digest:string -> max_lanes:int -> (unit,error) result
  (** Explicit cold conversion only; it cannot replace a live v1 owner. *)
  val configure : sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> id_address:Eio.Net.Sockaddr.stream ->
    tls:tls_profile -> activation_database:string -> issuer:string -> audience:string -> runner_id:string ->
    max_lanes:int -> socket:string -> checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t,error) result
  (** One global owner takeover; all previous owner generations become stale.
      Capacity is immutable and must match independently provisioned checkpoint custody. *)
  val configure_custodied : sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> id_address:Eio.Net.Sockaddr.stream ->
    tls:tls_profile -> activation_database:string -> issuer:string -> audience:string -> runner_id:string ->
    max_lanes:int -> socket:string -> checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (t,error) result
  (** Strict v3 opt-in. Acquire activation custody in the owned worker before
      opening storage; join a currently guarded v3 checkpoint before takeover.
      Actual worker disposal, not a timeout return, releases the lease. *)
  val configure_retirement : sw:Eio.Switch.t ->
    [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
    mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> id_address:Eio.Net.Sockaddr.stream ->
    tls:tls_profile -> activation_database:string -> issuer:string -> audience:string -> runner_id:string ->
    max_lanes:int -> socket:string -> checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (t,error) result
  (** Strict v4 only after explicit paired cold conversion. Each checkpoint RPC
      consumes a fresh Worker-produced owner/frontier/lease delivery proof while
      retaining the same job through remote effect and owned reconciliation.
      Retired keys never regain authority; no automatic conversion or repair. *)
  val open_lane : t -> deadline:Mtime.t -> registration_id:string -> purpose:purpose ->
    resource:string -> incarnation:string -> (lane,error) result
  (** Trusted host configuration only, never browser/token-derived identity.
      Every retained key counts, including closed or sealed keys. *)
  val activate : t -> deadline:Mtime.t -> lane -> token:string -> (authority,error) result
  val check : t -> deadline:Mtime.t -> authority -> (checked,error) result
  val facts : authority -> facts
  val checked_facts : checked -> facts
  val checked_purpose : checked -> purpose
  val close_lane : t -> deadline:Mtime.t -> lane -> (unit,error) result
  val close : t -> deadline:Mtime.t -> (unit,error) result
  (** Normal owner close advances the global generation. Unknown owner
      transition seals all; unknown lane transition seals only that lane. *)
end
