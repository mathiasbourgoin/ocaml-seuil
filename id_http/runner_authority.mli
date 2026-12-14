(** Checked durable runner authority. Facts are historical comparison data, not
    reusable permission. No endpoint or deployment is activated by this API. *)
type t
type authority
type checked
type facts
type error = Refused | Unavailable | Unknown | Busy | Deadline
val configure : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string -> runner_id:string ->
  registry:Seuil_id_client_registry.Client_registry_v1.t ->
  signing_key:Mirage_crypto_ec.Ed25519.priv ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> socket:string ->
  checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t,error) result
(** Own one private worker context; trusted configuration does not grant scope. *)
val configure_verifier : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string -> runner_id:string ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> socket:string ->
  checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t,error) result
(** Own a verification-only worker context using explicit public keys, with no
    signing key or confidential registry. Local DB joins are not distributed
    freshness; trusted-key list order retains Token_v1's first-kid semantics. *)
val activate : t -> deadline:Mtime.t -> registration_id:string -> runner_id:string ->
  token:string -> resource:string -> incarnation:string -> (authority,error) result
(** Mint only after real signed/live verification, committed checkpoint CAS,
    ACTIVE commit and final ordered checks. Unknown never automatically retries. *)
val check : t -> deadline:Mtime.t -> authority -> (checked,error) result
(** Fresh authenticated checkpoint read, then final live/ACTIVE join. These are
    ordered observations, not an atomic cross-store snapshot. Reject foreign or
    superseded handles. Each consumer action must check anew under its deadline. *)
val facts : authority -> facts
(** Immutable historical projections; no secret/token or authority constructor. *)
val checked_facts : checked -> facts
(** Facts of this completed observation only, never permission for another call. *)
val subject : facts -> string
(** Exact verified delegator. *)
val client_id : facts -> string
(** Exact signed and live-checked client identifier of this historical
    observation. Not permission for a later call. *)
val audience : facts -> string
(** Exact verified audience. *)
val scopes : facts -> string list
(** Exact verified issued scopes, without expansion. *)
val runner_id : facts -> string
(** Exact verified runner. *)
val resource : facts -> string
(** Trusted resource bound into the committed activation. *)
val incarnation : facts -> string
(** Trusted incarnation bound into the committed activation. *)
val epoch : facts -> int64
(** Positive durable activation floor; comparison data only. *)
val close : t -> deadline:Mtime.t -> (unit,error) result
(** Dispose this owned context, without floor reset or PREPARED recovery.
    Closing an attachment must not dispose a shared service context. *)
