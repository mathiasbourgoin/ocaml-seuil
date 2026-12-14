(** Private durable composition; public authority is sealed by Runner_authority. *)
type t
type error = Refused | Unavailable | Unknown | Busy | Deadline
val configure : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string -> runner_id:string ->
  registry:Seuil_id_client_registry.Client_registry_v1.t ->
  signing_key:Mirage_crypto_ec.Ed25519.priv ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> socket:string ->
  checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t,error) result
val configure_verifier : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string -> runner_id:string ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> socket:string ->
  checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t,error) result
(** Own a public-key-only verification context in the same private worker. *)
val activate : t -> deadline:Mtime.t -> registration_id:string -> runner_id:string ->
  token:string -> resource:string -> incarnation:string -> (unit,error) result
(** Real verified credential, authenticated checkpoint CAS, ACTIVE commit and
    final ordered checkpoint/live observations. Unknown never auto-retries.
    An unresolved PREPARED attempt remains sealed; no operator recovery here. *)
val check : t -> deadline:Mtime.t -> (unit,error) result
(** Yielding private stage check, never a non-yielding consumer predicate. *)
type evidence
(** Actual final verified principal plus exact owned activation attempt, kept
    opaque even within the public facade. Never made from unit success. *)
val activate_evidence : t -> deadline:Mtime.t -> registration_id:string -> runner_id:string ->
  token:string -> resource:string -> incarnation:string -> (evidence,error) result
val check_evidence : t -> deadline:Mtime.t -> evidence -> (evidence,error) result
(** Reject a foreign context or replaced attempt; perform fresh checkpoint-first
    observations and retain the actual final check_activation principal. *)
val subject : evidence -> string
(** Exact verified delegator. *)
val client_id : evidence -> string
(** Exact client identifier of the retained final verified principal. *)
val audience : evidence -> string
val scopes : evidence -> string list
val runner_id : evidence -> string
val resource : evidence -> string
val incarnation : evidence -> string
val epoch : evidence -> int64
val close : t -> deadline:Mtime.t -> (unit,error) result
(** Dispose even when ordinary close refuses an unresolved PREPARED attempt;
    never terminalize that attempt as an implicit recovery. *)
