(** Concrete authenticated online principal observation. No issuance capability. *)
type t
type tls_profile
type runner_mapping
type error = Refused | Unavailable | Busy | Deadline
val runner_mapping : certificate_sha256:string -> audience:string ->
  runner_id:string -> registrations:string list -> (runner_mapping,error) result
(** Bind one canonical leaf pin to one bounded runner/registration policy. *)
val tls_profile : certificate_chain:X509.Certificate.t list ->
  private_key:X509.Private_key.t -> trusted_runner_cas:X509.Certificate.t list ->
  (tls_profile,error) result
(** Explicit transport-only credentials; never token issuer private material. *)
val configure : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t ->
  deadline:Mtime.t -> database:string -> issuer:string ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> tls:tls_profile ->
  runners:runner_mapping list -> (t,error) result
(** Own the genuine local live verifier and immutable mapping generation. *)
val configure_concurrent : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t ->
  deadline:Mtime.t -> database:string -> issuer:string ->
  trusted_keys:Seuil_id_client.Token_v1.trusted_key list -> tls:tls_profile ->
  runners:runner_mapping list -> max_pending_observations:int -> (t,error) result
(** Opt-in bounded FIFO observation admission in the SAME Legacy actor.
    Capacity1–16 includes executing/draining and queued observations; invalid
    capacity refuses. Every wait retains its original request deadline, and
    queued requests recheck mapping generation/closed state before verification.
    Does not consume a lane-owner context or retry observation/transport effects. *)
val run : sw:Eio.Switch.t -> clock:_ Eio.Time.clock ->
  mono_clock:_ Eio.Time.Mono.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  t -> address:Eio.Net.Sockaddr.stream -> unit
(** Serve bounded TLS1.3 mutual-authenticated single-observation flows.
    This exact legacy signature remains unchanged. *)
val run_with_readiness : ?on_listening:(unit -> unit) -> sw:Eio.Switch.t -> clock:_ Eio.Time.clock ->
  mono_clock:_ Eio.Time.Mono.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  t -> address:Eio.Net.Sockaddr.stream -> unit
(** Serve bounded TLS1.3 mutual-authenticated, single-observation flows.
    [on_listening] runs after actual listener bind, inside protected ownership
    and before accepting a flow. A callback failure closes the owned listener,
    resets running state and preserves its primary exception/backtrace. *)
val close : t -> deadline:Mtime.t -> (unit,error) result
(** Stop admission and drain owned work and flows. *)
val replace_runner_mappings : t -> deadline:Mtime.t ->
  runner_mapping list -> (unit,error) result
(** Trusted local operator replacement; ordered invalidation, not remote atomicity. *)
