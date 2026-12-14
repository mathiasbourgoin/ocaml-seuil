(** Non-installed checkpoint server; no serving initialization/reset or callback. *)
type t
val configure : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  database:string -> issuer:string -> audience:string -> runner_id:string ->
  checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t, unit) result
val close : t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> (unit,unit) result
val serve : clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
  t -> _ Eio.Net.stream_socket -> unit
val run : ?stop:'a Eio.Promise.t -> ?on_listening:(unit -> unit) ->
  clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
  sw:Eio.Switch.t -> t -> path:string -> (unit, unit) result

module Lanes : sig
  type t
  val configure : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
    database:string -> issuer:string -> audience:string -> runner_id:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int -> (t,unit) result
  val configure_custodied : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
    database:string -> issuer:string -> audience:string -> runner_id:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (t,unit) result
  (** Opt-in strict v3 service. The worker acquires before opening storage and
      retains custody until actual disposal, including after close timeout. *)
  val configure_retirement : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
    database:string -> issuer:string -> audience:string -> runner_id:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (t,unit) result
  (** Strict v4 only: fresh completed frontier and actual owned custody;
      every request joins the current checkpoint lease challenge and operation-
      specific activation owner proof. No legacy fallback or conversion. *)
  val close : t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> (unit,unit) result
  val serve : clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
    t -> _ Eio.Net.stream_socket -> unit
  val run : ?stop:'a Eio.Promise.t -> ?on_listening:(unit -> unit) ->
    clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
    sw:Eio.Switch.t -> t -> path:string -> (unit,unit) result
  (** Legacy serving contract, including its original close-result policy. *)
  val run_with_shutdown_deadline : ?stop:'a Eio.Promise.t ->
    ?on_listening:(unit -> unit) -> shutdown_deadline:(unit -> Mtime.t) ->
    clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
    sw:Eio.Switch.t -> t -> path:string -> (unit,unit) result
  (** Serve using genuine owned cleanup with the caller's cached original
      shutdown deadline. Cleanup refusal returns [Error ()]; it does not imply
      custody release. Primary callback failures/backtraces survive cleanup.
      The caller must never renew the deadline on repeated cleanup. *)
end

module ColdRetirement : sig
  type t
  val configure : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
    database:string -> issuer:string -> audience:string -> runner_id:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (t,unit)result
  (** Explicit cold-only strict v4 service after trusted conversion; no fallback
      or normal authority path. Actual worker disposal owns custody release. *)
  val close : t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> (unit,unit)result
  (** Deadline does not release the worker's custody before real drain. *)
  val serve : clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
    t -> _ Eio.Net.stream_socket -> unit
  (** Authenticate the configured UID channel, check current lease challenge,
      and recompute operation facts inside authoritative owned transactions. *)
  val run : ?stop:'a Eio.Promise.t -> ?on_listening:(unit -> unit) ->
    clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t -> sw:Eio.Switch.t ->
    t -> path:string -> (unit,unit)result
  (** Bounded cold exchange on the existing private socket; no runtime grants. *)
end

module Cold : sig
  type t
  val configure : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
    database:string -> issuer:string -> audience:string -> runner_id:string ->
    checkpoint_uid:int -> service_uid:int -> channel_gid:int ->
    anchor:string -> conversion:string -> (t,unit) result
  (** Explicit cold-only service; owns actual UID-local custody before inspecting
      either preserved v2 or matching v3. Never serves ordinary authority actions. *)
  val close : t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> (unit,unit) result
  (** Actual worker disposal releases custody; timeout does not release it early. *)
  val serve : clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
    t -> _ Eio.Net.stream_socket -> unit
  (** Strict conversion and fresh challenge on the existing authenticated UID channel. *)
  val run : ?stop:'a Eio.Promise.t -> ?on_listening:(unit -> unit) ->
    clock:_ Eio.Time.clock -> mono_clock:_ Eio.Time.Mono.t ->
    sw:Eio.Switch.t -> t -> path:string -> (unit,unit) result
  (** Run only the explicit cold endpoint and drain the owned worker on shutdown. *)
end
