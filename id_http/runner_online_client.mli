(** Private sole concrete authenticated importer; no arbitrary flow/response adoption. *)
type t
type observation
type error = Refused | Unavailable | Unknown | Busy | Deadline
val configure : sw:Eio.Switch.t ->
  [> ([> `Generic] as 'a) Eio.Net.ty] Eio.Resource.t ->
  mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  address:Eio.Net.Sockaddr.stream -> tls:Runner_online_tls.client_profile ->
  issuer:string -> audience:string -> runner_id:string -> (t,error) result
val observe : t -> deadline:Mtime.t -> operation:Runner_online_wire.operation ->
  registration:string -> token:string -> binding_digest:string ->
  ?expected_token_identity:string -> unit -> (observation,error) result
val facts : observation -> Runner_online_wire.observation
val close : t -> unit
