(** Test-only loopback HTTP edge for the typed browser routes. There is no TLS,
    proxy trust, or claim that Secure cookies work in a browser over HTTP. *)

module Make (Dependencies : Seuil_id_store.Local_login.DEPENDENCIES) : sig
  type t

  type runner_target = {alias:string;registration_id:string;runner_id:string;
    launch_scopes:string list;pty_scopes:string list;
    publish_scopes:string list;lifetime_seconds:int}
  val start_with_runner_issuance : database:string -> issuer:string -> rp_id:string ->
    host:string -> owner_subject:string -> mono_clock:(unit -> Mtime.t) -> deadline:Mtime.t ->
    context:Seuil_id_store.Runner_issuance.issuer_context ->
    client:Seuil_id_client_registry.Client_registry_v1.authenticated_confidential ->
    targets:runner_target list -> (t,unit) result
  (** Opt-in private runner profile. Retains one original five-second ingress
      budget before parsing; no passkey-add write routes are enabled. Own-session
      logout is enabled without runner-grant cascade. Late successful logout
      output becomes409 without certain-success cookie clearing. *)

  val start :
    database:string ->
    issuer:string ->
    rp_id:string ->
    host:string ->
    (t, unit) result
  (** Refuse invalid issuer/RP/bind configuration or a stale schema before a
      socket can be opened. *)

  val start_with_enrolment :
    database:string ->
    issuer:string ->
    rp_id:string ->
    host:string ->
    (t, unit) result
  (** Also require the private database location before enabling enrolment. *)

  val close : t -> unit

  val start_with_passkey_add :
    database:string ->
    issuer:string ->
    rp_id:string ->
    host:string ->
    owner_subject:string ->
    mono_clock:(unit -> Mtime.t) ->
    (t, unit) result
  (** Explicit opt-in. The same trusted monotonic callback is retained for core
      custody and original five-second ingress deadlines; no clock is read by
      pure coordinator configuration. Every request captures its deadline before
      parsing, then forwards it without renewal. Also exposes the fixed guarded
      own-session logout route; default/enrolment/onboarding remain404. *)

  val start_with_onboarding : database:string -> issuer:string -> rp_id:string ->
    host:string -> mono_clock:(unit -> Mtime.t) -> (t,unit) result
  (** Dedicated invitation profile; same trusted clock captures one5s original
      ingress budget before parsing and forwards it without renewal. *)

  val run :
    ?stop:'a Eio.Promise.t ->
    ?on_listening:(unit -> unit) ->
    clock:_ Eio.Time.clock ->
    sw:Eio.Switch.t ->
    _ Eio.Net.t ->
    t ->
    port:int ->
    'a
  (** Bind only the literal loopback address selected at [start], then serve
      until [stop] resolves. At most 32 connections are active; request parsing
      is buffered to 32 KiB and each request has a five-second deadline. A
      connection closes after 32 requests. *)
end
