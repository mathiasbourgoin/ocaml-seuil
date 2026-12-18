(** Transport-independent browser login and opt-in enrolment routes. The HTTP
    adapter supplies strictly parsed headers and fields, enforces its body
    limit, and binds a literal loopback socket. This module does not listen or
    prove browser Secure-cookie usability. *)

type request = {
  method_ : string;
  path : string;
  headers : (string * string) list;
  fields : (string * string) list;
  body_bytes : int;
}
(** [fields] are already decoded exactly once by a strict transport parser.
    Repeated occurrences remain repeated; the route rejects them. *)

type response = {
  status : int;
  headers : (string * string) list;
  body : string;
}

val valid_configuration : issuer:string -> rp_id:string -> host:string -> bool
(** Accept only a canonical absolute HTTPS origin with no trailing slash, path,
    query or fragment, whose DNS host is exactly the RP ID, and a literal
    [127.0.0.1] or [::1] bind address. Exact host is a deliberate fail-closed
    subset of WebAuthn's suffix rule until a public-suffix library is selected.
    No proxy headers or DNS resolution influence this decision. *)

module Make (Dependencies : Local_login.DEPENDENCIES) : sig
  type t

  type runner_target = { alias : string; registration_id : string; runner_id : string;
    launch_scopes : string list; pty_scopes : string list;
    publish_scopes : string list; lifetime_seconds : int }
  (** Immutable host-selected binding and the two closed scope sets.
      Browser fields select an alias and kind, never these authorization values. *)

  val start_with_runner_issuance : database:string -> issuer:string -> rp_id:string ->
    host:string -> owner_subject:string -> mono_clock:(unit -> Mtime.t) -> deadline:Mtime.t ->
    context:Runner_issuance.issuer_context ->
    client:Seuil_id_client_registry.Client_registry_v1.authenticated_confidential ->
    targets:runner_target list -> (t,unit) result
  (** Explicit private host profile with at most two immutable aliases. Reuses
      the sealed owner session-context gate without enabling passkey-add writes.
      Context and browser database/origin must match; no migration or issuance
      is performed by configuration. Also enables fixed POST /session/logout
      with stored own-session CSRF; it does not revoke issued runner grants. *)

  val start :
    database:string ->
    issuer:string ->
    rp_id:string ->
    host:string ->
    (t, unit) result
  (** Start only the existing login and whoami browser facade. *)

  val start_with_enrolment :
    database:string ->
    issuer:string ->
    rp_id:string ->
    host:string ->
    (t, unit) result
  (** Also require the private existing-database gate before any SQLite open and
      expose the guarded first-passkey routes. *)

  val start_with_passkey_add :
    database:string ->
    issuer:string ->
    rp_id:string ->
    host:string ->
    owner_subject:string ->
    mono_clock:(unit -> Mtime.t) ->
    (t, unit) result
  (** Explicitly enable authenticated second-passkey routes and fixed JSON POST
      /session/context. Successful ordinary login also sets a paired HttpOnly
      CSRF cookie; default profiles remain unchanged. Context requires exact
      Origin, X-ID-Session-Context:1, empty JSON fields and the original ingress
      deadline. It returns only checked CSRF, no-store, without Set-Cookie or
      issuance. Old sessions lacking the cookie require explicit ordinary login.
      Context may touch session last_seen and Recovery_clock under that budget.
      POST /session/logout additionally requires X-ID-Session-Logout:1 and the
      sole JSON field [csrf] matching the paired cookie. Only confirmed durable
      revocation clears both cookies; late/possible commit returns409 without
      claiming success. Legacy, enrolment and onboarding profiles retain404.
  *)

  val handle : ?deadline:Mtime.t -> t -> request -> response
  val start_with_onboarding : database:string -> issuer:string -> rp_id:string ->
    host:string -> mono_clock:(unit -> Mtime.t) -> (t,unit) result
  (** Default-off dedicated invitation registration profile. Fixed page creates
      its own sealed browser context without a database write. POST requires
      exact Origin, X-ID-Onboarding:1, strict JSON and own cookie/CSRF before any
      invitation/subject lookup. The JavaScript page submits with fetch;
      [form-action 'none'] blocks native submission, and the form explicitly
      uses POST as a fallback so an invitation cannot enter a URL if scripting
      or CSP support fails. Registration creates no session or role. *)

  val start_with_consumer_onboarding :
    database:string -> issuer:string -> rp_id:string -> host:string ->
    profile:string -> mono_clock:(unit -> Mtime.t) -> (t, unit) result
  (** Opt-in consumer-admission profile over an existing migrated database.
      Reuses the same sealed context, Origin, framing, strict JSON, cookie/CSRF and
      one-use WebAuthn routes as [start_with_onboarding]. The caller must issue
      an invitation through [Consumer_onboarding.issue] after its own admission
      decision and durable subject mapping; this facade issues none. It creates
      no session, role or resource authority. The operator profile is unchanged. *)
  (** Login and whoami, plus opt-in GET /enrolment, its same-origin script, and
      JSON POST /enrolment/begin and /enrolment/finish. Fixed public errors hide
      secrets. Enrolment form/script/fetch URLs are document-relative, supporting
      /enrolment and a consumer-mounted /consumer/enrolment without changing route
      names, Origin/RP ID checks or cookie attributes. Trailing-slash entry pages
      are not supported; the consumer owns prefix dispatch. *)

  val close : t -> unit
end
