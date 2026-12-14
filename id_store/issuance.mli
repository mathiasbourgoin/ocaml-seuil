(** Issuing the id store's secret-bearing rows, and the one-time delivery of
    their secrets.

    Each issuance draws its secret from [fresh] — the service's random
    source — stores only {!hash} of it (Law #6), and answers the secret
    itself exactly once, as its [Ok]: the one-time delivery, the only place
    the secret leaves this module. A failed issuance answers the
    {!Connection.error} alone, and the secret it drew is dropped. Every
    call, success or failure, attempts one line to [audit] naming what
    happened — and to whom, where the call is given a subject — and never
    a secret nor its hash.

    The callbacks are outside this module's control. An exception from
    [fresh] becomes [Error (Connection.Sqlite "issuance fresh callback
    raised")]. An exception from [audit] becomes [Error (Connection.Sqlite
    "issuance audit callback raised")] only when the operation otherwise
    succeeded. The exception and its text never leave this boundary. A
    failing [fresh] performs no database write, but still attempts its
    failure audit line. If both [fresh] and that audit raise, the fixed
    [fresh] error wins; likewise, if a storage operation answers [Error], a
    later audit exception cannot mask that operation error. An [audit]
    exception after an [Ok] outcome withholds that value, including a newly
    issued secret, but cannot roll back a change already committed. A caller
    receiving that error must therefore treat the durable outcome as
    indeterminate and follow the operation's recovery semantics. Nothing
    here raises. *)

val hash : string -> string
(** [hash secret] is the key a row is stored under:
    [Adapters.digest_bytes (Seuil.hash_token secret)], the 32-byte SHA-256 of
    [secret], so a row this module issues is the one seuil's storage
    signatures find. *)

val session :
  Connection.t -> audit:(string -> unit) -> fresh:(unit -> string) -> subject:string -> now:int ->
  absolute_expiry:int -> (string, Connection.error) result
(** [session c ~audit ~fresh ~subject ~now ~absolute_expiry] stores one
    browser session of [subject], created and last seen at [now]. A session
    is never a login credential: it is not a row of [credentials]. *)

val revoke_sessions :
  Connection.t -> audit:(string -> unit) -> subject:string -> (int, Connection.error) result
(** [revoke_sessions c ~audit ~subject] revokes every unrevoked session of
    [subject] — as recovery does — and is how many it revoked. *)

type revocation = {
  sessions : int;  (** the previously unrevoked stored sessions revoked *)
  refresh_families : int;  (** the previously unrevoked refresh families revoked *)
  authorization_codes : int;  (** the previously unconsumed authorization codes revoked *)
}
(** What {!revoke_all} durably made unavailable. *)

val revoke_all :
  Connection.t -> audit:(string -> unit) -> subject:string -> (revocation, Connection.error) result
(** [revoke_all c ~audit ~subject] is the host-local recovery operation for
    [subject]. In one [BEGIN IMMEDIATE] transaction it revokes every
    unrevoked stored browser session, every unrevoked refresh family, and
    every unconsumed authorization code. A code is marked explicitly revoked
    rather than consumed. It also revokes the subject's runner authorization
    sessions, credentials and registrations in that same transaction. The
    existing three return counts count browser artifacts only. Browser logout
    through [revoke_sessions] does not invoke this runner cascade.
    Any database failure rolls all sets of writes
    back; one success or failure line is attempted through [audit] only after
    that outcome, never a secret or its hash. See the module documentation
    for callback failures after a committed outcome. *)

val refresh_family :
  Connection.t -> audit:(string -> unit) -> fresh:(unit -> string) -> family_id:string -> client_id:string ->
  subject:string -> scope:string -> now:int -> expires_at:int -> (string, Connection.error) result
(** [refresh_family c ...] opens a refresh family for a registered
    [client_id] and stores its generation-0 token. *)

val rotate :
  Connection.t -> audit:(string -> unit) -> fresh:(unit -> string) -> presented:string -> now:int ->
  expires_at:int -> (Refresh.rotation * string option, Connection.error) result
(** [rotate c ~audit ~fresh ~presented ~now ~expires_at] is {!Refresh.rotate}
    of the token [presented], with the next generation drawn from [fresh]:
    the new secret is delivered — [Some] — on {!Refresh.Rotated} only. *)

val authorization_code :
  Connection.t -> audit:(string -> unit) -> fresh:(unit -> string) -> client_id:string -> subject:string ->
  redirect_uri:string -> code_challenge:string -> scope:string -> expires_at:int ->
  (string, Connection.error) result
(** [authorization_code c ...] stores one unconsumed authorization code. *)

val bearer_credential :
  Connection.t -> audit:(string -> unit) -> fresh:(unit -> string) -> credential_id:string ->
  subject:string -> expiry:float -> (string, Connection.error) result
(** [bearer_credential c ...] stores one active ["bearer"] credential of
    [subject] through {!Adapters.Credentials.register}, found by
    {!Seuil.bearer_authenticate} under the secret delivered. *)

val enrolment_grant :
  Connection.t -> audit:(string -> unit) -> fresh:(unit -> string) -> subject:string -> method_:string ->
  expires_at:string option -> (string, Connection.error) result
(** [enrolment_grant c ...] stores one unredeemed enrolment grant through
    {!Adapters.Enrolment_grants.add}, for {!Seuil.redeem_enrolment_grant} to
    redeem once. *)
