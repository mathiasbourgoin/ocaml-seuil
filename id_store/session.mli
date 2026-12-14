(** The local browser-session gate needed by [id] v0's future [whoami] endpoint.
    This module neither listens on a port nor parses an HTTP request: a service
    passes it the already-extracted opaque session handle. *)

(** A session-handle decision. Refusals contain neither a subject nor any
    persisted secret. *)
type outcome =
  | Authenticated of string
      (** The handle names a live session; the contained value is its subject.
      *)
  | Unknown  (** No session is stored under the handle's hash. *)
  | Revoked  (** The session was revoked by recovery or explicit logout. *)
  | Idle
      (** The interval since its last successful use reaches the configured idle
          limit. *)
  | Expired  (** The session's absolute lifetime has elapsed. *)
  | Invalid_idle_timeout
      (** The caller supplied a non-positive idle lifetime, so access fails
          closed. *)

val authenticate :
  Connection.t ->
  session:string ->
  now:int ->
  idle_timeout:int ->
  (outcome, Connection.error) result
(** [authenticate c ~session ~now ~idle_timeout] hashes [session] before looking
    it up. Under one immediate transaction it returns [Authenticated subject]
    only if the stored session is not revoked, its absolute expiry is later than
    [now], and [now] is strictly before [last_seen_at + idle_timeout]. A
    successful decision advances [last_seen_at] to at least [now]; every refusal
    leaves it unchanged.

    No plaintext handle is stored, returned, or given to a log callback. A
    service can use [Authenticated] as the local storage decision behind a
    future [whoami] page, but this function is not an authorization decision and
    exposes no network surface. Database failures are [Error] and never
    authenticate.

    When the same owned connection already has a write transaction, the gate
    joins it without a nested BEGIN or early COMMIT. Its touch then rolls back
    with the caller's later refusal. Standalone calls retain their immediate
    transaction and commit the touch before returning. *)

val revoke_current :
  Connection.t -> session:string -> now:int -> idle_timeout:int ->
  (outcome, Connection.error) result
(** Authenticate the supplied handle and revoke only its hashed live row in the
    same joined transaction. [Authenticated subject] means that this row was
    revoked; other decisions make no change. This storage operation does not
    authorize a browser request: its caller must join the stored CSRF and fixed
    owner on this connection before invoking it. No credentials or runner
    grants are revoked. An enclosing refusal rolls back the touch and revoke. *)
