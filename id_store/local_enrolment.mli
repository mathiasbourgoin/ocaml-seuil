(** In-process Begin and Finish for the first passkey of a host-local recovery subject.

    This module cannot create a session. There is no CLI, browser route or
    listener. The trusted host configures one
    already-validated private SQLite location and one fixed HTTPS RP. *)

type t
(** Fixed, validated local location and RP policy. *)

type begin_result = { handle : string; challenge : string }
(** Fresh opaque 32-byte context handle and WebAuthn challenge, returned only
    after their hashes and binding have committed. Neither belongs in argv,
    environment, URL, logs or SQL diagnostics. *)

type error =
  | Invalid_configuration
  | Path_refusal of Local_db.error
  | Clock_refusal of Recovery_clock.error
  | Refused
  | Entropy_unavailable
  | Challenge_refused
  | Unavailable of Connection.error
  | Indeterminate of Connection.error
(** Secret-free categories. [Refused] deliberately does not reveal whether a
    grant, subject or context exists. [Indeterminate] means a Finish
    transaction could not confirm commit or rollback; inspect grant, challenge,
    context, credential and redemption state through a fresh connection before
    deciding whether to retry. *)

val error_message : error -> string
(** One-line, secret-free diagnostic. *)

val configure :
  Local_db.location -> rp_id:string -> origin:string -> (t, error) result
(** Bind an opaque, pre-existing private location to a deliberately narrow RP
    policy: a lower-case DNS name and the exact origin [https://<rp_id>], with
    no port/path/query. This is not a general-purpose origin parser and does
    not select a production origin. The host must set umask 077 before any
    SQLite open, as {!Local_db.open_current} documents. *)

val begin_ : t -> grant_secret:string -> (begin_result, error) result
(** Revalidate/open the private database, read the clock floor,
    then under one write lock require a live, unredeemed, passkey-only grant
    with matching local-recovery issuance audit, no migration invalidation,
    zero active passkeys for its stored subject and no live context for that
    grant. Close expired contexts, issue one RP-bound challenge and insert a
    hash-only context expiring no later than either grant or challenge. Any
    refusal/failed commit withholds both plaintext outputs. SQLite rolls back
    the functional writes when its rollback succeeds; a COMMIT or rollback I/O
    failure can leave the durable outcome indeterminate. The clock preflight
    may remain committed. The grant is not consumed by this operation. A
    caller supplies neither subject, RP nor time. *)

val begin_browser : t -> grant_secret:string -> browser:Sealed_prelogin.context ->
  mono_ns:(unit -> int64) ->
  (begin_result, error) result
(** Begin only for a valid local grant, storing the verified browser scope
    digest in the same transaction. [mono_ns] is the service-owned monotonic
    clock used to issue the sealed context; expiry is checked under the writer
    lock and again before commit. An invalid grant leaves no durable write. *)

val finish :
  t -> grant_secret:string -> context_handle:string ->
  response:Seuil.registration_response -> (string, error) result
(** Reopen the validated location and read the clock floor.
    Under one write transaction, recheck the live audited grant and its
    issuance proof, migration invalidation, exact live context and challenge
    binding, and absence of active passkeys. The scoped challenge reader
    verifies stored digest bytes, and only a successful registration ceremony
    can supply the credential inserted by the conditional first-passkey write.
    Consume the grant and challenge, close the context, insert the passkey and
    append the redemption fact in that same transaction. The returned value
    is the credential identifier only after confirmed commit; this operation
    creates no session. A transaction error has [Indeterminate] outcome and
    must not be retried automatically. *)

val finish_browser : t -> grant_secret:string -> context_handle:string ->
  response:Seuil.registration_response -> browser:Sealed_prelogin.context ->
  mono_ns:(unit -> int64) ->
  (string, error) result
(** Require the exact scope bound at Begin and insert its unique digest in
    the same transaction as the verified registration and grant redemption.
    [mono_ns] must be the clock used to issue that scope. *)
