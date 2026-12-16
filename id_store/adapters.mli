(** The id store's implementations of seuil's storage signatures: {!Seuil.CREDENTIAL_STORAGE}, {!Seuil.CHALLENGE_STORAGE},
    {!Seuil.REDEMPTION_STORAGE} and {!Seuil.ENROLMENT_GRANT_STORAGE}, over
    {!Connection}. Consumers can run seuil's conformance kits against these
    adapters.

    Every row is keyed on {!digest_bytes} of a {!Seuil.token_digest} —
    the SHA-256 of the secret, never the secret (Law #6) — and every value
    is bound to its statement, never spliced into it. Each guarded step is
    one conditional [UPDATE] decided by its change count, run through
    {!Connection.joined}: a transaction of its own when called alone, one
    step of the enclosing transaction inside [atomically]. Nothing here
    raises: a statement that fails answers a refusal its signature has —
    [None], {!Seuil.Non_atomic_storage}, {!Seuil.Storage_unavailable},
    {!Seuil.Not_consumed} or an [Error] — and never a success; the one
    exception is [Redemptions.atomically]: its failed [COMMIT] can answer
    the closure's own result, with the failure available through
    {!Redemptions.failure}. [Enrolment_grants.committed_atomically] instead
    refuses to report success until its own [COMMIT] succeeds. *)

val digest_bytes : Seuil.token_digest -> string
(** [digest_bytes d] is the 32 bytes of [d], the raw SHA-256 of the secret
    {!Seuil.hash_token} hashed, which a row is keyed on. The bytes come from
    {!Seuil.token_digest_bytes}'s explicit [digestif] serialization; no
    marshalled representation or plaintext secret is stored. *)

module Credentials : sig
  val storage :
    Connection.t ->
    (module Seuil.CREDENTIAL_STORAGE with type subject = string and type credential_ref = string)
  (** [storage c] is the credential store over [c]. A [credential_ref] is a
      row's [credential_id].

      [revoke_credential subject id] is one statement: it sets [active = 0]
      on the row [id] only while it belongs to [subject], is active, and is
      not [subject]'s last active row in [credentials] — counted across
      every method there, and only there: a browser session is a row of
      [sessions], never a login credential, so a subject's sessions neither
      count towards nor keep alive their last credential. Revoked when the
      statement changed one row; otherwise, in the same transaction,
      {!Seuil.Last_credential} when the row is [subject]'s and active, and
      {!Seuil.Not_found} when not. A transaction that cannot be run is
      {!Seuil.Non_atomic_storage}: the test and the removal were not made
      one step, so nothing was removed.

      [lookup] is a point probe on [lookup_hash], reporting a revoked row
      [Inactive]; a failed probe is [None]. [delete_expired ~before] deletes
      the rows whose [expires_at] is at or before [before], and a failure
      is {!Seuil.Storage_unavailable}. *)

  val register :
    Connection.t ->
    credential_id:string ->
    subject:string ->
    method_:string ->
    digest:Seuil.token_digest ->
    expiry:float ->
    (unit, Connection.error) result
  (** [register c ~credential_id ~subject ~method_ ~digest ~expiry] inserts
      one active credential of [subject] for [method_], found by [lookup]
      under [digest] and expiring at [expiry]. *)
end

module Challenges : sig
  val storage :
    Connection.t -> now:(unit -> int) -> (module Seuil.CHALLENGE_STORAGE with type challenge_ref = string)
  (** [storage c ~now] is the challenge store over [c]: a [challenge_ref] is
      a challenge's hash, and [consume_challenge] is
      {!Single_use.consume_with_clock} of that [Challenge] row as of [now ()] sampled
      after the SQLite write lock is acquired — the one
      guarded [UPDATE] inside [BEGIN IMMEDIATE] — {!Seuil.Consumed} only
      when it answers [Consumed], and {!Seuil.Not_consumed} for every other
      outcome and for a failure. *)
end

module Redemptions : sig
  type t
  (** One connection, and the state of the transaction [atomically] has
      open on it. *)

  include
    Seuil.REDEMPTION_STORAGE
      with type t := t
       and type credential = int
       and type registration_error = Connection.error

  val connect : Connection.t -> t
  (** [connect c] is the redemption store over [c]. *)

  val connection : t -> Connection.t
  (** [connection t] is the connection [t] was made over. *)

  val add_invitation : t -> Seuil.invitation -> (unit, Connection.error) result
  (** [add_invitation t invitation] persists one unredeemed invitation,
      keyed on {!digest_bytes} of its [token_digest]. *)

  val failure : t -> Connection.error option
  (** [failure t] is why the last [atomically] on [t] did not commit,
      [None] when it did. [atomically t f] answers [f]'s own result, the one
      shape its signature allows, so a transaction that could not be begun
      or committed is told here. When [BEGIN IMMEDIATE] fails — or [f]
      raised, and its transaction was rolled back — [f] runs (again) with
      every operation on [t] refusing — [consume_invitation] is
      [None], [register_pending_credential] an [Error] — so nothing is
      written; when [COMMIT] fails the transaction is rolled back, so
      nothing [f] wrote persists, though [f]'s [Ok] is what [atomically]
      answers. *)
end
(** [consume_invitation] is the guarded [UPDATE ... SET redeemed = 1 WHERE
    invitation_hash = ? AND redeemed = 0], and hands back the row only when
    it changed one row. [register_pending_credential] inserts one row of
    [pending_credentials] and is its [pending_id]. *)

module Enrolment_grants : sig
  type t
  (** One connection, and the state of the transaction [atomically] has
      open on it. *)

  include Seuil.ENROLMENT_GRANT_STORAGE with type t := t

  val connect : Connection.t -> t
  (** [connect c] is the enrolment-grant store over [c]. *)

  val connection : t -> Connection.t
  (** [connection t] is the connection [t] was made over. *)

  val add :
    t ->
    digest:Seuil.token_digest ->
    subject:string ->
    method_:string ->
    expires_at:string option ->
    (unit, Connection.error) result
  (** [add] writes to [main.enrolment_grants] and reads the exact digest,
      subject, method, expiry and unredeemed flag back in the same transaction.
      A temp-table shadow or a trigger that removes or changes the row is a
      typed failure. [add] preserves the concrete {!Connection.error};
      [insert] maps it to [Storage_unavailable]. *)

  val failure : t -> Connection.error option
  (** [failure t] is a best-effort diagnostic of a recent transaction,
      insert or consume error on [t]. A later operation can clear or replace
      it; callers must decide from the operation's typed result instead.
      [committed_atomically] returns [Error Storage_unavailable] for a
      transaction error rather than returning its closure's success. *)
end
(** [consume_enrolment_grant] is the guarded [UPDATE ... SET redeemed = 1
    WHERE grant_hash = ? AND redeemed = 0], handing back the stored subject,
    method and expiry exactly as inserted only when it changed one row. *)
