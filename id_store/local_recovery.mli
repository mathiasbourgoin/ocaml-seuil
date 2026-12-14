(** The bounded host-local recovery-grant issuer.

    This is deliberately only the first recovery step: it issues one
    short-lived, passkey-only enrolment grant for a subject selected by the
    local operator.  It does not redeem that grant, register a new passkey,
    revoke an old credential, or revoke sessions; those are a later
    ceremony-bound recovery steps.

    [issue] accepts neither a principal, method nor TTL.  Its fixed policy is
    [host-operator], [passkey], and 600 seconds.  Before opening the store it
    requires a canonical, private, service-owned SQLite location, including
    its protected parent and sidecars. The plaintext grant is held only until the one [Ok]
    result after its hash and its audit row commit together. *)

val ttl_seconds : int
(** The fixed lifetime of every locally issued recovery grant: 600 seconds. *)

val audit_actor : string
(** The fixed, durable audit actor: ["host-operator"]. *)

val passkey_method : string
(** The sole method local recovery issuance permits: ["passkey"]. *)

type error =
  | Invalid_subject
      (** The selected subject was empty. *)
  | Not_database_owner
      (** The compatibility ownership check refused the private target or
          could not inspect it. New callers should use [Path_refusal]. *)
  | Schema_refusal of Schema.refusal
      (** The target is not an existing current-version store. *)
  | Unavailable of Connection.error
      (** Opening, writing or committing the store failed. *)
  | Randomness_unavailable
      (** The operating-system CSPRNG could not supply an issuance value. *)
  | Clock_refusal of Recovery_clock.error
      (** The durable recovery clock refused an invalid or backward host time,
          or could not persist the observation. *)
  | Path_refusal of Local_db.error
      (** The private pathname or SQLite sidecar gate refused the store. *)
(** A refusal or failure that never contains the plaintext grant. *)

val error_message : error -> string
(** [error_message error] is a one-line, secret-free operator message. *)

val owner_matches : database_uid:int -> caller_euid:int -> bool
(** [owner_matches ~database_uid ~caller_euid] is true exactly when the
    database file's Unix owner is the caller's effective Unix identity.  It
    is the pure part of the host identity gate, kept separate so the boundary
    has a direct, compiled proof for both matching and non-matching UIDs. *)

val database_owned_by_caller : string -> (unit, error) result
(** Compatibility projection of {!Local_db.validate_existing}: every unsafe
    path refusal maps to [Not_database_owner]. Use the richer location API for
    new operations. *)

val issue : database:string -> subject:string -> (string, error) result
(** [issue ~database ~subject] checks the private pathname gate, opens only an
    existing current-version store, then generates one fresh 32-byte secret
    from [Mirage_crypto_rng_unix.Getentropy].  Inside one [BEGIN IMMEDIATE]
    transaction it stores only its hash as an unredeemed enrolment grant and
    inserts the linked durable audit row. It first commits a separate clock
    observation, then samples again under the grant/audit write lock and
    refuses rollback relative to the persisted marker. A grant or audit
    failure rolls both functional writes back; a forward clock observation
    survives that refusal. The plaintext is returned once only after the
    grant/audit commit; a commit I/O failure has an indeterminate durable
    outcome and must not be auto-retried. The pathname gate's protection is
    limited to a different UID on a local POSIX-DAC filesystem; it does not
    defend against service-UID or privileged races. *)
