(** The id database's versioned schema, the service's start check, and the
    migration the admin command runs.

    The database records its schema version in a one-row [schema_version] table.
    The service starts through {!open_for_service}, which opens a connection,
    compares the stored version with {!current_version} and refuses to start on
    any difference — older, newer or absent — with a message that tells the
    operator which: an older or absent schema says
    [older: run the migrate command], a newer one says
    [newer: refuse (restore/downgrade mismatch)]. Starting never migrates:
    {!migrate} is called by the [seuil-id-admin migrate] command and by nothing
    else in the service.

    Nothing here raises. *)

val current_version : int
(** The schema version this binary carries: the highest version its migrations
    reach. Version19 removes the legacy durable anonymous browser-context
    table. Version18 binds browser enrolment contexts to a sealed scope digest.
    Version17 adds unique, digest-only consumed pre-login scopes, with
    public key ID and monotonic expiry metadata. Version16 adds dedicated
    consumer onboarding invitations and operations. Version15 adds dedicated
    hash-only onboarding invitations and
    operations, with profile/time and one-pending-invitation indexes. It does
    not modify existing credentials, sessions, roles or runner rows. Version14
    adds dedicated owner-passkey-add operations and their
    one-pending-per-owner index without modifying existing keys, sessions,
    bootstrap, replacement or online activation rows. Version 13 adds online
    activation attempts and their audit, plus namespace custody generations. It
    preserves the sole existing activation floor and all legacy attempts; online
    attempts have no foreign keys to ID registration, credential or
    authorization-session rows. *)

(** Why the service refuses to start on a database, or why {!migrate} refused or
    failed. *)
type refusal =
  | Absent of { expected : int }
      (** the database has no [schema_version] table: nothing was ever migrated
          into it *)
  | Older of { stored : int; expected : int }
      (** the stored version is below {!current_version} *)
  | Newer of { stored : int; expected : int }
      (** the stored version is above {!current_version}: the database was
          written by a later binary, as after a restore or a downgrade *)
  | Malformed of string
      (** [schema_version] exists but does not hold exactly one integer version;
          the payload says what it holds *)
  | Unavailable of Connection.error
      (** the database could not be opened, set up, read or written *)

val refusal_message : refusal -> string
(** [refusal_message r] is [r] for an operator. [Absent] and [Older] carry
    [older: run the migrate command] and never the word [newer]; [Newer] carries
    [newer: refuse (restore/downgrade mismatch)] and neither the word [older]
    nor [migrate command]. *)

val check : Connection.t -> (unit, refusal) result
(** [check c] is [Ok ()] when [c]'s database stores exactly {!current_version},
    and the matching refusal otherwise. It reads and writes nothing else. *)

val check_layout : Connection.t -> (unit, refusal) result
(** Check the current version and exact canonical table/index definitions,
    including the two existing additive columns. Refuse missing, additional or
    modified objects; this read-only check never migrates or creates a store. *)

val open_for_service :
  ?busy_timeout_ms:int ->
  ?deadline:(unit -> Mtime.t) * Mtime.t ->
  string ->
  (Connection.t, refusal) result
(** [open_for_service path] is how the service starts on the database at [path].
    A missing file is [Absent], and is not created. Otherwise {!check} runs
    first through {!Connection.inspect}, before any pragma is set, and only a
    database that passes it is opened with {!Connection.open_} and checked again
    there. Optional busy timeout and absolute deadline are forwarded unchanged
    through inspection, setup and validation; defaults preserve ordinary service
    startup behavior.

    A refusal therefore writes nothing: no table, no version, and no pragma, so
    a rollback-journal database is not turned to WAL. Its file keeps its bytes
    and gains no journal, [-wal] or [-shm] file — given no other connection
    holds it open and its [-wal], if any, holds no frames yet to be
    checkpointed, which closing the inspecting connection would copy into the
    file as closing any connection does. *)

type migrated = {
  from_version : int option;  (** the version found, [None] when absent *)
  to_version : int;  (** the version written, always {!current_version} *)
}
(** What {!migrate} did. [from_version = Some current_version] means there was
    nothing to apply. *)

val migrate : Connection.t -> (migrated, refusal) result
(** [migrate c] applies, inside one [BEGIN IMMEDIATE] transaction, every
    migration above the stored version (all of them on an absent schema) and
    writes {!current_version}; any failure rolls the whole transaction back. A
    newer database is refused with [Newer] and left untouched. The admin
    command's to call, never the service's start. *)
