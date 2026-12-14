(** Host-local, pre-existing SQLite location for recovery operations.

    This pathname gate protects against a different Unix UID on a local
    POSIX-DAC filesystem. It does not protect against the service UID, root,
    mount-namespace changes, or a filesystem without local DAC semantics.
    The private parent, not a pre/post inode comparison alone, excludes a
    different UID from replacing the database or its WAL siblings. *)

type location
(** An absolute, component-checked database pathname. *)

type error =
  | Invalid_path
  | Unsafe_path of string
  | Schema_refusal of Schema.refusal
(** A refused location/open. [Unsafe_path] contains no secret. *)

val validate_existing : path:string -> (location, error) result
(** Refuse relative/noncanonical paths, symlinked or writable ancestors,
    a non-private parent, an absent/insecure database, or insecure existing
    [-journal]/[-wal]/[-shm] siblings. A hot rollback journal is checked
    before SQLite's inspection may replay it. No database is created or
    migrated. *)

val open_current : ?busy_timeout_ms:int -> ?deadline:((unit -> Mtime.t) * Mtime.t) -> location -> (Connection.t, error) result
(** Optional operation-owned lock budget is forwarded unchanged through
    schema inspection and setup; no configured persistent service connection
    receives a deadline implicitly. Default startup behavior is unchanged. *)
(** Revalidate immediately before opening a current-version store; compare
    the database's device/inode before and after SQLite's inspection/open,
    verify its siblings again, and close/refuse on mismatch. This library
    function does not mutate the process-wide umask: the host process must
    set a restrictive umask before any SQLite open. The private parent still
    excludes other UIDs, and an insecure newly-created sibling is refused
    after opening. *)

val error_message : error -> string
(** One-line operator message. *)

val owner_matches : database_uid:int -> caller_euid:int -> bool
(** The UID equality used by the actual path gate; exposed so a compiling
    source-removal mutant proves its refusal, not merely a detached helper. *)
