(** Linux-local exclusive custody of the existing SQLite file for one live
    login service instance. The lock is advisory and uses the same inode as
    SQLite, but a separate flock namespace from SQLite's byte-range locks.
    All cooperating login instances must acquire it before clearing digests. *)

type t
type error = Busy | Refused | Unavailable | Unsupported

val acquire : string -> (t, error) result
(** Open without following a final symlink, take a nonblocking exclusive
    flock and verify that the opened file is the same regular owned inode
    at the supplied path. No file is created. *)

val check : t -> string -> (unit, error) result
(** Refuse a changed path or lost descriptor before using the database. *)

val close : t -> (unit, error) result
(** Release only from the owner Domain after closing the SQLite connection.
    Idempotent. *)
