(** Dedicated content-grant DB custody. Does not open or migrate an ID schema.
*)

type t
(** Opaque pinned nonroot owner/private/single-link location. *)

type error =
  | Refused
  | Deadline
  | Unavailable  (** Fixed custody/open errors. *)

val validate : path:string -> (t, error) result
(** Validate a pre-existing exact0600 file in private0700 parent; no creation.
*)

val owner_uid : t -> int
(** Validated kernel owner metadata, not caller-supplied identity. *)

val revalidate : t -> (unit, error) result
(** Recheck current file/ancestor/sibling custody and retained inode. *)

val open_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (Connection.t, error) result
(** Open owned connection under the unchanged original budget and revalidate.
    Refuses any schema other than the dedicated exact content-grant schema,
    inspected read-only before persistent setup. SQLite is opened through a held
    [O_NOFOLLOW] descriptor for the validated inode, not through the replaceable
    pathname. Never migrates an ID schema. On [Ok connection], ownership
    transfers to the caller, which must close it on normal return and on any
    exception from later SQL or supplied callbacks. On failed opening or
    revalidation this module closes its own handle. *)

val open_empty_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (Connection.t, error) result
(** Explicit operator provision path only: existing empty file, no creation;
    consumer must check canonical emptiness before its fixed transaction. The
    same transferred-connection close obligation as [open_before] applies. *)

val migrate_v1_to_v2_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (unit, error) result
(** Explicit cold migration of an exact v1 content-grant database. Ordinary
    {!open_before} never calls this operation and rejects v1. The migration is
    one immediate transaction and preserves every v1 approval, grant, audit and
    recovery-clock row. It seeds the lifecycle membership generation from the
    greatest retained v1 approval/grant generation (zero for an empty store),
    with the other lifecycle counters at zero. Current v2 is idempotent;
    foreign or drifted schemas are refused. *)

val schema_statements : string list
(** Fixed version-two dedicated schema statements used only by explicit
    provisioning. *)
