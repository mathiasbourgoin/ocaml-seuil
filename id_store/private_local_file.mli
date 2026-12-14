(** Closed private validation profiles shared by service and checkpoint storage.
    Not an installed consumer API or an arbitrary validation callback. *)
type profile = Service | Checkpoint | Content_grant
type location = { path : string; device : int; inode : int; uid : int }
type error = Invalid_path | Unsafe_path of string
type anchor
(** Pinned operator-protected permanent anchor, not a held custody lease. *)
val validate_anchor : path:string -> (anchor, error) result
(** Require canonical root-owned non-writable ancestors and a nonroot caller's
    existing private single-link regular file. Database profiles are unchanged. *)
val revalidate_anchor : anchor -> (unit, error) result
(** Recheck the same path policy and pinned device/inode/owner. *)
val anchor_path : anchor -> string
(** Private-helper input path; never an authorization or lease. *)
val anchor_matches : anchor -> Unix.stats -> bool
(** Match the actual opened descriptor's regular type, modes, owner and identity. *)
val error_message : error -> string
(** Render the existing local-file refusal category. *)
val owner_matches : database_uid:int -> caller_euid:int -> bool
(** Require the current caller to own the existing database. *)
val validate_existing : profile:profile -> path:string -> (location, error) result
(** Validate canonical existing file and ancestors under the selected closed
    profile, before SQLite can open it or recover a hot journal. *)
val revalidate : profile:profile -> location -> (location, error) result
(** Recheck the pinned UID, device and inode and the current path authority. *)
val open_existing : profile:profile -> location -> (Connection.t, error) result
(** Revalidate the location before opening an owner-Domain connection. *)

type pinned
(** An owned descriptor for the exact validated inode. *)

val open_pinned : profile:profile -> location -> (pinned, error) result
(** Open with [O_NOFOLLOW], compare descriptor custody and identity with the
    validated location, then revalidate the pathname. *)

val pinned_path : pinned -> string
(** Linux procfs path resolving through the held descriptor, never through the
    mutable original pathname. *)

val close_pinned : pinned -> unit
(** Close the held descriptor exactly once. *)
