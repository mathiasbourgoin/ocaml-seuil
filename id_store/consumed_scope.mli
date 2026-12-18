(** Unique, digest-only single-use record for an authenticated completion.
    Call from the same immediate transaction as ceremony verification, counter
    advancement and session creation. *)

type denial = Refused
(** A duplicate scope, invalid metadata or store refusal has one outcome. *)

val unused : Connection.t -> scope_hash:string -> (unit, denial) result
(** Read only: refuse any scope already consumed. A completion still relies on
    the unique insert, since this check cannot settle a race. *)

val key_id_absent : Connection.t -> key_id:string -> (unit, denial) result
(** Fail closed if a new service key identifier collides with any retained
    digest from an older instance. Called under exclusive startup custody. *)

val clear_on_start : Connection.t -> (unit, denial) result
(** After a new in-memory keyring has been created, remove records from the
    previous service instance in committed batches of at most 256. All rows
    must be gone before startup returns; a deadline failure leaves the service
    unavailable, and a later startup can continue from committed batches. *)

val insert :
  Connection.t -> scope_hash:string -> key_id:string -> expires_ns:int64 ->
  (unit, denial) result
(** Insert a previously verified 32-byte scope digest. Only that digest,
    the public 16-byte key ID and an 8-byte monotonic expiry are persisted.
    The primary key refuses a replay across connections. *)

val insert_with_purge :
  Connection.t -> scope_hash:string -> key_id:string -> expires_ns:int64 ->
  now_ns:int64 -> (unit, denial) result
(** In an existing completion transaction, refuse a scope at or past its
    exclusive expiry, remove older expired digests, then insert. The cutoff
    uses unsigned monotonic nanoseconds encoded as big-endian blobs. *)
