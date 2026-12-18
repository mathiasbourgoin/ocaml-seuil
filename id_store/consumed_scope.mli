(** Unique, digest-only single-use record for an authenticated completion.
    Call from the same immediate transaction as ceremony verification, counter
    advancement and session creation. *)

type denial = Refused
(** A duplicate scope, invalid metadata or store refusal has one outcome. *)

val unused : Connection.t -> scope_hash:string -> (unit, denial) result
(** Read only: refuse any scope already consumed. A completion still relies on
    the unique insert, since this check cannot settle a race. *)

val insert :
  Connection.t -> scope_hash:string -> key_id:string -> expires_ns:int64 ->
  (unit, denial) result
(** Insert a previously verified 32-byte scope digest. Only that digest,
    the public 16-byte key ID and an 8-byte monotonic expiry are persisted.
    The primary key refuses a replay across connections. *)
