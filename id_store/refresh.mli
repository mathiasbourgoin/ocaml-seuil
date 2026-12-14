(** Refresh-token rotation with reuse detection.

    A rotation is one [BEGIN IMMEDIATE] transaction ({!Connection.immediate})
    whose first statement is the guarded consumption
    [UPDATE refresh_tokens SET consumed_at = now WHERE token_hash = ? AND
    consumed_at IS NULL AND expires_at > now] of a token whose family is not
    revoked. When it changed exactly one row, the family's next generation is
    issued in the same transaction and the rotation is {!Rotated}. When it
    changed none, a [SELECT] in the same transaction says why, and a token
    already consumed is a reuse: its whole family is revoked there and then,
    so neither the reused token nor any generation issued from it refreshes
    again.

    Two connections rotating the same token are serialised by the write lock
    [BEGIN IMMEDIATE] takes: exactly one is {!Rotated}, and the other finds
    the token consumed and revokes the family. Nothing here raises. *)

type rotation =
  | Rotated  (** this call consumed the token and issued the next generation *)
  | Reuse_detected  (** the token was already consumed: its family is now revoked *)
  | Family_revoked  (** the token's family was already revoked: nothing changed *)
  | Expired  (** the token is unconsumed but its [expires_at] is not after [now] *)
  | Unknown  (** no token has this hash *)
(** What one rotation did. Only [Rotated] issues a token. *)

val rotate :
  Connection.t -> token_hash:string -> next_hash:string -> now:int -> expires_at:int ->
  (rotation, Connection.error) result
(** [rotate c ~token_hash ~next_hash ~now ~expires_at] rotates the refresh
    token whose hash is [token_hash] as of [now]: on {!Rotated} the token
    keyed on [next_hash], one generation on, expiring at [expires_at], is
    stored in the same family. A failure of the transaction is an [Error]
    and changes nothing. *)

val family_revoked : Connection.t -> family_id:string -> (bool option, Connection.error) result
(** [family_revoked c ~family_id] is whether the family is revoked, [None]
    for no such family. *)
