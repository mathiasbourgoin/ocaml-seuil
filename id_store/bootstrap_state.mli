(** Internal closure step, called only inside each registration's owned
    transaction. Not an authority or a public bootstrap reset API. *)
val seal : Connection.t -> subject:string -> (unit, Connection.error) result
(** Permanently close the configured owner's bootstrap inside the caller's
    registration transaction; this operation never opens or commits its own. *)
