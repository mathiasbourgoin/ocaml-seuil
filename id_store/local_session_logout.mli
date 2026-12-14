(** Explicit own-browser-session revocation under one original operation budget.
    No registration, recovery or runner-grant authority is conferred. *)

type t
(** Fixed private database, sealed owner, RP/origin and creating Domain. *)

type error = Invalid_configuration | Refused | Unavailable | Indeterminate
(** Closed refusal categories. Uncertainty must not trigger automatic retry. *)

val configure :
  Local_db.location -> owner_subject:string -> rp_id:string -> origin:string ->
  now:(unit -> float) -> mono_clock:(unit -> Mtime.t) -> (t,error) result
(** Pure configuration validation; sealed owner is checked in every mutation. *)

val revoke :
  deadline:Mtime.t -> t -> session:string -> csrf:string ->
  headers:(string * string) list -> (unit,error) result
(** Join the genuine live session, stored CSRF hash and fixed sealed owner on
    one owned connection, then revoke only this handle under one immediate
    transaction. The unchanged original deadline bounds open, SQL, commit and
    delivery after close. Possible commit or late delivery is [Indeterminate].
    Foreign, cancellation and fatal callback exceptions propagate after owned
    cleanup. Already-revoked handles uniformly refuse. No runner cascade. *)
