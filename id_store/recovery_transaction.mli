(** Private recovery issuance steps. Dune keeps this module outside the public
    store API; only trusted upstream custody can join these writes to its own
    transaction. Public operator issuance remains {!Local_recovery}. *)

val ttl_seconds : int
(** Fixed 600-second grant lifetime. *)
val audit_actor : string
(** Fixed host-operator issuance actor. *)
val passkey_method : string
(** Fixed passkey-only method. *)

type error =
  | Invalid_subject
  | Not_database_owner
  | Schema_refusal of Schema.refusal
  | Unavailable of Connection.error
  | Randomness_unavailable
  | Clock_refusal of Recovery_clock.error
  | Path_refusal of Local_db.error
(** Issuance failure, without plaintext grant data. *)

val error_message : error -> string
(** Existing local-recovery diagnostic projection. *)
val owner_matches : database_uid:int -> caller_euid:int -> bool
(** Exact compatibility ownership predicate. *)
val database_owned_by_caller : string -> (unit, error) result
(** Existing private pathname validation, mapped to compatibility errors. *)
val fresh_secret : unit -> (string, error) result
(** OS-random secret for trusted internal custody; never a public getter. *)
val issue_steps : Connection.t -> subject:string ->
  (string * Seuil.token_digest * int * int, error) result
(** Insert hash-only grant and audit using the caller-owned transaction.
    The caller must confirm its commit before releasing any capability. *)
val issue : database:string -> subject:string -> (string, error) result
(** Public-compatible operator issuance with protected connection cleanup;
    output occurs only after a confirmed grant/audit commit. *)
