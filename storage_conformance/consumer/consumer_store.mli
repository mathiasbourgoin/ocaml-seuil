(** A consumer's own storage, written against seuil's storage signatures
    only. One {!database} is shared by every {!connection}
    made to it; a connection carries its own undo log while inside
    [atomically], so a closure answering [Error] is undone write by write
    rather than by restoring a snapshot. *)

type database
(** One shared store: every table below, and the one lock guarding them. *)

type connection
(** One connection to a {!database}. *)

val create : unit -> database
(** A fresh, empty database. *)

val connect : database -> connection
(** A new connection to [database]. *)

module Credentials : sig
  val storage :
    connection -> (module Seuil.CREDENTIAL_STORAGE with type subject = string and type credential_ref = int)
  (** The credential store over [connection]. *)

  val register :
    connection -> subject:string -> method_:string -> digest:Seuil.token_digest -> expiry:float -> int
  (** Inserts one active credential and returns its reference. *)

  val active_credentials : connection -> string -> int
  (** How many of a subject's credentials are active. *)
end
(** Credentials, keyed on their digest. *)

module Challenges : sig
  val storage : connection -> (module Seuil.CHALLENGE_STORAGE with type challenge_ref = int)
  (** The challenge store over [connection]. *)

  val register : connection -> expired:bool -> int
  (** Inserts one unconsumed challenge and returns its reference. *)
end
(** Single-use challenges. *)

module Redemptions : sig
  include Seuil.REDEMPTION_STORAGE with type t = connection and type credential = int

  val insert_invitation : connection -> Seuil.invitation -> unit
  (** Persists one unredeemed invitation. *)

  val pending_credentials : connection -> int
  (** How many pending credentials are registered. *)
end
(** Invitations and the pending credentials redeeming them registers. *)

module Enrolment_grants : Seuil.ENROLMENT_GRANT_STORAGE with type t = connection
(** Enrolment grants. *)
