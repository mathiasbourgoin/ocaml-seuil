(** The {!Seuil.REDEMPTION_STORAGE} conformance kit.

    A consumer's redemption store is conformant exactly when every case of
    [Make (Fixture)] passes. The rollback cases make
    {!Seuil.REDEMPTION_STORAGE.atomically}'s closure fail after it has
    written — through {!Seuil.redeem}'s own denials, and directly — and
    then look from a second connection for anything left behind. The race
    case puts {!Seuil.redeem} itself to two contenders, each on its own
    connection. *)

module type FIXTURE = sig
  type database
  (** One empty store. *)

  module Storage : Seuil.REDEMPTION_STORAGE
  (** The store under test; its [t] is one connection to a {!database}. *)

  val create_database : unit -> database
  (** A fresh, empty database, independent of every other one. *)

  val connect : database -> Storage.t
  (** A new connection to [database]. Two connections to the same database
      see each other's committed writes. *)

  val insert_invitation : Storage.t -> Seuil.invitation -> unit
  (** Persists one unredeemed invitation, keyed on its [token_digest].
      Seeding only: {!Seuil.REDEMPTION_STORAGE} carries no issuance. *)

  val pending_credentials : Storage.t -> int
  (** How many credentials
      {!Seuil.REDEMPTION_STORAGE.register_pending_credential} has committed
      to the database. Observation only. *)
end
(** What a consumer supplies to run the kit against its own store. *)

module Make (Fixture : FIXTURE) : sig
  val consume_returns_the_stored_row_once : unit -> unit
  (** {!Seuil.REDEMPTION_STORAGE.consume_invitation} hands back the stored
      invitation's fields on the first call only, and [None] for an absent
      digest. *)

  val redeem_registers_one_pending_credential : unit -> unit
  (** {!Seuil.redeem} registers exactly one pending credential, and a
      second redemption of the same invitation is
      {!Seuil.Invitation_not_redeemable}. *)

  val denied_redemption_rolls_back_the_consumption : unit -> unit
  (** A redemption denied after consuming the row — unknown role, then
      expired invitation — leaves it redeemable from another connection and
      registers nothing. *)

  val failed_closure_rolls_back_every_write : unit -> unit
  (** A closure that consumes the invitation and registers a credential,
      then returns [Error], leaves neither write visible from another
      connection. *)

  val concurrent_redemptions_on_separate_connections : rounds:int -> unit -> unit
  (** Over [rounds] rounds, two contenders, each on its own connection and
      released together, redeem the same invitation through
      {!Seuil.redeem}: exactly one succeeds, the other is
      {!Seuil.Invitation_not_redeemable}, and exactly one credential is
      registered. *)

  val suite : ?rounds:int -> unit -> unit Alcotest.test_case list
  (** Every case above, named, with [rounds] (default 50) for the race. *)
end
(** The kit, over one consumer's store. *)
