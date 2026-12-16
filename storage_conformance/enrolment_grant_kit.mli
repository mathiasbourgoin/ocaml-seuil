(** The {!Seuil.ENROLMENT_GRANT_STORAGE} conformance kit.

    A consumer can run [Make (Fixture)] to check the named storage properties.
    Passing every case is evidence for those cases, not a proof of every
    possible execution or of durability under a power loss. The rollback
    cases make
    {!Seuil.ENROLMENT_GRANT_STORAGE.atomically}'s closure fail after a
    consumption, and after an insertion, then look from a second connection
    for anything left behind. The committed transaction case checks that a
    newly issued grant cannot join an enclosing transaction. The race case
    opens one connection per contender. *)

module type FIXTURE = sig
  type database
  (** One empty store. *)

  module Storage : Seuil.ENROLMENT_GRANT_STORAGE
  (** The store under test; its [t] is one connection to a {!database}. *)

  val create_database : unit -> database
  (** A fresh, empty database, independent of every other one. *)

  val connect : database -> Storage.t
  (** A new connection to [database]. Two connections to the same database
      see each other's committed writes. *)
end
(** What a consumer supplies to run the kit against its own store. *)

module Make (Fixture : FIXTURE) : sig
  val consume_returns_the_stored_row_once : unit -> unit
  (** {!Seuil.ENROLMENT_GRANT_STORAGE.consume_enrolment_grant} hands back
      the inserted subject, method and expiry on the first call only, and
      [None] for an absent digest. *)

  val expiry_is_stored_exactly_as_given : unit -> unit
  (** A missing expiry, an unparseable one and a parseable one each come
      back exactly as inserted, so seuil's fail-closed reading of the first
      two is never pre-empted by the store. *)

  val failed_closure_rolls_back_the_consumption : unit -> unit
  (** A grant consumed inside a closure that then returns [Error] is still
      redeemable from another connection. *)

  val failed_closure_rolls_back_the_insertion : unit -> unit
  (** A grant inserted inside a closure that then returns [Error] is not
      found from another connection. *)

  val committed_refuses_enclosing_transaction : unit -> unit
  (** {!Seuil.ENROLMENT_GRANT_STORAGE.committed_atomically} reports a typed
      refusal when a transaction already owns the store, rather than
      returning a successful grant that the outer owner can later undo. *)

  val committed_success_is_visible_from_another_connection : unit -> unit
  (** A successful strict transaction is visible from a new connection. *)

  val committed_error_rolls_back_the_insertion : unit -> unit
  (** A closure error in a strict transaction removes its insertion. *)

  val committed_exception_rolls_back_the_insertion : unit -> unit
  (** A raised closure error in a strict transaction returns a typed storage
      error and removes its insertion. *)

  val concurrent_consumptions_on_separate_connections : rounds:int -> unit -> unit
  (** Over [rounds] rounds, two contenders, each on its own connection and
      released together, consume the same grant: exactly one gets it. *)

  val suite : ?rounds:int -> unit -> unit Alcotest.test_case list
  (** Every case above, named, with [rounds] (default 50) for the race. *)
end
(** The kit, over one consumer's store. *)
