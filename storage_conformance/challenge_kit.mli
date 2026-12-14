(** The {!Seuil.CHALLENGE_STORAGE} conformance kit.

    A consumer's challenge store is conformant exactly when every case of
    [Make (Fixture)] passes. Each case opens a fresh database of its own, and
    the race case opens one connection per contender inside that
    contender's own domain. *)

module type FIXTURE = sig
  type database
  (** One empty store. *)

  type connection
  (** One connection to a {!database}. *)

  type challenge_ref
  (** The store's own reference to one challenge row. *)

  val create_database : unit -> database
  (** A fresh, empty database, independent of every other one. *)

  val connect : database -> connection
  (** A new connection to [database]. Two connections to the same database
      see each other's committed writes. *)

  val storage :
    connection -> (module Seuil.CHALLENGE_STORAGE with type challenge_ref = challenge_ref)
  (** The store under test, operating over [connection]. *)

  val register : connection -> expired:bool -> challenge_ref
  (** Inserts one unconsumed challenge, already expired when
      [~expired:true]. Seeding only: {!Seuil.CHALLENGE_STORAGE} carries no
      insertion of its own. *)

  val absent_ref : challenge_ref
  (** A reference naming no row in any database this fixture creates. *)
end
(** What a consumer supplies to run the kit against its own store. *)

module Make (Fixture : FIXTURE) : sig
  val unconsumed_unexpired_is_consumed : unit -> unit
  (** An unconsumed, unexpired challenge is {!Seuil.Consumed}. *)

  val consumed_expired_and_absent_are_not_consumed : unit -> unit
  (** An already consumed, an expired and an absent challenge are all
      {!Seuil.Not_consumed}. *)

  val replay_after_success_is_not_consumed : unit -> unit
  (** Every consumption after the first one is {!Seuil.Not_consumed}. *)

  val consumption_is_visible_to_another_connection : unit -> unit
  (** A challenge consumed on one connection is {!Seuil.Not_consumed} on a
      second connection to the same database. *)

  val concurrent_consumptions_on_separate_connections : rounds:int -> unit -> unit
  (** Over [rounds] rounds, two contenders, each on its own connection and
      released together, consume the same challenge: exactly one is
      {!Seuil.Consumed}. *)

  val suite : ?rounds:int -> unit -> unit Alcotest.test_case list
  (** Every case above, named, with [rounds] (default 50) for the race. *)
end
(** The kit, over one consumer's store. *)
