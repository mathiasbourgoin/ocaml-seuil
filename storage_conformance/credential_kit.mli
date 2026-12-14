(** The {!Seuil.CREDENTIAL_STORAGE} conformance kit.

    A consumer's credential store is conformant exactly when every case of
    [Make (Fixture)] passes. Each case opens a fresh database of its own
    through {!FIXTURE.create_database}, so cases never see one another's
    rows, and every race case opens one connection per contender through
    {!FIXTURE.connect} inside that contender's own domain: two connections to
    one database, never one connection shared by two domains. *)

module type FIXTURE = sig
  type database
  (** One empty store — a fresh file database, say. *)

  type connection
  (** One connection to a {!database}. *)

  type credential_ref
  (** The store's own reference to one credential row. *)

  val create_database : unit -> database
  (** A fresh, empty database, independent of every other one. *)

  val connect : database -> connection
  (** A new connection to [database]. Two connections to the same database
      see each other's committed writes. *)

  val storage :
    connection ->
    (module Seuil.CREDENTIAL_STORAGE
       with type subject = string
        and type credential_ref = credential_ref)
  (** The store under test, operating over [connection]. *)

  val register :
    connection ->
    subject:string ->
    method_:string ->
    digest:Seuil.token_digest ->
    expiry:float ->
    credential_ref
  (** Inserts one active credential of [subject] for authentication method
      [method_], found by {!Seuil.CREDENTIAL_STORAGE.lookup} under [digest]
      and expiring at [expiry]. Seeding only: no signature of seuil's
      carries an insertion, because issuance stays with the consumer. *)

  val active_credentials : connection -> string -> int
  (** How many of a subject's credentials are active, across every method.
      Observation only: the kit reads it after a step, never acts on it. *)

  val absent_ref : credential_ref
  (** A reference naming no row in any database this fixture creates. *)
end
(** What a consumer supplies to run the kit against its own store. *)

module Make (Fixture : FIXTURE) : sig
  val last_credential_refuses : unit -> unit
  (** A subject's only active credential refuses revocation with
      {!Seuil.Last_credential}, and the refusal changes nothing: the row is
      still found active afterwards. *)

  val revoking_twice_is_not_found : unit -> unit
  (** A second revocation of the same credential is {!Seuil.Not_found},
      never a success. *)

  val absent_and_foreign_are_not_found : unit -> unit
  (** An absent reference, and a credential of another subject, are
      {!Seuil.Not_found}, never {!Seuil.Last_credential}. *)

  val count_spans_every_method : unit -> unit
  (** The last-credential test counts active credentials across every
      method, and active ones only. *)

  val lookup_is_keyed_on_the_digest : unit -> unit
  (** {!Seuil.CREDENTIAL_STORAGE.lookup} finds a row by its digest, hands
      back its subject, digest and exact expiry, answers [None] for an
      unknown digest, and never reports a revoked row as active. *)

  val delete_expired_removes_rows_at_or_before : unit -> unit
  (** {!Seuil.CREDENTIAL_STORAGE.delete_expired} removes exactly the rows
      whose expiry is at or before its bound and reports how many. *)

  val revocation_is_visible_to_another_connection : unit -> unit
  (** A revocation made on one connection is what a second connection to
      the same database then sees. *)

  val concurrent_revocations_on_separate_connections : rounds:int -> unit -> unit
  (** Over [rounds] rounds, a subject holding exactly two active credentials
      has each revoked by a different contender, each on its own connection,
      released together: exactly one revocation succeeds, the other is
      {!Seuil.Last_credential}, and one credential stays active. *)

  val suite : ?rounds:int -> unit -> unit Alcotest.test_case list
  (** Every case above, named, with [rounds] (default 50) for the race. *)
end
(** The kit, over one consumer's store. *)
