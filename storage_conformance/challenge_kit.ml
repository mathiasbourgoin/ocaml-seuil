module type FIXTURE = sig
  type database
  type connection
  type challenge_ref

  val create_database : unit -> database
  val connect : database -> connection

  val storage :
    connection -> (module Seuil.CHALLENGE_STORAGE with type challenge_ref = challenge_ref)

  val register : connection -> expired:bool -> challenge_ref
  val absent_ref : challenge_ref
end

let show = function Seuil.Consumed -> "consumed" | Seuil.Not_consumed -> "not_consumed"
let check_consumption name expected outcome = Alcotest.(check string) name (show expected) (show outcome)

module Make (Fixture : FIXTURE) = struct
  module type STORAGE = Seuil.CHALLENGE_STORAGE with type challenge_ref = Fixture.challenge_ref

  let fresh () =
    let database = Fixture.create_database () in
    (database, Fixture.connect database)

  let consume connection challenge =
    let module S = (val Fixture.storage connection : STORAGE) in
    S.consume_challenge challenge

  let unconsumed_unexpired_is_consumed () =
    let _, c = fresh () in
    let challenge = Fixture.register c ~expired:false in
    check_consumption "an unconsumed, unexpired challenge is consumed" Seuil.Consumed (consume c challenge)

  let consumed_expired_and_absent_are_not_consumed () =
    let _, c = fresh () in
    let consumed = Fixture.register c ~expired:false in
    check_consumption "the first consumption succeeds" Seuil.Consumed (consume c consumed);
    check_consumption "an already consumed challenge is not consumed" Seuil.Not_consumed
      (consume c consumed);
    let expired = Fixture.register c ~expired:true in
    check_consumption "an expired challenge is not consumed" Seuil.Not_consumed (consume c expired);
    check_consumption "an absent challenge is not consumed" Seuil.Not_consumed
      (consume c Fixture.absent_ref)

  let replay_after_success_is_not_consumed () =
    let _, c = fresh () in
    let challenge = Fixture.register c ~expired:false in
    check_consumption "the genuine consumption succeeds" Seuil.Consumed (consume c challenge);
    check_consumption "a replay fails" Seuil.Not_consumed (consume c challenge);
    check_consumption "a second replay fails" Seuil.Not_consumed (consume c challenge)

  let consumption_is_visible_to_another_connection () =
    let database, c = fresh () in
    let challenge = Fixture.register c ~expired:false in
    let other = Fixture.connect database in
    check_consumption "consumed on the second connection" Seuil.Consumed (consume other challenge);
    check_consumption "not consumed again on the first" Seuil.Not_consumed (consume c challenge)

  let concurrent_consumptions_on_separate_connections ~rounds () =
    let database, c = fresh () in
    for round = 1 to rounds do
      let challenge = Fixture.register c ~expired:false in
      let contender () =
        let own = Fixture.connect database in
        fun () -> consume own challenge
      in
      let a, b = Concurrently.race contender contender in
      Alcotest.(check (list string))
        (Printf.sprintf
           "round %d: of two concurrent consumptions of one challenge, on two connections, \
            exactly one succeeds"
           round)
        [ "consumed"; "not_consumed" ]
        (List.sort compare [ show a; show b ])
    done

  let suite ?(rounds = 50) () =
    let case name f = Alcotest.test_case ("challenge: " ^ name) `Quick f in
    [
      case "unconsumed_unexpired_is_consumed" unconsumed_unexpired_is_consumed;
      case "consumed_expired_and_absent_are_not_consumed" consumed_expired_and_absent_are_not_consumed;
      case "replay_after_success_is_not_consumed" replay_after_success_is_not_consumed;
      case "consumption_is_visible_to_another_connection" consumption_is_visible_to_another_connection;
      case "concurrent_consumptions_on_separate_connections"
        (concurrent_consumptions_on_separate_connections ~rounds);
    ]
end
