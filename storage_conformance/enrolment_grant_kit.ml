module type FIXTURE = sig
  type database

  module Storage : Seuil.ENROLMENT_GRANT_STORAGE

  val create_database : unit -> database
  val connect : database -> Storage.t
end

let subject = "kit-subject"
let method_ = "kit-passkey"

module Make (Fixture : FIXTURE) = struct
  let fresh () =
    let database = Fixture.create_database () in
    (database, Fixture.connect database)

  let insert ?(expires_at = Some "1700000000.5") connection secret =
    match Fixture.Storage.insert connection ~digest:(Seuil.hash_token secret) ~subject ~method_ ~expires_at with
    | Ok () -> ()
    | Error Seuil.Storage_unavailable -> Alcotest.fail "grant insertion failed"

  let consume connection secret = Fixture.Storage.consume_enrolment_grant connection (Seuil.hash_token secret)
  let consumable connection secret = Option.is_some (consume connection secret)

  let check_grant name ~expires_at (grant : Seuil.enrolment_grant option) =
    match grant with
    | None -> Alcotest.failf "%s: a stored, unredeemed grant was not consumed" name
    | Some grant ->
      Alcotest.(check string) (name ^ ": its subject") subject grant.enrolment_grant_subject;
      Alcotest.(check string) (name ^ ": its method") method_ grant.enrolment_grant_method;
      Alcotest.(check (option string)) (name ^ ": its expiry, exactly as inserted") expires_at
        grant.enrolment_grant_expires_at

  let consume_returns_the_stored_row_once () =
    let _, c = fresh () in
    insert c "kit-grant";
    check_grant "the first consumption" ~expires_at:(Some "1700000000.5") (consume c "kit-grant");
    Alcotest.(check bool) "a second consumption finds nothing" false (consumable c "kit-grant");
    Alcotest.(check bool) "an absent digest finds nothing" false (consumable c "kit-absent")

  let expiry_is_stored_exactly_as_given () =
    let _, c = fresh () in
    List.iteri
      (fun i expires_at ->
        let secret = Printf.sprintf "kit-grant-%d" i in
        insert ~expires_at c secret;
        check_grant secret ~expires_at (consume c secret))
      [ None; Some "not-a-number"; Some ""; Some "1700000000.25" ]

  let failed_closure_rolls_back_the_consumption () =
    let database, c = fresh () in
    insert c "kit-grant";
    let outcome =
      Fixture.Storage.atomically c (fun c ->
          match consume c "kit-grant" with
          | None -> Error "the grant was not consumed inside the closure"
          | Some _ -> Error "abandoned")
    in
    Alcotest.(check bool) "the closure's own Error is relayed" true (outcome = Ok (Error "abandoned"));
    let other = Fixture.connect database in
    check_grant "after the rollback, from another connection" ~expires_at:(Some "1700000000.5")
      (consume other "kit-grant")

  let failed_closure_rolls_back_the_insertion () =
    let database, c = fresh () in
    let outcome =
      Fixture.Storage.atomically c (fun c ->
          insert c "kit-grant";
          Error "abandoned")
    in
    Alcotest.(check bool) "the closure's own Error is relayed" true (outcome = Ok (Error "abandoned"));
    let other = Fixture.connect database in
    Alcotest.(check bool) "the insertion was rolled back" false (consumable other "kit-grant")

  let committed_refuses_enclosing_transaction () =
    let database, c = fresh () in
    let outcome =
      Fixture.Storage.atomically c (fun c ->
          Fixture.Storage.committed_atomically c (fun inner ->
              insert inner "kit-strict-grant";
              Ok ()))
    in
    Alcotest.(check bool) "strict grant commit refuses an enclosing transaction" true
      (match outcome with Ok (Error Seuil.Storage_unavailable) -> true | _ -> false);
    let other = Fixture.connect database in
    Alcotest.(check bool) "a refused nested grant is not visible" false
      (consumable other "kit-strict-grant")

  let committed_success_is_visible_from_another_connection () =
    let database, c = fresh () in
    let outcome = Fixture.Storage.committed_atomically c (fun c ->
      match Fixture.Storage.insert c ~digest:(Seuil.hash_token "kit-committed")
        ~subject ~method_ ~expires_at:(Some "1700000000.5") with
      | Ok () -> Ok ()
      | Error Seuil.Storage_unavailable -> Error "insertion failed") in
    Alcotest.(check bool) "committed closure reports success" true
      (outcome = Ok (Ok ()));
    let other = Fixture.connect database in
    check_grant "committed grant from a second connection"
      ~expires_at:(Some "1700000000.5") (consume other "kit-committed")

  let committed_error_rolls_back_the_insertion () =
    let database, c = fresh () in
    let outcome = Fixture.Storage.committed_atomically c (fun c ->
      match Fixture.Storage.insert c ~digest:(Seuil.hash_token "kit-abandoned")
        ~subject ~method_ ~expires_at:(Some "1700000000.5") with
      | Ok () -> Error "abandoned"
      | Error Seuil.Storage_unavailable -> Error "insertion failed") in
    Alcotest.(check bool) "closure error is relayed" true
      (outcome = Ok (Error "abandoned"));
    let other = Fixture.connect database in
    Alcotest.(check bool) "abandoned insertion is not visible" false
      (consumable other "kit-abandoned")

  let committed_exception_rolls_back_the_insertion () =
    let database, c = fresh () in
    let inserted = ref false in
    let outcome = Fixture.Storage.committed_atomically c (fun c ->
      match Fixture.Storage.insert c ~digest:(Seuil.hash_token "kit-raised")
        ~subject ~method_ ~expires_at:(Some "1700000000.5") with
      | Error Seuil.Storage_unavailable -> Error "insertion failed"
      | Ok () -> inserted := true; raise Exit) in
    Alcotest.(check bool) "insertion ran before the exception" true !inserted;
    Alcotest.(check bool) "raised closure returns a typed error" true
      (outcome = Error Seuil.Storage_unavailable);
    let other = Fixture.connect database in
    Alcotest.(check bool) "raised insertion is not visible" false
      (consumable other "kit-raised")

  let concurrent_consumptions_on_separate_connections ~rounds () =
    let database, c = fresh () in
    for round = 1 to rounds do
      let secret = Printf.sprintf "kit-race-%d" round in
      insert c secret;
      let contender () =
        let own = Fixture.connect database in
        fun () -> consumable own secret
      in
      let a, b = Concurrently.race contender contender in
      Alcotest.(check (list bool))
        (Printf.sprintf
           "round %d: of two concurrent consumptions of one grant, on two connections, exactly \
            one gets it"
           round)
        [ false; true ]
        (List.sort compare [ a; b ])
    done

  let suite ?(rounds = 50) () =
    let case name f = Alcotest.test_case ("enrolment grant: " ^ name) `Quick f in
    [
      case "consume_returns_the_stored_row_once" consume_returns_the_stored_row_once;
      case "expiry_is_stored_exactly_as_given" expiry_is_stored_exactly_as_given;
      case "failed_closure_rolls_back_the_consumption" failed_closure_rolls_back_the_consumption;
      case "failed_closure_rolls_back_the_insertion" failed_closure_rolls_back_the_insertion;
      case "committed_refuses_enclosing_transaction" committed_refuses_enclosing_transaction;
      case "committed_success_is_visible_from_another_connection"
        committed_success_is_visible_from_another_connection;
      case "committed_error_rolls_back_the_insertion"
        committed_error_rolls_back_the_insertion;
      case "committed_exception_rolls_back_the_insertion"
        committed_exception_rolls_back_the_insertion;
      case "concurrent_consumptions_on_separate_connections"
        (concurrent_consumptions_on_separate_connections ~rounds);
    ]
end
