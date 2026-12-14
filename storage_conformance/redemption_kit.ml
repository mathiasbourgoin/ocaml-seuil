module type FIXTURE = sig
  type database

  module Storage : Seuil.REDEMPTION_STORAGE

  val create_database : unit -> database
  val connect : database -> Storage.t
  val insert_invitation : Storage.t -> Seuil.invitation -> unit
  val pending_credentials : Storage.t -> int
end

let show = function
  | Ok _ -> "redeemed"
  | Error Seuil.Invitation_not_redeemable -> "invitation_not_redeemable"
  | Error (Seuil.Invitation_denied Seuil.Unknown_role) -> "invitation_denied unknown_role"
  | Error (Seuil.Invitation_denied Seuil.Invitation_expired) -> "invitation_denied invitation_expired"
  | Error Seuil.Registration_failed -> "registration_failed"

let role = "kit-member"
let baseline = [ "kit-read"; "kit-write" ]
let resolving name = if name = role then Some baseline else None
let unresolving _ = None
let expires_at = 1000.

let invitation secret =
  Seuil.{ token_digest = hash_token secret; expires_at; role_name = role; scopes = baseline }

module Make (Fixture : FIXTURE) = struct
  let fresh () =
    let database = Fixture.create_database () in
    (database, Fixture.connect database)

  let seed connection secret = Fixture.insert_invitation connection (invitation secret)

  let redeem ?(resolve_role = resolving) ?(now = 0.) connection secret =
    Seuil.redeem (module Fixture.Storage) ~resolve_role ~now ~token_digest:(Seuil.hash_token secret)
      connection

  let check_redemption name expected outcome = Alcotest.(check string) name expected (show outcome)

  let check_pending name connection expected =
    Alcotest.(check int) name expected (Fixture.pending_credentials connection)

  let consumable connection secret =
    Option.is_some (Fixture.Storage.consume_invitation connection (Seuil.hash_token secret))

  let consume_returns_the_stored_row_once () =
    let _, c = fresh () in
    seed c "kit-invitation";
    (match Fixture.Storage.consume_invitation c (Seuil.hash_token "kit-invitation") with
     | None -> Alcotest.fail "a stored, unredeemed invitation was not consumed"
     | Some found ->
       Alcotest.(check bool) "its digest" true
         (Seuil.token_matches (Seuil.hash_token "kit-invitation") found.token_digest);
       Alcotest.(check (float 0.)) "its expiry" expires_at found.expires_at;
       Alcotest.(check string) "its role" role found.role_name;
       Alcotest.(check (list string)) "its scopes" baseline found.scopes);
    Alcotest.(check bool) "a second consumption finds nothing" false (consumable c "kit-invitation");
    Alcotest.(check bool) "an absent digest finds nothing" false (consumable c "kit-absent")

  let redeem_registers_one_pending_credential () =
    let _, c = fresh () in
    seed c "kit-invitation";
    check_redemption "the redemption succeeds" "redeemed" (redeem c "kit-invitation");
    check_pending "one pending credential is registered" c 1;
    check_redemption "a second redemption is refused" "invitation_not_redeemable"
      (redeem c "kit-invitation");
    check_pending "and registers nothing" c 1

  let denied_redemption_rolls_back_the_consumption () =
    let database, c = fresh () in
    seed c "kit-invitation";
    check_redemption "an unresolvable role is denied" "invitation_denied unknown_role"
      (redeem ~resolve_role:unresolving c "kit-invitation");
    check_redemption "an expired invitation is denied" "invitation_denied invitation_expired"
      (redeem ~now:expires_at c "kit-invitation");
    let other = Fixture.connect database in
    check_pending "no credential was registered" other 0;
    check_redemption "both denials rolled the consumption back: it redeems from another connection"
      "redeemed" (redeem other "kit-invitation")

  let failed_closure_rolls_back_every_write () =
    let database, c = fresh () in
    seed c "kit-invitation";
    let outcome =
      Fixture.Storage.atomically c (fun c ->
          match Fixture.Storage.consume_invitation c (Seuil.hash_token "kit-invitation") with
          | None -> Error "the invitation was not consumed inside the closure"
          | Some _ -> (
            match Fixture.Storage.register_pending_credential c ~scopes:baseline with
            | Error _ -> Error "the credential was not registered inside the closure"
            | Ok _ -> Error "abandoned"))
    in
    Alcotest.(check (result unit string)) "the closure's own Error is relayed" (Error "abandoned") outcome;
    let other = Fixture.connect database in
    check_pending "the registered credential was rolled back" other 0;
    Alcotest.(check bool) "the consumption was rolled back" true (consumable other "kit-invitation")

  let concurrent_redemptions_on_separate_connections ~rounds () =
    let database, c = fresh () in
    for round = 1 to rounds do
      let secret = Printf.sprintf "kit-race-%d" round in
      seed c secret;
      let contender () =
        let own = Fixture.connect database in
        fun () -> show (redeem own secret)
      in
      let a, b = Concurrently.race contender contender in
      Alcotest.(check (list string))
        (Printf.sprintf
           "round %d: of two concurrent redemptions of one invitation, on two connections, \
            exactly one succeeds"
           round)
        [ "invitation_not_redeemable"; "redeemed" ]
        (List.sort compare [ a; b ]);
      check_pending (Printf.sprintf "round %d: exactly one credential per invitation" round) c round
    done

  let suite ?(rounds = 50) () =
    let case name f = Alcotest.test_case ("redemption: " ^ name) `Quick f in
    [
      case "consume_returns_the_stored_row_once" consume_returns_the_stored_row_once;
      case "redeem_registers_one_pending_credential" redeem_registers_one_pending_credential;
      case "denied_redemption_rolls_back_the_consumption" denied_redemption_rolls_back_the_consumption;
      case "failed_closure_rolls_back_every_write" failed_closure_rolls_back_every_write;
      case "concurrent_redemptions_on_separate_connections"
        (concurrent_redemptions_on_separate_connections ~rounds);
    ]
end
