module type FIXTURE = sig
  type database
  type connection
  type credential_ref

  val create_database : unit -> database
  val connect : database -> connection

  val storage :
    connection ->
    (module Seuil.CREDENTIAL_STORAGE
       with type subject = string
        and type credential_ref = credential_ref)

  val register :
    connection ->
    subject:string ->
    method_:string ->
    digest:Seuil.token_digest ->
    expiry:float ->
    credential_ref

  val active_credentials : connection -> string -> int
  val absent_ref : credential_ref
end

let show = function
  | Ok Seuil.Revoked -> "revoked"
  | Error Seuil.Last_credential -> "last_credential"
  | Error Seuil.Non_atomic_storage -> "non_atomic_storage"
  | Error Seuil.Not_found -> "not_found"

let check_revocation name expected outcome = Alcotest.(check string) name (show expected) (show outcome)

(* Far enough ahead that no case's own expiry bound ever reaches it. *)
let distant_expiry = 4102444800.

module Make (Fixture : FIXTURE) = struct
  module type STORAGE =
    Seuil.CREDENTIAL_STORAGE with type subject = string and type credential_ref = Fixture.credential_ref

  let fresh () =
    let database = Fixture.create_database () in
    (database, Fixture.connect database)

  let revoke connection subject credential =
    let module S = (val Fixture.storage connection : STORAGE) in
    S.revoke_credential subject credential

  let lookup connection secret =
    let module S = (val Fixture.storage connection : STORAGE) in
    S.lookup (Seuil.hash_token secret)

  let register ?(expiry = distant_expiry) connection ~subject ~method_ ~secret =
    Fixture.register connection ~subject ~method_ ~digest:(Seuil.hash_token secret) ~expiry

  let check_active name connection subject expected =
    Alcotest.(check int) name expected (Fixture.active_credentials connection subject)

  let found_active connection ~secret ~subject =
    match lookup connection secret with
    | Some (found, _, _, Seuil.Active) -> found = subject
    | Some (_, _, _, Seuil.Inactive) | None -> false

  let last_credential_refuses () =
    let _, c = fresh () in
    let only = register c ~subject:"kit-alice" ~method_:"password" ~secret:"kit-alice-secret" in
    check_revocation "the only active credential cannot be revoked" (Error Seuil.Last_credential)
      (revoke c "kit-alice" only);
    check_active "it is still active" c "kit-alice" 1;
    Alcotest.(check bool)
      "the refused revocation changed nothing: the row is still found active" true
      (found_active c ~secret:"kit-alice-secret" ~subject:"kit-alice")

  let revoking_twice_is_not_found () =
    let _, c = fresh () in
    let first = register c ~subject:"kit-carol" ~method_:"password" ~secret:"kit-carol-1" in
    let _second = register c ~subject:"kit-carol" ~method_:"token" ~secret:"kit-carol-2" in
    check_revocation "the first revocation succeeds" (Ok Seuil.Revoked) (revoke c "kit-carol" first);
    check_revocation "revoking it again finds nothing to revoke" (Error Seuil.Not_found)
      (revoke c "kit-carol" first);
    check_active "exactly one credential remains active" c "kit-carol" 1

  let absent_and_foreign_are_not_found () =
    let _, c = fresh () in
    let _mine = register c ~subject:"kit-erin" ~method_:"password" ~secret:"kit-erin-1" in
    let _also_mine = register c ~subject:"kit-erin" ~method_:"token" ~secret:"kit-erin-2" in
    check_revocation "an absent reference is not found" (Error Seuil.Not_found)
      (revoke c "kit-erin" Fixture.absent_ref);
    let theirs = register c ~subject:"kit-erin-owner" ~method_:"password" ~secret:"kit-owner-1" in
    let _theirs_too = register c ~subject:"kit-erin-owner" ~method_:"token" ~secret:"kit-owner-2" in
    check_revocation "another subject's credential is not found" (Error Seuil.Not_found)
      (revoke c "kit-erin" theirs);
    check_active "the other subject's credentials are untouched" c "kit-erin-owner" 2

  let count_spans_every_method () =
    let _, c = fresh () in
    let password = register c ~subject:"kit-dave" ~method_:"password" ~secret:"kit-dave-1" in
    let token = register c ~subject:"kit-dave" ~method_:"token" ~secret:"kit-dave-2" in
    let passkey = register c ~subject:"kit-dave" ~method_:"passkey" ~secret:"kit-dave-3" in
    check_active "three active credentials across three methods" c "kit-dave" 3;
    check_revocation "revoking one of three succeeds" (Ok Seuil.Revoked) (revoke c "kit-dave" password);
    check_revocation "revoking a second of two succeeds" (Ok Seuil.Revoked) (revoke c "kit-dave" token);
    check_revocation "the last active one, on a third method, refuses" (Error Seuil.Last_credential)
      (revoke c "kit-dave" passkey);
    check_active "it is still active" c "kit-dave" 1

  let lookup_is_keyed_on_the_digest () =
    let _, c = fresh () in
    let first = register c ~subject:"kit-frank" ~method_:"token" ~secret:"kit-frank-1" ~expiry:1234.5 in
    let _second = register c ~subject:"kit-frank" ~method_:"token" ~secret:"kit-frank-2" ~expiry:6789.25 in
    let check_found secret expiry =
      match lookup c secret with
      | Some (subject, digest, found_expiry, Seuil.Active) ->
        Alcotest.(check string) "the subject registered under this digest" "kit-frank" subject;
        Alcotest.(check bool) "the stored digest matches the presented one" true
          (Seuil.token_matches (Seuil.hash_token secret) digest);
        Alcotest.(check (float 0.)) "the exact expiry it was registered with" expiry found_expiry
      | Some (_, _, _, Seuil.Inactive) -> Alcotest.failf "%s: a live credential reported inactive" secret
      | None -> Alcotest.failf "%s: a registered credential not found by its digest" secret
    in
    check_found "kit-frank-1" 1234.5;
    check_found "kit-frank-2" 6789.25;
    Alcotest.(check bool) "an unknown digest finds nothing" true (lookup c "kit-frank-unknown" = None);
    check_revocation "revoking the first succeeds" (Ok Seuil.Revoked) (revoke c "kit-frank" first);
    Alcotest.(check bool) "a revoked credential is never found active" false
      (found_active c ~secret:"kit-frank-1" ~subject:"kit-frank")

  let delete_expired_removes_rows_at_or_before () =
    let _, c = fresh () in
    let _ = register c ~subject:"kit-grace" ~method_:"token" ~secret:"kit-grace-100" ~expiry:100. in
    let _ = register c ~subject:"kit-grace" ~method_:"token" ~secret:"kit-grace-200" ~expiry:200. in
    let _ = register c ~subject:"kit-grace" ~method_:"token" ~secret:"kit-grace-300" ~expiry:300. in
    let module S = (val Fixture.storage c : STORAGE) in
    (match S.delete_expired ~before:200. with
     | Ok deleted -> Alcotest.(check int) "the two rows at or before the bound are deleted" 2 deleted
     | Error Seuil.Storage_unavailable -> Alcotest.fail "delete_expired answered Storage_unavailable");
    Alcotest.(check bool) "the row before the bound is gone" true (lookup c "kit-grace-100" = None);
    Alcotest.(check bool) "the row at the bound is gone" true (lookup c "kit-grace-200" = None);
    Alcotest.(check bool) "the row after the bound remains" true
      (found_active c ~secret:"kit-grace-300" ~subject:"kit-grace")

  let revocation_is_visible_to_another_connection () =
    let database, c = fresh () in
    let first = register c ~subject:"kit-heidi" ~method_:"password" ~secret:"kit-heidi-1" in
    let second = register c ~subject:"kit-heidi" ~method_:"token" ~secret:"kit-heidi-2" in
    let other = Fixture.connect database in
    check_revocation "revoking on the second connection succeeds" (Ok Seuil.Revoked)
      (revoke other "kit-heidi" first);
    check_active "the first connection sees one active credential" c "kit-heidi" 1;
    check_revocation "the first connection's last one refuses" (Error Seuil.Last_credential)
      (revoke c "kit-heidi" second)

  let concurrent_revocations_on_separate_connections ~rounds () =
    let database, c = fresh () in
    for round = 1 to rounds do
      let subject = Printf.sprintf "kit-race-%d" round in
      let secret n = Printf.sprintf "%s-%d" subject n in
      let first = register c ~subject ~method_:"password" ~secret:(secret 1) in
      let second = register c ~subject ~method_:"token" ~secret:(secret 2) in
      let contender credential () =
        let own = Fixture.connect database in
        fun () -> revoke own subject credential
      in
      let a, b = Concurrently.race (contender first) (contender second) in
      Alcotest.(check (list string))
        (Printf.sprintf
           "round %d: of two concurrent revocations of a subject's two credentials, on two \
            connections, exactly one succeeds"
           round)
        [ "last_credential"; "revoked" ]
        (List.sort compare [ show a; show b ]);
      check_active (Printf.sprintf "round %d: one credential stays active" round) c subject 1
    done

  let suite ?(rounds = 50) () =
    let case name f = Alcotest.test_case ("credential: " ^ name) `Quick f in
    [
      case "last_credential_refuses" last_credential_refuses;
      case "revoking_twice_is_not_found" revoking_twice_is_not_found;
      case "absent_and_foreign_are_not_found" absent_and_foreign_are_not_found;
      case "count_spans_every_method" count_spans_every_method;
      case "lookup_is_keyed_on_the_digest" lookup_is_keyed_on_the_digest;
      case "delete_expired_removes_rows_at_or_before" delete_expired_removes_rows_at_or_before;
      case "revocation_is_visible_to_another_connection" revocation_is_visible_to_another_connection;
      case "concurrent_revocations_on_separate_connections"
        (concurrent_revocations_on_separate_connections ~rounds);
    ]
end
