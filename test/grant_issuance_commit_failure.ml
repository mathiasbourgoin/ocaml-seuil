(* SQLite witnesses for issuance and redemption transaction outcomes. *)
module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Grants = Seuil_id_store.Adapters.Enrolment_grants

module Subject = struct
  type t = string
  type id = string
  let id x = x
  let is_global_administrator _ = false
end

module Resource = struct
  type t = { id : string; required : int }
  type id = string
  type container_id = string
  type role = int
  let id x = x.id
  let container _ = "container"
  let required_role x = Some x.required
  let administrative_role = 2
  let compare_role = Int.compare
end

module Guard = Seuil.Guard (Subject) (Resource) ()

module Credentials = struct
  type subject = string
  type credential_ref = string
  let revocations = ref 0
  let lookup _ = None
  let revoke_credential _ _ = incr revocations; Ok Seuil.Revoked
  let delete_expired ~before:_ = Ok 0
end

let credential_storage :
  (module Seuil.CREDENTIAL_STORAGE with type subject = string and type credential_ref = string) =
  (module Credentials)

let ok_connection what = function
  | Ok value -> value
  | Error error -> Alcotest.failf "%s: %s" what (Connection.error_message error)

let request resource_name role = Guard.{
  subject = "operator";
  resource = Resource.{ id = resource_name; required = role };
  roles = (fun _ _ -> Some role);
  resource_role = (fun _ _ -> None);
  eligible = (fun _ _ -> Ok (Some Seuil.{ from = 0.; until = 10. }));
  excluded = (fun _ _ -> Ok false);
}

let old_proof =
  match Guard.decide ~now:1. (request "unrelated" 1) with
  | Ok proof -> proof
  | Error _ -> Alcotest.fail "unrelated initial proof denied"

let with_database f =
  let path = Filename.temp_file "seuil-grant-commit-" ".sqlite3" in
  Sys.remove path;
  Fun.protect
    ~finally:(fun () ->
      List.iter (fun suffix ->
        let file = path ^ suffix in
        if Sys.file_exists file then Sys.remove file)
        [ ""; "-wal"; "-shm"; "-journal" ])
    (fun () ->
      let c = ok_connection "open" (Connection.open_ path) in
      Fun.protect ~finally:(fun () -> ignore (Connection.close c)) (fun () ->
        (match Schema.migrate c with
         | Ok _ -> ()
         | Error reason -> Alcotest.fail (Schema.refusal_message reason));
        f c path))

let commit_refusal () =
  with_database (fun c _path ->
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    ignore (ok_connection "install observer" (Connection.observe c (fun sql ->
      if sql = "COMMIT" then raise Exit)));
    let result = Guard.issue_enrolment_grant old_proof
      ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
      ~resource_name:Fun.id storage ~now:5. ~ttl:10.
      ~subject:"ada" ~method_:"passkey" store in
    ignore (ok_connection "clear observer" (Connection.observe c ignore));
    let rows = ok_connection "grant count"
      (Connection.select c "SELECT count(*) FROM enrolment_grants" []) in
    Alcotest.(check (list (list (option string)))) "no grant committed"
      [ [ Some "0" ] ] rows;
    Alcotest.(check bool) "commit failure was detected by the store" true
      (Option.is_some (Grants.failure store));
    Alcotest.(check bool) "no secret returned after refused COMMIT" true
      (match result with Error Seuil.Denied -> true | Ok _ -> false))

let nested_issuance_refused () =
  with_database (fun c _path ->
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    let issued = ref None in
    let outer = Connection.immediate c (fun () ->
      issued := Some (Guard.issue_enrolment_grant old_proof
        ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
        ~resource_name:Fun.id storage ~now:5. ~ttl:10.
        ~subject:"ada" ~method_:"passkey" store);
      Error ()) in
    Alcotest.(check bool) "outer transaction rolled back" true
      (match outer with Ok (Error ()) -> true | _ -> false);
    Alcotest.(check bool) "nested issuance denied before outer COMMIT" true
      (match !issued with Some (Error Seuil.Denied) -> true | _ -> false);
    let rows = ok_connection "grant count"
      (Connection.select c "SELECT count(*) FROM enrolment_grants" []) in
    Alcotest.(check (list (list (option string)))) "no grant committed"
      [ [ Some "0" ] ] rows)

let successful_commit_visible_to_another_connection () =
  with_database (fun c path ->
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    let issued = Guard.issue_enrolment_grant old_proof
      ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
      ~resource_name:Fun.id storage ~now:5. ~ttl:10.
      ~subject:"ada" ~method_:"passkey" store in
    let secret = match issued with
      | Ok secret -> secret
      | Error Seuil.Denied -> Alcotest.fail "valid SQLite issuance was denied" in
    let reader = ok_connection "reader open" (Connection.open_ path) in
    Fun.protect ~finally:(fun () -> ignore (Connection.close reader)) (fun () ->
      let digest = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token secret) in
      let rows = ok_connection "reader query"
        (Connection.select reader
          "SELECT count(*) FROM enrolment_grants WHERE grant_hash = ?1 AND redeemed = 0"
          [ Connection.Blob digest ]) in
      Alcotest.(check (list (list (option string))))
        "issued digest committed and visible to another connection"
        [ [ Some "1" ] ] rows))

let redemption_commit_refusal_keeps_grant () =
  with_database (fun c _path ->
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    let digest = Seuil.hash_token "redemption-test-secret" in
    (match Grants.add store ~digest ~subject:"ada" ~method_:"passkey"
       ~expires_at:(Some "20") with
     | Ok () -> ()
     | Error error -> Alcotest.fail (Connection.error_message error));
    Credentials.revocations := 0;
    ignore (ok_connection "install observer" (Connection.observe c (fun sql -> if sql = "COMMIT" then raise Exit)));
    let result = Seuil.redeem_enrolment_grant storage credential_storage
      ~now:5. ~subject:"ada" ~method_:"passkey" ~token_digest:digest
      ~register:(fun () -> Ok "new") ~credential_subject:"ada"
      ~old_credential:(Some "old") store in
    ignore (ok_connection "clear observer" (Connection.observe c ignore));
    Alcotest.(check bool) "redemption COMMIT refusal returns an error" true
      (match result with Error Seuil.Enrolment_grant_registration_failed -> true | _ -> false);
    Alcotest.(check int) "old credential not revoked after failed COMMIT"
      0 !(Credentials.revocations);
    let rows = ok_connection "redemption state"
      (Connection.select c "SELECT redeemed FROM enrolment_grants WHERE grant_hash = ?1"
         [ Connection.Blob (Seuil_id_store.Adapters.digest_bytes digest) ]) in
    Alcotest.(check (list (list (option string))))
      "grant remains redeemable after failed COMMIT" [ [ Some "0" ] ] rows)

let () = Alcotest.run "Seuil grant issuance COMMIT boundary" [
  "SQLite transaction", [
    Alcotest.test_case "refused COMMIT does not return a secret" `Quick commit_refusal;
    Alcotest.test_case "nested issuance does not return early" `Quick nested_issuance_refused;
    Alcotest.test_case "successful issuance is committed" `Quick successful_commit_visible_to_another_connection;
    Alcotest.test_case "redemption COMMIT refusal keeps grant" `Quick redemption_commit_refusal_keeps_grant;
  ];
]
