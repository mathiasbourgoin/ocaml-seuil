(* Adversarial SQL placed on the owner connection before
   Guard issuance can redirect, remove or alter the row after INSERT. These
   cases exercise the real Guard and SQLite adapter, not only SQL in isolation. *)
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
  let path = Filename.temp_file "seuil-shared-grant-" ".sqlite3" in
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
        f c))


let issue c =
  let store = Grants.connect c in
  let module Storage = Grants in
  let storage : (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) = (module Storage) in
  Guard.issue_enrolment_grant old_proof
    ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
    ~resource_name:Fun.id storage ~now:5. ~ttl:10.
    ~subject:"ada" ~method_:"passkey" store

let count c sql =
  match Connection.select c sql [] with
  | Ok [[Some n]] -> int_of_string n
  | Ok _ -> Alcotest.fail "bad count rows"
  | Error e -> Alcotest.fail (Connection.error_message e)

let matching_main_row c secret =
  let digest = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token secret) in
  match Connection.select c
    "SELECT subject, method, expires_at, redeemed FROM main.enrolment_grants WHERE grant_hash = ?1"
    [ Connection.Blob digest ] with
  | Ok [ [ Some "ada"; Some "passkey"; Some "15."; Some "0" ] ] -> true
  | Ok _ -> false
  | Error e -> Alcotest.fail (Connection.error_message e)

let ordinary_issuance () = with_database (fun c ->
  match issue c with
  | Ok secret -> Alcotest.(check bool) "ordinary success has exact main row"
                   true (matching_main_row c secret)
  | Error _ -> Alcotest.fail "ordinary grant issuance denied")

let temp_shadow () = with_database (fun c ->
  ignore (ok_connection "temp table" (Connection.exec c
    "CREATE TEMP TABLE enrolment_grants (grant_hash BLOB PRIMARY KEY, subject TEXT NOT NULL, method TEXT NOT NULL, expires_at TEXT, redeemed INTEGER NOT NULL DEFAULT 0) STRICT"));
  let result = issue c in
  let main = count c "SELECT count(*) FROM main.enrolment_grants" in
  let temp = count c "SELECT count(*) FROM temp.enrolment_grants" in
  Alcotest.(check int) "temp table stayed empty" 0 temp;
  Alcotest.(check int) "one main row" 1 main;
  match result with
  | Ok secret -> Alcotest.(check bool) "temp shadow success has exact main row"
                   true (matching_main_row c secret)
  | Error _ -> Alcotest.fail "temp shadow diverted a grant or denied issuance")

let deleting_trigger () = with_database (fun c ->
  ignore (ok_connection "temp trigger" (Connection.exec c
    "CREATE TEMP TRIGGER erase_grant AFTER INSERT ON main.enrolment_grants BEGIN DELETE FROM enrolment_grants WHERE grant_hash = NEW.grant_hash; END"));
  let result = issue c in
  let main = count c "SELECT count(*) FROM main.enrolment_grants" in
  Alcotest.(check bool) "deleting trigger denied issuance" true
    (match result with Error Seuil.Denied -> true | _ -> false);
  Alcotest.(check int) "deleted row rolled back" 0 main)

let altering_trigger name assignment () = with_database (fun c ->
  ignore (ok_connection "temp trigger" (Connection.exec c
    ("CREATE TEMP TRIGGER alter_grant AFTER INSERT ON main.enrolment_grants BEGIN UPDATE enrolment_grants SET "
      ^ assignment ^ " WHERE grant_hash = NEW.grant_hash; END")));
  let result = issue c in
  Alcotest.(check bool) (name ^ " trigger denied issuance") true
    (match result with Error Seuil.Denied -> true | _ -> false);
  Alcotest.(check int) (name ^ " mutation rolled back") 0
    (count c "SELECT count(*) FROM main.enrolment_grants"))

let () = Alcotest.run "grant SQL prearm" ["prearm", [
  Alcotest.test_case "ordinary issuance" `Quick ordinary_issuance;
  Alcotest.test_case "temp shadow" `Quick temp_shadow;
  Alcotest.test_case "deleting trigger" `Quick deleting_trigger;
  Alcotest.test_case "subject trigger" `Quick
    (altering_trigger "subject" "subject = 'mallory'");
  Alcotest.test_case "method trigger" `Quick
    (altering_trigger "method" "method = 'other'");
  Alcotest.test_case "expiry trigger" `Quick
    (altering_trigger "expiry" "expires_at = '99'");
  Alcotest.test_case "redeemed trigger" `Quick
    (altering_trigger "redeemed" "redeemed = 1");
  Alcotest.test_case "digest trigger" `Quick
    (altering_trigger "digest" "grant_hash = x'02'")]]
