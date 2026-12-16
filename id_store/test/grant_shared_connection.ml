(* One SQLite connection shared by two systhreads of the same domain.
   Observers schedule an interleaving without altering SQL or secrets. *)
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

let checked_observe c callback =
  ignore (ok_connection "observe" (Connection.observe c callback))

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

let shared_connection_commit_takeover () =
  with_database (fun c ->
    let owner_domain = Domain.self () in
    let owner_thread = Thread.id (Thread.self ()) in
    let worker_same_domain = ref false in
    let worker_different_thread = ref false in
    let rolled_back = ref None in
    let begun = ref None in
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    checked_observe c (fun sql ->
      if sql = "COMMIT" && Thread.id (Thread.self ()) = owner_thread then (
        let worker = Thread.create (fun () ->
          worker_same_domain := Domain.self () = owner_domain;
          worker_different_thread := Thread.id (Thread.self ()) <> owner_thread;
          rolled_back := Some (Connection.exec c "ROLLBACK");
          begun := Some (Connection.exec c "BEGIN IMMEDIATE")) () in
        Thread.join worker));
    let result = Guard.issue_enrolment_grant old_proof
      ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
      ~resource_name:Fun.id storage ~now:5. ~ttl:10.
      ~subject:"ada" ~method_:"passkey" store in
    checked_observe c ignore;
    Alcotest.(check bool) "worker shares owner domain" true !worker_same_domain;
    Alcotest.(check bool) "worker has a different thread identity" true !worker_different_thread;
    let rows = ok_connection "grant count"
      (Connection.select c "SELECT count(*) FROM enrolment_grants" []) in
    let safe = match result with
      | Error Seuil.Denied -> rows = [ [ Some "0" ] ]
      | Ok secret ->
        let digest = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token secret) in
        let matching = ok_connection "matching committed grant"
          (Connection.select c
            "SELECT count(*) FROM enrolment_grants WHERE grant_hash = ?1"
            [ Connection.Blob digest ]) in
        matching = [ [ Some "1" ] ] in
    Alcotest.(check bool) "returned secret always has a committed grant row" true safe;
    Alcotest.(check bool) "foreign-thread rollback rejected" true
      (match !rolled_back with Some (Error Connection.Foreign_thread) -> true | _ -> false);
    Alcotest.(check bool) "foreign-thread BEGIN rejected" true
      (match !begun with Some (Error Connection.Foreign_thread) -> true | _ -> false))

let foreign_thread_read_refused () =
  with_database (fun c ->
    let owner_domain = Domain.self () in
    let same_domain = ref false in
    let read = ref None in
    let worker = Thread.create (fun () ->
      same_domain := Domain.self () = owner_domain;
      read := Some (Connection.select c "SELECT 1" [])) () in
    Thread.join worker;
    Alcotest.(check bool) "reader shares owner domain" true !same_domain;
    Alcotest.(check bool) "foreign-thread read rejected" true
      (match !read with Some (Error Connection.Foreign_thread) -> true | _ -> false))

let same_thread_observer_cannot_replace_transaction () =
  with_database (fun c ->
    let rollback_result = ref None in
    let begin_result = ref None in
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    checked_observe c (fun sql ->
      if sql = "COMMIT" then (
        rollback_result := Some (Connection.exec c "ROLLBACK");
        begin_result := Some (Connection.exec c "BEGIN IMMEDIATE")));
    let result = Guard.issue_enrolment_grant old_proof
      ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
      ~resource_name:Fun.id storage ~now:5. ~ttl:10.
      ~subject:"ada" ~method_:"passkey" store in
    checked_observe c ignore;
    let durable = match result with
      | Error Seuil.Denied -> false
      | Ok secret ->
        let digest = Seuil_id_store.Adapters.digest_bytes (Seuil.hash_token secret) in
        let rows = ok_connection "matching committed grant"
          (Connection.select c
            "SELECT count(*) FROM enrolment_grants WHERE grant_hash = ?1"
            [ Connection.Blob digest ]) in
        rows = [ [ Some "1" ] ] in
    Alcotest.(check bool) "same-thread observer cannot return phantom secret"
      true durable;
    Alcotest.(check bool) "nested rollback rejected" true
      (match !rollback_result with Some (Error Connection.Reentrant) -> true | _ -> false);
    Alcotest.(check bool) "nested begin rejected" true
      (match !begin_result with Some (Error Connection.Reentrant) -> true | _ -> false))

let throwing_observer_cannot_block_rollback () =
  with_database (fun c ->
    let commit_seen = ref 0 in
    let rollback_seen = ref 0 in
    checked_observe c (fun sql ->
      if sql = "COMMIT" then (incr commit_seen; failwith "observer failure")
      else if sql = "ROLLBACK" then (incr rollback_seen; failwith "observer failure"));
    let outcome = Connection.immediate c (fun () ->
      match Connection.exec c "INSERT INTO enrolment_grants (grant_hash, subject, method, expires_at) VALUES (x'01', 'ada', 'passkey', '2')" with
      | Ok () -> Ok ()
      | Error e -> Alcotest.fail (Connection.error_message e)) in
    checked_observe c ignore;
    Alcotest.(check int) "commit observer was exercised" 1 !commit_seen;
    Alcotest.(check int) "internal rollback bypasses observer" 0 !rollback_seen;
    Alcotest.(check bool) "throwing commit observer refuses" true
      (match outcome with Error _ -> true | _ -> false);
    let rows = ok_connection "grant count after rollback"
      (Connection.select c "SELECT count(*) FROM enrolment_grants" []) in
    Alcotest.(check bool) "uncommitted row was removed" true
      (rows = [ [ Some "0" ] ]);
    let next = Connection.immediate c (fun () -> Ok ()) in
    Alcotest.(check bool) "rollback clears the transaction" true
      (match next with Ok (Ok ()) -> true | _ -> false))

let deferred_constraint_rejects_commit_without_a_secret () =
  with_database (fun c ->
    let foreign_keys = ok_connection "foreign key setting"
      (Connection.select c "PRAGMA foreign_keys" []) in
    Alcotest.(check (list (list (option string))))
      "deferred foreign key checks are enabled" [ [ Some "1" ] ] foreign_keys;
    let ddl = [
      "CREATE TABLE grant_parent (id INTEGER PRIMARY KEY)";
      "CREATE TABLE grant_blocker (parent_id INTEGER REFERENCES grant_parent(id) DEFERRABLE INITIALLY DEFERRED)";
      "CREATE TRIGGER grant_commit_fail AFTER INSERT ON enrolment_grants BEGIN INSERT INTO grant_blocker(parent_id) VALUES (9); END";
    ] in
    List.iter (fun sql -> ignore (ok_connection "deferred constraint setup"
      (Connection.exec c sql))) ddl;
    let commits = ref 0 in
    checked_observe c (fun sql -> if sql = "COMMIT" then incr commits);
    let store = Grants.connect c in
    let module Storage = Grants in
    let storage :
      (module Seuil.ENROLMENT_GRANT_STORAGE with type t = Storage.t) =
      (module Storage) in
    let result = Guard.issue_enrolment_grant old_proof
      ~issuance:(fun _ -> request "enrolment-grant/ada" 2)
      ~resource_name:Fun.id storage ~now:5. ~ttl:10.
      ~subject:"ada" ~method_:"passkey" store in
    checked_observe c ignore;
    Alcotest.(check int) "SQLite attempted one real COMMIT" 1 !commits;
    Alcotest.(check bool) "real COMMIT failure returned no secret" true
      (match result with Error Seuil.Denied -> true | Ok _ -> false);
    Alcotest.(check bool) "deferred COMMIT error reached the store" true
      (Option.is_some (Grants.failure store));
    let grants = ok_connection "grant count after failed COMMIT"
      (Connection.select c "SELECT count(*) FROM enrolment_grants" []) in
    let blockers = ok_connection "deferred child count after failed COMMIT"
      (Connection.select c "SELECT count(*) FROM grant_blocker" []) in
    Alcotest.(check (list (list (option string)))) "grant was rolled back"
      [ [ Some "0" ] ] grants;
    Alcotest.(check (list (list (option string)))) "deferred child was rolled back"
      [ [ Some "0" ] ] blockers;
    Alcotest.(check bool) "connection is usable after failed COMMIT" true
      (match Connection.immediate c (fun () -> Ok ()) with
       | Ok (Ok ()) -> true | _ -> false))

let () = Alcotest.run "Seuil shared-connection grant outcome" [
  "two systhreads", [
    Alcotest.test_case "commit takeover cannot return a phantom secret"
      `Quick shared_connection_commit_takeover;
    Alcotest.test_case "foreign-thread read is refused" `Quick foreign_thread_read_refused;
    Alcotest.test_case "same-thread observer cannot replace the transaction"
      `Quick same_thread_observer_cannot_replace_transaction;
    Alcotest.test_case "throwing observer cannot block rollback" `Quick
      throwing_observer_cannot_block_rollback;
  ];
  "commit failure", [
    Alcotest.test_case "deferred constraint rejects COMMIT without a secret"
      `Quick deferred_constraint_rejects_commit_without_a_secret;
  ];
]
