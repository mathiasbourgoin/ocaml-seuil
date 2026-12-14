(* The credential, challenge, redemption and enrolment-grant conformance
   kits run against the id store's real SQLite
   adapters, rollback and separate-connection race cases included.

   Every database is a fresh file, migrated to the current schema, so every
   connection is a real WAL connection with the five pragmas; the kits open
   one connection per race contender inside that contender's own domain
   (Concurrently.race), which is what Connection requires: a handle is used
   only by the domain that opened it. *)

module Connection = Seuil_id_store.Connection
module Schema = Seuil_id_store.Schema
module Single_use = Seuil_id_store.Single_use
module Adapters = Seuil_id_store.Adapters

let get what = function
  | Ok v -> v
  | Error e -> Alcotest.failf "%s: %s" what (Connection.error_message e)

(* One directory for the run's databases, removed at exit. *)
let directory =
  let path = Filename.temp_file "seuil-id-conformance-" "" in
  Sys.remove path;
  Unix.mkdir path 0o700;
  at_exit (fun () ->
      Array.iter (fun f -> try Sys.remove (Filename.concat path f) with Sys_error _ -> ()) (Sys.readdir path);
      try Unix.rmdir path with Unix.Unix_error _ -> ());
  path

let databases = Atomic.make 0

(* A fresh, migrated file database, independent of every other one. *)
let create_database () =
  let path = Filename.concat directory (Printf.sprintf "id-%d.sqlite3" (Atomic.fetch_and_add databases 1)) in
  let c = get "opening a fresh database" (Connection.open_ path) in
  (match Schema.migrate c with
  | Ok _ -> ()
  | Error r -> Alcotest.failf "migrating a fresh database: %s" (Schema.refusal_message r));
  get "closing the migrating connection" (Connection.close c);
  path

(* A new connection, owned by the calling domain. *)
let connect path = get "connecting" (Connection.open_ path)

let fresh_name =
  let n = Atomic.make 0 in
  fun prefix -> Printf.sprintf "%s-%d" prefix (Atomic.fetch_and_add n 1)

module Credentials = struct
  type database = string
  type connection = Connection.t
  type credential_ref = string

  let create_database = create_database
  let connect = connect
  let storage = Adapters.Credentials.storage

  let register c ~subject ~method_ ~digest ~expiry =
    let credential_id = fresh_name "credential" in
    get "registering a credential"
      (Adapters.Credentials.register c ~credential_id ~subject ~method_ ~digest ~expiry);
    credential_id

  let active_credentials c subject =
    match
      get "counting active credentials"
        (Connection.select c "SELECT count(*) FROM credentials WHERE subject = ?1 AND active = 1"
           [ Connection.Text subject ])
    with
    | [ [ Some n ] ] -> int_of_string n
    | _ -> Alcotest.fail "counting active credentials: not one count"

  let absent_ref = "no-such-credential"
end

let now = 1_800_000_000

module Challenges = struct
  type database = string
  type connection = Connection.t
  type challenge_ref = string

  let create_database = create_database
  let connect = connect
  let storage c = Adapters.Challenges.storage c ~now:(fun () -> now)

  let register c ~expired =
    let challenge_hash = fresh_name "challenge-hash" in
    get "registering a challenge"
      (Single_use.issue_challenge c ~challenge_hash ~binding:"kit-binding" ~issued_at:(now - 60)
         ~expires_at:(if expired then now - 1 else now + 3600));
    challenge_hash

  let absent_ref = "no-such-challenge"
end

module Redemptions = struct
  type database = string

  module Storage = Adapters.Redemptions

  let create_database = create_database
  let connect path = Adapters.Redemptions.connect (connect path)
  let insert_invitation t invitation = get "inserting an invitation" (Adapters.Redemptions.add_invitation t invitation)

  let pending_credentials t =
    match
      get "counting pending credentials"
        (Connection.select (Adapters.Redemptions.connection t) "SELECT count(*) FROM pending_credentials" [])
    with
    | [ [ Some n ] ] -> int_of_string n
    | _ -> Alcotest.fail "counting pending credentials: not one count"
end

module Enrolment_grants = struct
  type database = string

  module Storage = Adapters.Enrolment_grants

  let create_database = create_database
  let connect path = Adapters.Enrolment_grants.connect (connect path)
end

module Credential_kit = Seuil_storage_conformance.Credential_kit.Make (Credentials)
module Challenge_kit = Seuil_storage_conformance.Challenge_kit.Make (Challenges)
module Redemption_kit = Seuil_storage_conformance.Redemption_kit.Make (Redemptions)
module Enrolment_grant_kit = Seuil_storage_conformance.Enrolment_grant_kit.Make (Enrolment_grants)

let () =
  Alcotest.run "id store conformance"
    [
      ("credential kit, SQLite adapters", Credential_kit.suite ());
      ("challenge kit, SQLite adapters", Challenge_kit.suite ());
      ("redemption kit, SQLite adapters", Redemption_kit.suite ());
      ("enrolment-grant kit, SQLite adapters", Enrolment_grant_kit.suite ());
    ]
