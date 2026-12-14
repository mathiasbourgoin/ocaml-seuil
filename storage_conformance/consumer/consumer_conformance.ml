(* what a consumer writes to run seuil's storage conformance
   kits against its own adapters: one fixture per kit, adapting its store's
   seeding and connection handling to the kit's FIXTURE, and nothing
   copied from seuil's own test sources. *)

module Credentials = struct
  type database = Consumer_store.database
  type connection = Consumer_store.connection
  type credential_ref = int

  let create_database = Consumer_store.create
  let connect = Consumer_store.connect
  let storage = Consumer_store.Credentials.storage
  let register = Consumer_store.Credentials.register
  let active_credentials = Consumer_store.Credentials.active_credentials
  let absent_ref = 0
end

module Challenges = struct
  type database = Consumer_store.database
  type connection = Consumer_store.connection
  type challenge_ref = int

  let create_database = Consumer_store.create
  let connect = Consumer_store.connect
  let storage = Consumer_store.Challenges.storage
  let register = Consumer_store.Challenges.register
  let absent_ref = 0
end

module Redemptions = struct
  type database = Consumer_store.database

  module Storage = Consumer_store.Redemptions

  let create_database = Consumer_store.create
  let connect = Consumer_store.connect
  let insert_invitation = Consumer_store.Redemptions.insert_invitation
  let pending_credentials = Consumer_store.Redemptions.pending_credentials
end

module Enrolment_grants = struct
  type database = Consumer_store.database

  module Storage = Consumer_store.Enrolment_grants

  let create_database = Consumer_store.create
  let connect = Consumer_store.connect
end

module Credential_kit = Seuil_storage_conformance.Credential_kit.Make (Credentials)
module Challenge_kit = Seuil_storage_conformance.Challenge_kit.Make (Challenges)
module Redemption_kit = Seuil_storage_conformance.Redemption_kit.Make (Redemptions)
module Enrolment_grant_kit = Seuil_storage_conformance.Enrolment_grant_kit.Make (Enrolment_grants)

let () =
  Alcotest.run "consumer storage conformance"
    [
      ("credential kit", Credential_kit.suite ());
      ("challenge kit", Challenge_kit.suite ());
      ("redemption kit", Redemption_kit.suite ());
      ("enrolment-grant kit", Enrolment_grant_kit.suite ());
    ]
