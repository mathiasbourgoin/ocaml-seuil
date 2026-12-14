(** Dedicated durable device-parent storage. No existing terminal membership or
    ID database is migrated or reinterpreted. *)

type t
(** Pinned private database, owned by the configuring UID and domain. *)

type transaction
(** Callback-scoped handle; every operation refuses after callback return. *)

val provision_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  (unit, Seuil_content_device.Device_authority.error) result
(** Explicitly provision a pre-existing empty 0600 file in private 0700
    ancestry. Never creates a missing file or changes a foreign schema. *)

val configure_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  path:string ->
  (t, Seuil_content_device.Device_authority.error) result
(** Pin and inspect the exact dedicated schema before any writable connection.
    Configure never provisions or migrates. *)

val with_transaction_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  (transaction -> ('a, Seuil_content_device.Device_authority.error) result) ->
  ('a, Seuil_content_device.Device_authority.error) result
(** One SQLite BEGIN IMMEDIATE spans parent checks and the protected callback.
    Every parent writer must use this database. A callback must perform the
    protected effect, not queue unchecked work. An infrastructure failure after
    BEGIN is Indeterminate; external effects cannot be rolled back by SQLite. *)

val lookup_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  transaction ->
  key:Seuil_content_device.Device_authority.key ->
  ( Seuil_content_device.Device_authority.snapshot option,
    Seuil_content_device.Device_authority.error )
  result
(** Read and validate the exact complete parent in the retained transaction. *)

val compare_and_set_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  transaction ->
  key:Seuil_content_device.Device_authority.key ->
  expected:int64 ->
  replacement:Seuil_content_device.Device_authority.snapshot ->
  (unit, Seuil_content_device.Device_authority.error) result
(** Expected zero means absent; every update increments exactly once. Retains
    revoked tombstones. The store refuses more than 2048 distinct parents. *)

val nonce_capacity : int
(** Maximum retained nonce rows: 2048. Issue removes consumed/expired rows
    first. *)

val max_challenge_ttl_seconds : int
(** Maximum finite challenge lifetime: 60 seconds. *)

val issue_challenge_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  binding:string ->
  ttl_seconds:int ->
  (string, Seuil_content_device.Device_authority.error) result
(** Issue through Seuil.Challenge_checked under the original deadline. Binding
    is the raw32 operation digest, TTL is 1..60 seconds. Only the hash is
    persisted. Recovery_clock retains a durable host-clock floor. *)

val consume_challenge_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  binding:string ->
  string ->
  (unit, Seuil_content_device.Device_authority.error) result
(** Guarded one-use consumption survives reopen and serializes across processes.
    Prove device possession cryptographically before consuming. Call before the
    parent-engine lock, then use an operation-bound process-local opaque proof
    exactly once in AUTHORITY.device_before. A nonce alone proves no key. *)
