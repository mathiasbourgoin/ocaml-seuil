(** Private durable lifecycle kernel over the exact content-grant v2 store. *)

type t
type prepared
type maintenance
(** Exact store identity, cutoff and immutable retention bound for one cold
    maintenance operation. *)

type error =
  | Invalid_input
  | Conflict
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate

val configure_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> path:string -> (t, error) result
(** Pin and verify one exact v2 content-grant store. *)

val prepare_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  Seuil_content_device.Lifecycle.intent ->
  (prepared, error) result
(** Idempotently retain one exact authorized Pending intent. *)

val resume_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  Seuil_content_device.Lifecycle.intent ->
  Seuil_content_device.Lifecycle.opaque_offer ->
  (prepared, error) result
(** Reopen an exact durable Pending after process exit. The canonical intent
    and opaque offer must both match the row created by the owner-authenticated
    prepare. This grants no reusable owner authority; mutation still performs
    its fresh runner check in the caller. *)

val claim_delivery_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  Seuil_content_device.Lifecycle.opaque_offer ->
  (Seuil_content_device.Lifecycle.relay_metadata, error) result
(** Count one authenticated exact-offer delivery, bounded by v1 policy. *)

val commit_add_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  authorize:(unit -> (unit, error) result) ->
  public_key:string ->
  (Seuil_content_device.Lifecycle.status, error) result
(** Atomically consume Pending, install the bound membership, and advance the
    joined tuple by the exact Add transition. *)

val commit_revoke_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  authorize:(unit -> (unit, error) result) ->
  (Seuil_content_device.Lifecycle.status, error) result
(** Atomically revoke the exact active target and advance all tuple fields. *)

val commit_recover_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  authorize:(unit -> (unit, error) result) ->
  public_key:string ->
  (Seuil_content_device.Lifecycle.status, error) result
(** Atomically revoke every prior owner membership, install only the bound new
    membership, and advance all tuple fields. *)

val abort_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  authorize:(unit -> (unit, error) result) ->
  (Seuil_content_device.Lifecycle.status, error) result
(** Terminalize the target Pending intent. A terminal retry is read-only. *)

val status_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  Seuil_content_device.Lifecycle.intent ->
  (Seuil_content_device.Lifecycle.status, error) result
(** Read exact secret-free status, deriving expiry without writing. *)

val compact_request_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (maintenance, error) result
(** Read the authoritative clock and mint the safe audit-compaction request. *)
val cleanup_request_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> (maintenance, error) result
(** Read the authoritative clock and mint the safe terminal-cleanup request. *)
val maintenance_binding : string -> maintenance -> string
(** Domain-separate and digest an operation with its exact maintenance request. *)

module For_testing : sig
  val status_before_at :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    Seuil_content_device.Lifecycle.intent ->
    micros:int ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Exercise the storage-bound status projection at one exact clock reading.
      This private module is not installed and cannot replace the production
      {!status_before} clock. *)
  val maintenance_with_cutoff : maintenance -> cutoff_us:int64 -> maintenance
  (** Substitute only the cutoff for operation-binding negative controls. *)
  val status_before_clock_error :
    now:(unit -> Mtime.t) -> deadline:Mtime.t -> t ->
    Seuil_content_device.Lifecycle.intent -> Seuil_id_store.Recovery_clock.error ->
    (Seuil_content_device.Lifecycle.status, error) result
  (** Inject one already-classified read-clock error without mutating storage. *)
  val transaction_failure : Seuil_id_store.Connection.transaction_failure -> error
  (** Project a controlled transaction-boundary failure into the public
      lifecycle taxonomy. *)
end

val compact_audit_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> request:maintenance -> runner:string ->
  resource:string -> incarnation:string -> owner_subject:string ->
  (int, error) result
(** Explicit cold authorized compaction of audit rows older than v1 retention. *)

val cleanup_status_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> t -> request:maintenance -> runner:string ->
  resource:string -> incarnation:string -> owner_subject:string ->
  (int, error) result
(** Explicit cold cleanup of terminal statuses past v1 retention. *)
