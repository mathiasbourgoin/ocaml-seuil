(** Private transactional content-device membership store. No online authority
    is constructed here. *)

type t
type intent
type identity
type prepared
type revoke_prepared
type confirmation
type ceremony
type membership

type state =
  | Missing
  | Pending of int64
  | Active of membership
  | Expired of int64
  | Revoked of int64

type error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
  | Conflict

val intent :
  id:string ->
  device:string ->
  suite:string ->
  public_key:string ->
  scopes:Seuil_content_device.Grant.scope list ->
  (intent, error) result
(** Validate caller-owned comparison data. It carries no runner identity or
    authority. *)

val identity :
  subject:string ->
  runner:string ->
  resource:string ->
  incarnation:string ->
  identity
(** Build identity only inside the installed wrapper after an opaque lane check.
    This private constructor is unavailable to consumers. *)

val configure_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> path:string -> (t, error) result
(** Pin an existing exact private content-grant store and its nonroot owner. *)

val prepare_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  identity:identity ->
  intent ->
  (prepared, error) result
(** Reconcile or reserve one exact intent and atomically allocate its retained
    monotone generation. No membership becomes active. *)

val confirm_local_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  (confirmation, error) result
(** Require the exact challenge on a freshly opened controlling owner TTY.
    Refuses when that terminal is stdout, stderr or aliases either. *)

val begin_local_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  (ceremony, error) result
(** Open and validate the controlling owner TTY and construct the canonical
    prompt. The returned ceremony is opaque and bound to this domain, clock and
    absolute deadline. A caller that abandons a pending ceremony must call
    [cancel_local] from its cleanup path; no GC finalizer closes it. *)

val progress_local_before :
  deadline:Mtime.t ->
  ceremony ->
  ([ `Pending | `Confirmed of confirmation ], error) result
(** Perform at most one non-blocking TTY I/O operation. A shorter deadline is
    retained permanently; a later deadline can never renew the ceremony. *)

val cancel_local : ceremony -> unit
(** Close and permanently invalidate a pending ceremony. Call this on every
    abandoned pending path. Repeated cancellation is harmless. *)

val approve_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  confirmation ->
  (membership, error) result
(** Consume confirmation and approval as one serialized durable membership
    commit. A possible commit is [Indeterminate]. *)

val confirm_passkey_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  prepared ->
  (confirmation, error) result
(** Private installed-wrapper seam: create the same one-shot durable
    confirmation after WebAuthn has already supplied user confirmation. *)

val prepare_revoke_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  identity:identity ->
  intent ->
  (revoke_prepared, error) result
(** Snapshot one exact existing generation for a later closed revocation. *)

val revoke_prepared_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  revoke_prepared ->
  (unit, error) result
(** Recheck and monotonically revoke the exact retained snapshot. *)

val status_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  identity:identity ->
  intent ->
  (state, error) result
(** Reconcile exact durable state. A changed payload for the same intent is
    [Conflict]. *)

val revoke_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  identity:identity ->
  intent ->
  (unit, error) result
(** Monotonically revoke an exact pending or active intent and retain history.
*)

val membership_id : membership -> string
(** Stable intent identifier used by the recipient read seam. *)

val membership_binding : membership -> Seuil_content_device.Grant.binding
(** Exact retained binding used by the recipient read seam. *)

val prepared_binding : prepared -> Seuil_content_device.Grant.binding

val revoke_prepared_binding :
  revoke_prepared -> Seuil_content_device.Grant.binding
(** Private wrapper comparison data for binding fresh online authority. *)

val requested_scopes : intent -> Seuil_content_device.Grant.scope list
(** Exact requested scopes. Private to the installed wrapper, which compares
    them with freshly checked runner-lane facts before touching storage. *)
