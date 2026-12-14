(** High-level runner-local content-device membership mutation authority. The
    installed API exposes no raw store mutation and no public-key read. *)

type t
(** Pinned handle to one exact private membership store. *)
type intent
(** Bounded caller request before runner and owner binding. *)
type prepared
(** Exact pending pairing retained under fresh runner authority. *)
type confirmation
(** Single-use local-owner confirmation for a prepared pairing. *)
type ceremony
(** Live non-blocking local TTY confirmation ceremony. *)
type membership
(** Committed membership comparison handle. *)
type scope = Seuil_content_device.Grant.scope = Read | Input | Restore
(** Closed membership permission set shared with content grants. *)

type state =
  | Missing
  | Pending of int64
  | Active of membership
  | Expired of int64
  | Revoked of int64
(** Exact durable state classified at the observed generation. *)

type error =
  | Invalid_input
  | Refused
  | Deadline
  | Unavailable
  | Indeterminate
  | Conflict
(** Closed membership refusal and uncertainty categories. *)

type passkey_request_options = {
  challenge : string;
  rp_id : string;
  allow_credential_id : string;
  timeout_ms : int;
  user_verification : [ `Required ];
}
(** Browser-facing assertion options with mandatory user verification. *)

type passkey_response = { credential_id : string; assertion : Seuil.assertion }
(** Exact credential identifier and authenticator assertion returned by a
    browser. *)

module type PINNED_OWNER_CREDENTIAL = sig
  type t
  (** Consumer-owned pinned credential store handle. *)
  type error
  (** Consumer-private storage error; it is collapsed at this boundary. *)
  type advance = Advanced | Stale_or_inactive | Indeterminate
  (** Atomic sign-counter update outcome. *)

  val lookup_pinned_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    (string * Seuil.stored_credential, error) result
  (** Read the sole active credential identifier and credential. *)

  val advance_sign_count_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    t ->
    credential_id:string ->
    previous:int ->
    next:int ->
    (advance, error) result
  (** Advance exactly [previous] to [next], refusing stale credentials. *)
end

module Passkey (Credentials : PINNED_OWNER_CREDENTIAL) : sig
  type pair_ceremony
  (** Live Add assertion ceremony. *)
  type revoke_ceremony
  (** Live Revoke assertion ceremony. *)
  type pair_confirmation
  (** Single-use verified Add confirmation. *)
  type revoke_confirmation
  (** Single-use verified Revoke confirmation. *)

  val begin_pair_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    Credentials.t ->
    t ->
    relying_party:Seuil.relying_party ->
    prepared ->
    (passkey_request_options * pair_ceremony, error) result
  (** Begin owner verification for the exact prepared Add. *)

  val finish_pair_before :
    deadline:Mtime.t ->
    Credentials.t ->
    pair_ceremony ->
    passkey_response ->
    (pair_confirmation, error) result
  (** Verify and consume one Add assertion ceremony. *)

  val cancel_pair : pair_ceremony -> unit
  (** Invalidate an abandoned Add ceremony; repeated cancellation is safe. *)

  val approve_before :
    deadline:Mtime.t -> t -> pair_confirmation -> (membership, error) result
  (** Consume the verified Add confirmation and commit the membership. *)

  val begin_revoke_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    Credentials.t ->
    t ->
    relying_party:Seuil.relying_party ->
    context:Seuil_id_http.Runner_online_authority.Lanes.t ->
    authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
    intent ->
    (passkey_request_options * revoke_ceremony, error) result
  (** Begin owner verification for exact Revoke under fresh runner authority. *)

  val finish_revoke_before :
    deadline:Mtime.t ->
    Credentials.t ->
    revoke_ceremony ->
    passkey_response ->
    (revoke_confirmation, error) result
  (** Verify and consume one Revoke assertion ceremony. *)

  val cancel_revoke : revoke_ceremony -> unit
  (** Invalidate an abandoned Revoke ceremony; repeated cancellation is safe. *)

  val revoke_before :
    deadline:Mtime.t -> t -> revoke_confirmation -> (unit, error) result
  (** Consume the verified Revoke confirmation and retain revocation. *)
end

val intent :
  id:string ->
  device:string ->
  suite:string ->
  public_key:string ->
  scopes:scope list ->
  (intent, error) result
(** Construct bounded caller comparison data. Subject, runner, resource,
    incarnation, generation and commitment are deliberately absent. *)

type scalar = Integer | Text | Blob
(** Engine-independent storage scalar kind. *)

type predicate =
  | Equal_integer of string * int64
  | Integer_between of string * int64 * int64
  | Length_between of string * int * int
  | Length_equal of string * int
  | Integer_kind of string
  | Greater_than of string * string
  | Difference_at_most of string * string * int64
  | Integer_one_of of string * int64 list
  | Text_one_of of string * string list
  | And of predicate list
(** Engine-independent integrity predicate over named columns. *)

type reference = { table : string; column : string }
(** Foreign-key target in the semantic store model. *)

type column = {
  name : string;
  scalar : scalar;
  primary_key : bool;
  unique : bool;
  nullable : bool;
  default_integer : int64 option;
  reference : reference option;
  checks : predicate list;
}
(** Complete semantic column definition. If exactly one column in a table has
    [primary_key = true], it is the scalar primary key. If more than one does,
    those columns form one table-level composite primary key in declaration
    order; they never denote multiple independent primary-key constraints. *)

type table = { name : string; columns : column list }
(** Semantic table definition in provisioning order. *)
type value = Integer_value of int64
(** Closed initial-row value vocabulary. *)

type initial_row = { table : string; values : value list }
(** The semantic membership-store model. It contains no SQL or engine handle. *)

module type PROVISION_STORAGE = sig
  type transaction
  (** Consumer-owned transaction capability. *)

  val with_empty_private_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    path:string ->
    (transaction -> (unit, error) result) ->
    (unit, error) result
  (** Open an empty private store and commit only an [Ok] callback. *)

  val define_table : transaction -> table -> (unit, error) result
  (** Define exactly one semantic table in the supplied transaction. *)

  val insert_initial : transaction -> initial_row -> (unit, error) result
  (** Consumer-owned custody, transaction and engine adapter. Seuil supplies the
      complete semantic model and initialization order. The adapter commits only
      when its callback returns [Ok]; [Error], including Seuil's final
      pre-commit [Deadline], must roll the transaction back. *)
end

(** The sole production provisioning seam. Seuil defines orchestration and the
    closed result vocabulary; the consumer owns every storage operation. *)
module Provision (Storage : PROVISION_STORAGE) : sig
  val provision_before :
    now:(unit -> Mtime.t) ->
    deadline:Mtime.t ->
    path:string ->
    (unit, error) result
  (** Atomically initialize Seuil's semantic membership model through [Storage].
      Reject an elapsed original deadline before storage, before every semantic
      operation and after the final operation before authorizing commit,
      preserving typed failures including [Deadline]. *)
end

val configure_before :
  now:(unit -> Mtime.t) -> deadline:Mtime.t -> path:string -> (t, error) result
(** Pin the existing private store also read by
    {!Seuil_content_device_recipient.Recipient}. *)

val prepare_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  intent ->
  (prepared, error) result
(** Derive identity from fresh checked lane facts and reserve one retained
    monotone generation. Binding or relay metadata is never authority. *)

val confirm_local_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  (confirmation, error) result
(** Recheck the original lane and require exact text on a freshly opened
    controlling owner TTY within the original deadline. Stdout, stderr and
    aliases are never accepted as the confirmation channel. *)

val begin_local_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  prepared ->
  (ceremony, error) result
(** Freshly recheck the original lane, then open and validate the controlling
    owner TTY. The opaque ceremony remains bound to the preparation's original
    domain, clock and absolute deadline. A caller that abandons a pending
    ceremony must call [cancel_local] from its cleanup path; no GC finalizer
    closes it. *)

val progress_local_before :
  deadline:Mtime.t ->
  ceremony ->
  ([ `Pending | `Confirmed of confirmation ], error) result
(** Perform one bounded non-blocking TTY progress step. A shorter supplied
    deadline is retained; a later value never renews the original deadline. *)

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
(** Recheck the exact lane, atomically consume approval and commit the grant,
    then recheck. A possible commit or failed postcheck is [Indeterminate]; use
    [status_before], never automatic retry, to reconcile. *)

val status_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  intent ->
  (state, error) result
(** Fresh-authority reconciliation of one exact durable intent. Reusing an
    intent identifier with changed payload is [Conflict]. *)

val revoke_before :
  now:(unit -> Mtime.t) ->
  deadline:Mtime.t ->
  t ->
  context:Seuil_id_http.Runner_online_authority.Lanes.t ->
  authority:Seuil_id_http.Runner_online_authority.Lanes.authority ->
  intent ->
  (unit, error) result
(** Fresh-authority, idempotent monotone revocation. History is retained and
    neither rekey nor recovery exists in this API. *)

val id : membership -> string
(** Exact identifier to pass to the recipient read seam. *)

val binding : membership -> Seuil_content_device.Grant.binding
(** Exact binding to pass to the recipient read seam. This is public comparison
    data, not reusable authorization. *)
