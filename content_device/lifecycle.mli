(** Backend-independent content-device lifecycle values.

    This module carries comparison data, canonical intent digests and opaque
    offers. It grants no authority and performs no storage mutation. *)

type joined_tuple = {
  membership_generation : int64;
  client_version : int64;
  sender_key_epoch : int64;
}
(** The three counters advanced by one serialized lifecycle transition. *)

type operation = Add | Revoke | Recover
(** A stable lifecycle intent operation. Abort targets an existing pending
    intent and is deliberately not an operation constructor. *)

type counters = { old_value : int64; new_value : int64 }
(** Exact recovery counter-reset acknowledgement. *)

type intent
(** Canonical, immutable intent. Its representation is private. *)

type opaque_offer
(** Bounded offer bytes. No accessor exposes the protected bytes. *)

type relay_metadata = {
  intent_id : string;
  intent_digest : string;
  expires_at_us : int64;
}
(** Closed secret-free relay metadata. Digests are raw 32-byte SHA-256 values. *)

type status =
  | Missing
  | Pending of status_fields
  | Committed of status_fields
  | Expired of status_fields
  | Revoked of status_fields
  | Aborted of status_fields
(** Exact-intent reconciliation. No constructor contains an offer, public key,
    protected payload or reusable authority. *)

and status_fields = {
  operation : operation;
  intent_digest : string;
  joined : joined_tuple;
  key_digest : string;
  counters : counters option;
}
(** The complete classified status payload. *)

type error = Invalid_input | Conflict | Refused | Deadline | Unavailable | Indeterminate
(** Closed refusal categories; [Indeterminate] requires read-only status
    reconciliation and never authorizes mutation replay. *)

val max_offer_bytes_v1 : int
(** Immutable v1 offer bound: 65,536 bytes. *)

val max_offer_lifetime_us_v1 : int64
(** Immutable v1 lifetime bound: 604,800 seconds. *)

val max_pending_per_owner_runner_v1 : int
(** Immutable v1 live Pending bound for one owner/runner pair: 32. *)

val max_pending_store_v1 : int
(** Immutable v1 store-wide live Pending bound: 200. *)

val max_delivery_claims_v1 : int
(** Immutable v1 authenticated delivery bound: 16. *)

val terminal_retention_us_v1 : int64
(** Immutable v1 public terminal-status retention: 30 days. *)

val audit_retention_us_v1 : int64
(** Immutable v1 secret-free audit retention: 365 days. *)

val max_audit_rows_v1 : int
(** Immutable v1 store-wide audit bound: 65,536 rows. *)

val offer : string -> (opaque_offer, error) result
(** Validate non-empty protected bytes within {!max_offer_bytes_v1}. *)

val offer_matches : intent -> opaque_offer -> bool
(** Verify the exact opaque offer against its bound digest without exposing its
    bytes. *)

val intent :
  id:string ->
  operation:operation ->
  runner:string ->
  resource:string ->
  incarnation:string ->
  owner_subject:string ->
  device:string ->
  key_digest:string ->
  predecessor:joined_tuple ->
  proposed:joined_tuple ->
  scopes:Grant.scope list ->
  counters:counters option ->
  offer:opaque_offer ->
  expires_at_us:int64 ->
  (intent, error) result
(** Build version-one canonical bytes and their domain-separated SHA-256
    digest. Scopes must be non-empty and canonical. Add advances generation by
    one; Revoke and Recover advance all three components by one. *)

val intent_id : intent -> string
(** Stable caller identifier, never authority. *)

val intent_digest : intent -> string
(** Raw 32-byte digest of the complete canonical intent. *)

val metadata : intent -> relay_metadata
(** Secret-free relay metadata. *)

val operation : intent -> operation
(** The stable operation kind. *)

val predecessor : intent -> joined_tuple
(** Exact predecessor tuple. *)

val proposed : intent -> joined_tuple
(** Exact proposed tuple. *)

val key_digest : intent -> string
(** Bound raw 32-byte key digest. *)

val counters : intent -> counters option
(** Bound recovery counters, present only for Recover. *)

val runner : intent -> string
(** Bound runner identifier, comparison data only. *)

val resource : intent -> string
(** Bound resource identifier, comparison data only. *)

val incarnation : intent -> string
(** Bound runner incarnation, comparison data only. *)

val owner_subject : intent -> string
(** Bound authenticated owner subject, comparison data only. *)

val device : intent -> string
(** Bound device identifier, comparison data only. *)

val scopes : intent -> Grant.scope list
(** Canonical requested scope order. *)

val offer_digest : intent -> string
(** Raw 32-byte digest of the opaque offer, never the offer bytes. *)

val expires_at_us : intent -> int64
(** Bound absolute runner-clock expiry in microseconds. *)

val canonical_bytes : intent -> string
(** Versioned canonical bytes. They contain identifiers and digests but no
    offer bytes, public key or reusable authority. Intended for exact private
    persistence and equality checks. *)

val equal_intent : intent -> intent -> bool
(** Constant-shape equality over canonical bytes. *)

(** Consumers must prepare unusable key material in their independent store,
    pause sealing while status is Pending, and activate only an exact matching
    Committed tuple. Expired, Revoked, Aborted, and Missing after retention all
    retire prepared material. This is a reconciliation barrier, not a
    cross-store transaction. *)
val activation_matches : expected:status_fields -> status -> bool
