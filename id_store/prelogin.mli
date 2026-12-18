(** Durable, hash-only context for a browser before passkey login. This module
    does not parse HTTP, grant a subject, or listen on a port. Every operation
    uses the caller's domain-owned {!Connection.t}. *)

type denial =
  | Invalid_input
  | Clock_rewound
  | Rate_limited
  | Capacity_exhausted
  | Refused
  | Unavailable
(** Secret-free refusals. [Refused] intentionally does not distinguish an
    unknown handle, wrong CSRF, expired or already consumed context. *)

val create :
  Connection.t -> now:int -> handle:string -> csrf:string -> (unit, denial) result
(** Insert a context for five minutes, persisting only SHA-256 hashes. Require
    distinct service-drawn secrets of at least 32 bytes. A read-only admission
    check refuses a saturated quota or rewound clock without opening a write
    transaction or cleaning expired rows. An admitted request rechecks under
    the immediate write lock, then cleans expired rows and inserts atomically.
    A concurrent contender can therefore acquire the write lock and still be
    refused by the recheck; that refusal rolls back without cleanup. The
    durable 20-creations-per-rolling-minute and 256-live-row caps remain global
    across anonymous callers. An ingress used for isolated integration must
    apply its own admission policy. The service must provide cryptographically
    secure draws. *)

val live_challenge :
  Connection.t -> now:int -> handle:string -> csrf:string -> (string option, denial) result
(** Return the current 32-byte challenge hash of a live context, if one was
    bound. A wrong pair and a consumed or expired context all refuse. *)

val bind_challenge :
  Connection.t -> now:int -> handle:string -> csrf:string -> challenge:string ->
  (unit, denial) result
(** Replace the one outstanding challenge hash of an authenticated pre-login
    context. Call inside the same transaction that issues the WebAuthn row. *)

val bind_once :
  Connection.t -> now:int -> handle:string -> csrf:string -> value:string ->
  (unit, denial) result
(** Bind a browser enrolment row to one 32-byte opaque coordinator context.
    Unlike login's replaceable challenge binding, this write only succeeds
    while the row is unbound. It stores the SHA-256 digest, never [value]. *)

val matches_binding :
  Connection.t -> now:int -> handle:string -> csrf:string -> value:string ->
  (unit, denial) result
(** Require the live row's stored digest to match [value] in constant time. *)

val consume :
  Connection.t -> now:int -> handle:string -> csrf:string -> (unit, denial) result
(** Mark a live context used once. Call in the same transaction as the Seuil
    ceremony, counter update and browser session insertion. *)

val scoped_storage :
  Connection.t -> now:float -> challenge_hash:string ->
  (module Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)
(** The WebAuthn read store, except [find] is visible only for the 32-byte
    challenge hash bound to this context. It compares raw digests in constant
    time using Digestif because Seuil's [token_digest] is abstract and only
    its raw digest can be persisted. Seuil still verifies the signed bytes,
    RP, origin, UV policy and signature. *)
