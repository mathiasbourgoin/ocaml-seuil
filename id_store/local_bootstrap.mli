(** First-owner grant custody, separate from operator recovery.

    Only a trusted host configures the fixed owner. The private transport must
    verify its kernel peer before calling [approve]; this module does not turn
    untrusted browser input into approval. It issues no browser session. *)

type t
(** One fixed private store/RP/owner and at most one in-memory grant. Confined
    to the creating Domain, like {!Connection.t}; other Domains refuse before
    reading or mutating custody. A second Domain configures its own instance. *)

type approval = { binding : string; csrf : string }
(** Browser-bound capabilities; never a recovery grant. Deliver only in the
    authenticated same-origin browser exchange, never argv, URL or logs. *)

type begin_result = { context : string; challenge : string }
(** Existing WebAuthn ceremony values after confirmed durable Begin. *)

type error =
  | Invalid_configuration
  | Refused
  | Entropy_unavailable
  | Path_refused
  | Clock_refused
  | Store_unavailable
  | Indeterminate
(** Fixed secret-free refusal categories. An indeterminate commit releases no
    capability and must not trigger an automatic approval/Finish retry. *)

val error_message : error -> string
(** Fixed category text, without SQL, paths, exception strings or secrets. *)

val configure :
  Local_db.location -> owner_subject:string -> rp_id:string -> origin:string ->
  (t, error) result
(** Explicit trusted configuration on an existing current-schema private store.
    The singleton owner/RP fields are immutable. Any existing owner credential
    history seals bootstrap permanently, including inactive credentials.
    Reopening invalidates a pending approval whose plaintext custody was lost.
    This operation does not migrate the store. *)

val approve : t -> (approval, error) result
(** Recheck permanent closure and credential history under the write lock.
    Atomically insert one hash-only audited grant and pending browser binding;
    retain the plaintext grant internally and release binding/CSRF only after
    confirmed commit. Fixed 600-second maximum, one live pending approval. *)

val begin_ : t -> binding:string -> csrf:string -> (begin_result, error) result
(** Require the exact live pending/browser/custody join, then commit the
    existing RP-bound Begin. No caller subject, grant or timestamp is accepted. *)

val finish :
  t -> binding:string -> csrf:string -> context:string ->
  response:Seuil.registration_response -> (string, error) result
(** Verify the ceremony and exact custody/browser join, insert the first
    credential, consume grant/challenge/context and permanently close bootstrap
    in one owned transaction. Return the credential identifier only after
    confirmed commit; it is not a browser session. Clear plaintext custody
    after success, observed expiry, close or an indeterminate write outcome.
    This store-only module has no background timer: every operation drops
    expired custody before its transaction body; the future transport lifetime
    must also clear custody when its deadline elapses without requests. *)

val close : t -> unit
(** Drop the in-memory grant. Further use refuses. This is not a reset or a
    recovery operation and cannot reopen permanently closed bootstrap.
    A foreign-Domain close is a no-op, not authority to alter another Domain's
    custody. Strings are immutable: clearing references is not a physical zeroization
    guarantee. *)

val check_available : t -> (unit, error) result
(** Trusted host startup readiness: recheck the exact immutable open state and
    absence of any credential history in the owned transaction. No grant or
    context is issued. Owned-Domain refusals drop custody; foreign Domain calls
    cannot alter it. This is not an authentication proof or a reset operation. *)

val expire_pending : t -> (unit, error) result
(** Trusted host expiry operation using the existing wall-clock transaction.
    Clear expired custody and terminalize its grant/context. Owned-Domain
    errors drop local custody; a foreign Domain refuses without changing it.
    A not-yet-expired current approval survives this operation. This API alone
    does not impose an idle timer: the transport separately applies its
    generation-bound monotonic deadline and drops custody regardless of wall
    clock progress. *)
