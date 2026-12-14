(** Operator-approved replacement of a sealed owner's complete active passkey set.
    No operational approval or automatic login is implied by configuration. *)
type t
type operation_id = private int64
type approval = { binding : string; csrf : string }
type begin_result = { context : string; challenge : string; rp_id : string;
  rp_name : string; user_id : string; user_name : string; user_display_name : string }
type error = Invalid_configuration | Refused | Entropy_unavailable |
  Path_refused | Clock_refused | Store_unavailable | Indeterminate
type pending_stage = Approved | Begun
type terminal_reason = Expired | Cancelled | Custody_replaced
type status = Unknown | Prepared | Pending of { expires_at : int; stage : pending_stage }
  | Custody_lost | Completed of { completed_at : int; active_passkeys : int }
  | Terminal of terminal_reason
val operation_id_of_string : string -> (operation_id, error) result
(** Parse a nonsecret exact-operation identifier, granting no authority. *)
val operation_id_to_string : operation_id -> string
(** Canonical decimal identifier. *)
val configure : ?deadline:Mtime.t -> mono_clock:(unit -> Mtime.t) -> Local_db.location -> owner_subject:string -> rp_id:string ->
  origin:string -> (t, error) result
(** Bind a private location and fixed owner/RP; no migration or bootstrap reset.
    Trusted monotonic clock exceptions refuse. Optional deadlines are for direct
    trusted operator callers only; HTTP MUST forward its original absolute
    request deadline on every mutation, never omit or renew it. Checked after
    acquiring the write lock and before commit/delivery. Late committed outcomes
    withhold output and require exact receipt reconciliation. *)
val prepare : ?deadline:Mtime.t -> t -> (operation_id, error) result
(** Reserve a durable identifier before issuance; no grant or revocation. *)
val approve : ?deadline:Mtime.t -> t -> operation_id:operation_id -> (approval, error) result
(** Approve the exact operation; raw grant never leaves custody. *)
val begin_ : ?deadline:Mtime.t -> t -> operation_id:operation_id -> binding:string -> csrf:string ->
  (begin_result, error) result
(** Return fixed creation options after exact operation/context joins. *)
val finish : ?deadline:Mtime.t -> t -> operation_id:operation_id -> binding:string -> csrf:string ->
  context:string -> response:Seuil.registration_response -> (unit, error) result
(** Genuine replacement and subject access revocation commit together. *)
val status : Local_db.location -> operation_id:operation_id -> (status, error) result
(** Exact durable receipt only, never a live-custody or rollback guarantee. *)
val expire_pending : ?deadline:Mtime.t -> t -> (unit, error) result
(** Conditional cleanup of this custody epoch only. *)
val close : ?deadline:Mtime.t -> t -> (unit, error) result
(** Conditional cleanup; stale close cannot cancel a successor. *)
