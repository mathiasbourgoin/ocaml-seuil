(** Default-off authenticated addition for a fixed sealed owner. No recovery,
    replacement, bootstrap reset, session issuance or live activation. *)

type t
(** Opaque coordinator custody for one authenticated addition. *)

type error =
  | Invalid_configuration
  | Refused
  | Busy
  | Rate_limited
  | Entropy_unavailable
  | Clock_refused
  | Store_unavailable
  | Indeterminate

type begin_result = {
  operation : string;
  binding : string;
  challenge : string;
  credential_ids : string list;
  rp_id : string;
}

type registration_options = {
  challenge : string;
  user_id : string;
  rp_id : string;
}

type status =
  | Unknown
  | Awaiting_assertion
  | Awaiting_registration
  | Completed
  | Closed

val configure :
  Local_db.location ->
  owner_subject:string ->
  rp_id:string ->
  origin:string ->
  now:(unit -> float) ->
  mono_clock:(unit -> Mtime.t) ->
  (t, error) result
(** Pure configuration validation and bounded custody entropy only: no database
    open or mutation. The matching sealed owner is checked inside the original
    deadline-bearing transaction on every subsequent action. *)

val begin_ :
  deadline:Mtime.t ->
  t ->
  session:string ->
  csrf:string ->
  headers:(string * string) list ->
  (begin_result, error) result
(** Check genuine live session/Origin/CSRF and issue operation-bound UV step-up.
    One pending, 20 begins/minute and 256 retained rows per authenticated
    session, 64 active keys maximum.
    Require matching sealed owner/RP and active key. Custody is domain-owned; no
    pending operation is adopted after a restart. *)

val authorize :
  deadline:Mtime.t ->
  t ->
  session:string ->
  csrf:string ->
  headers:(string * string) list ->
  operation:string ->
  binding:string ->
  credential_id:string ->
  assertion:Seuil.assertion ->
  (registration_options, error) result
(** Verify fresh actual signed UV assertion on this operation only, guard its
    counter and issue a distinct registration challenge in one transaction. *)

val finish :
  deadline:Mtime.t ->
  t ->
  session:string ->
  csrf:string ->
  headers:(string * string) list ->
  operation:string ->
  binding:string ->
  response:Seuil.registration_response ->
  (unit, error) result
(** Verify actual UV registration and atomically insert without revoking old
    keys or access. Original request deadline governs open/lock/commit/output;
    uncertain outcomes never authorize automatic retry. *)

val cancel :
  deadline:Mtime.t ->
  t ->
  session:string ->
  csrf:string ->
  headers:(string * string) list ->
  operation:string ->
  binding:string ->
  (unit, error) result
(** Conditional exact pending-operation cancellation only. *)

val status :
  deadline:Mtime.t ->
  t ->
  session:string ->
  csrf:string ->
  headers:(string * string) list ->
  operation:string ->
  binding:string ->
  (status, error) result
(** Exact same-session receipt; terminal retention600seconds, then Unknown,
    which never implies rollback. Pending custody loss refuses continuation. *)

val check_session_context :
  deadline:Mtime.t ->
  t ->
  session:string ->
  csrf:string ->
  headers:(string * string) list ->
  (unit, error) result
(** Check the exact live browser session and CSRF hash under the configured
    sealed owner/RP/origin. This grants no resource authority and creates no
    operation, session, credential or binding. Existing session last_seen and
    Recovery_clock high-water may advance inside the same original-deadline
    transaction. It never rotates CSRF or renews operation custody. Late output
    is Indeterminate and must never deliver the CSRF value. *)

val close : deadline:Mtime.t -> t -> (unit, error) result
(** Caller-deadline-bounded terminal cleanup of this context's custody only.
    Unlike authority-bearing begin/authorize/finish/cancel, cleanup may run
    after challenge/custody expiry. Its logical terminal time is capped at the
    original expiry, so it never renews an expired reconciliation receipt. Close
    only this domain/custody's pending operations. Stale close cannot cancel a
    successor. No raw secret is persisted or logged. *)
