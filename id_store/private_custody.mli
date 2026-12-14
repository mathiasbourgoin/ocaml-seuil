(** Linux-local advisory custody of an operator-protected permanent anchor.
    Legacy version-one and version-two profiles remain unguarded. The explicit
    version-three and candidate version-four profiles retain and check this
    handle for their owned lifetime.
    Cooperating callers only; privileged anchor replacement defeats the premise.
    Unrestricted fork while holding custody is unsupported. *)

type t
(** Opaque owned handle; no descriptor or explicit unlock operation escapes. *)

type error = Busy | Refused | Unavailable | Unsupported

val acquire : Private_local_file.anchor -> (t, error) result
(** Independently open the existing validated anchor, nonblocking flock and
    atomic CLOEXEC, then recheck the pinned identity. Never create or repair. *)

val close : t -> (unit, error) result
(** Owner-Domain idempotent close. Foreign Domain returns Refused without
    touching the descriptor. Close only after the caller's actual owned work has
    drained. *)

val check : t -> (unit, error) result
(** Revalidate current owner-Domain custody and the pinned protected anchor.
    Closed, foreign or changed-anchor handles refuse; no descriptor escapes. *)

type liveness
(** Opaque read-only close-liveness token, not anchor or storage authority. *)

val liveness : t -> (liveness, error) result
(** Mint only after an actual current owner-Domain custody check. *)

val still_live : liveness -> bool
(** Atomic read permitted in a recipient Domain. Owner close invalidates before
    release, including failed release; reacquisition never revives old tokens.
    This does not revalidate anchor identity, owner SQL or peer freshness. *)

val revision : liveness -> int
(** Read-only transaction stamp shared by every context using this acquisition. *)

val advance_revision : t -> (unit,error) result
(** Owner-Domain only, before every owned transaction including failed/read
    attempts. Saturation invalidates liveness and refuses without wrap/reset;
    foreign attempts cannot advance. No descriptor or mutation authority escapes. *)
