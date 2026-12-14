(** Durable host-clock floor for local recovery. This is store infrastructure,
    not a caller-supplied authority or a network-facing time API. *)

type error = Invalid_time | Rollback_detected | Corrupt_clock | Unavailable of Connection.error

val error_message : error -> string
(** A fixed, secret-free operator diagnostic. *)

val observe_with : Connection.t -> now:(unit -> float) -> (int, error) result
(** [observe_with c ~now] must be called inside the caller's
    [Connection.immediate] transaction. It samples [now] there, refuses a
    non-finite, negative, unrepresentable or backward reading, advances the
    persisted microsecond high-water mark and returns that same instant. The
    injected reader is for deterministic tests; production callers use
    {!observe}. *)

val observe : Connection.t -> (int, error) result
(** Production observation from the host wall clock, inside an already-open
    write transaction. *)

val read_with : Connection.t -> now:(unit -> float) -> (int, error) result
(** Sample [now] and compare it with the durable high-water mark without
    changing that marker. A backward, malformed or unavailable reading is
    refused exactly as by {!observe_with}. This is the runner-owned read seam
    for status paths that are contractually non-mutating. *)

val read : Connection.t -> (int, error) result
(** Production non-mutating sample from the host wall clock. *)

val preflight_with : Connection.t -> now:(unit -> float) -> (unit, error) result
(** An independently committed [BEGIN IMMEDIATE] clock observation. A later
    functional refusal does not erase a forward jump already seen here. *)

val preflight : Connection.t -> (unit, error) result
(** Production preflight using the host wall clock. *)
