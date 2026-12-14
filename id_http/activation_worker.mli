(** Private single persistent systhread; callbacks run only there, never Eio effects.
    State must be constructed and disposed there; it is never returned to Eio. *)
type 's t
type 's job
type error = Busy | Closed | Deadline
val protect_cleanup : finally:(unit -> unit) -> (unit -> 'a) -> 'a
(** Private composition utility. Always attempt cleanup; preserve an original
    exception and raw backtrace even when cleanup also fails. A cleanup failure
    propagates when the primary operation succeeded. No exception is logged. *)
val configure : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  initialize:(unit -> 's) -> dispose:('s -> unit) -> ('s t,error) result
val configure_owned : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  initialize:(unit -> 's) -> dispose:('s -> unit) -> ('s t,error) result
(** Same worker lifecycle using the separately bounded two-context lane-owner
    pool. Failed initialization and cancellation retain admission until cleanup
    drains; the legacy singleton constructor is unchanged. *)
val configure_queued : sw:Eio.Switch.t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  max_pending_jobs:int -> initialize:(unit -> 's) -> dispose:('s -> unit) -> ('s t,error) result
(** Same Legacy state-owning worker with a bounded FIFO admission queue.
    Capacity1–16 includes executing/draining jobs and waiting callers; invalid
    capacity returns Closed. Does not consume the separate Owned pool. *)
val with_job : 's t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  ('s job -> 'a) -> ('a,error) result
(** Holds global admission across all caller Eio/network stages and worker slices.
    Deadline/cancellation retains admission until actual pending cleanup ends.
    A queued worker rejects this immediate entry point with Closed; use
    [with_job_queued] so admission cannot bypass its retained capacity. *)
val with_job_queued : 's t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  ('s job -> 'a) -> ('a,error) result
(** Pre-effect FIFO waiting using the same original deadline. Full retained
    capacity returns Busy; unconfigured queue returns Closed. Queued cancellation
    releases only an unadmitted reservation; admitted work retains its permit
    and capacity until actual drain. Close wakes waiters without state access. *)
val submit : 's job -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t ->
  ('s -> 'a) -> ('a,error) result
val close : 's t -> mono_clock:_ Eio.Time.Mono.t -> deadline:Mtime.t -> (unit,error) result
val after_current : 's t -> ('s -> unit) -> (unit,error) result
(** One-shot owned cleanup notification, not authority admission. Runs on the
    state thread after an already accepted task and before another submission;
    shutdown drains it before disposal. An exception ends the worker and is
    propagated through its existing shutdown outcome. *)
