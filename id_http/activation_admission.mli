(** Process-wide admission for the isolated one-context prototype.
    This private helper constructs no principal, checkpoint or authority. *)
type t
type job
val configure : unit -> (t, unit) result
(** Reserve the sole context before any worker can be created. *)
val configure_owned : unit -> (t, unit) result
(** Separate process-wide pool of at most two lane-owner contexts. This does not
    consume or release the legacy singleton reservation. Closed contexts retain
    their reservation until their current job actually finishes. *)
val begin_job : t -> (job, unit) result
(** Reserve one identity for the entire Eio orchestration, not one slice. *)
val cancel : t -> job -> unit
(** First-wins cancellation suppresses publication without releasing admission. *)
val publishable : t -> job -> bool
val finish_job : t -> job -> unit
(** Release only the matching identity after its actual worker cleanup ends. *)
val close : t -> unit
(** Refuse new jobs immediately. The context reservation survives pending work. *)
val drained : t -> bool
(** Whether a closed context has completed its last cleanup. *)
