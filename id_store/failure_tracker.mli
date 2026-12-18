(** Bounded, process-local observations of failed assertions for registered
    credentials. This module grants no authority and never blocks a signature.
    Call [record] only after a registered credential has been looked up and its
    assertion has failed. No secret or plaintext credential identifier is kept. *)

type t

val create : unit -> t
(** Start an empty tracker for one service instance. *)

val record : t -> credential_id:string -> now_ns:int64 -> unit
(** Record an invalid assertion. Counts saturate at five; every 128 records,
    entries outside the 60-second monotonic window are swept. *)

val clear : t -> credential_id:string -> unit
(** Forget earlier failures after a successful assertion. *)

val count : t -> credential_id:string -> now_ns:int64 -> int
(** Current count in the live window, for diagnostics and regression checks.
    Never use this value to reject a valid assertion. *)

val size : t -> int
(** Number of retained credential digests, for memory-bound checks. *)
