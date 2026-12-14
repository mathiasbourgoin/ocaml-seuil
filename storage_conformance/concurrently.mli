(** Two genuinely concurrent contenders, released together.

    Every race case of the four kits goes through {!race}: each contender
    runs in its own OCaml domain, first prepares (opening its own connection,
    say), then waits on a shared barrier until both are prepared, and only
    then acts. Two sequential calls never overlap, so a store whose guarded
    step is a read-then-write with no transaction would pass them; two
    domains released together are what such a store cannot survive. *)

val race : (unit -> unit -> 'a) -> (unit -> unit -> 'a) -> 'a * 'a
(** [race first second] runs [first ()] and [second ()] — the preparation
    stage — each in a domain of its own, waits until both have returned,
    releases both together, and returns what the two resulting actions
    answered, in argument order. A contender whose preparation or action
    raises re-raises here once both domains have been joined, so a failing
    contender never leaves the other one waiting on the barrier. *)
