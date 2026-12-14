(** The one module of [id_store/] that starts a process.

    No secret is ever an argument: a secret reaches another process, if
    ever, on its standard input, never in its argv, where any user of the
    host can read it (Law #6). That every spawn goes through {!run} is
    checked over [id_store/]'s sources, and {!observe} is how a test records
    every argument vector {!run} is handed, to look for a secret in it.
    Nothing here raises. *)

val run : string -> string list -> (int, string) result
(** [run program arguments] runs [program] with [arguments], sharing this
    process's standard streams, and is its exit code once it has exited —
    [Error] with the reason when it could not be started or was killed by a
    signal. *)

val observe : (string list -> unit) -> unit
(** [observe f] has [f] called with every argument vector — the program
    first — {!run} is handed from then on, before it starts. Replaces any
    earlier observer. *)
