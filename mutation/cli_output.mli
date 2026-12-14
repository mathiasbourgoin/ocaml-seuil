(** Direct, unbuffered output for the mutation command. *)

val write : Unix.file_descr -> string -> bool
(** Write all bytes to the descriptor, returning [false] after a partial or
    failed write. No bytes remain buffered for a later process exit. *)
