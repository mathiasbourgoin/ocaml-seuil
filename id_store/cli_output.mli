(** Unbuffered output for the identity operator commands. *)

val line : Unix.file_descr -> string -> bool
(** Write one line directly to a descriptor. Return [false] on a partial or
    failed write. No bytes remain in an OCaml channel buffer for [exit] to
    flush later. *)

val report : int -> string -> int
(** Write one non-secret line to standard error and return the supplied exit
    code, even when standard error cannot accept the line. *)

val success : string -> int
(** Write a non-secret status line to standard output. Return [0] on a
    complete write, or [1] after an indeterminate output failure. *)

val failure : string -> int
(** Write a non-secret refusal or error line to standard error and return
    [1], even if standard error is unavailable. *)

val usage : string -> int
(** Write the usage line to standard error and return [2], even if standard
    error is unavailable. *)

val indeterminate : unit -> int
(** Report a fixed indeterminate issuance outcome and return [1]. *)

val deliver_secret : string -> int
(** Write a freshly issued secret directly to the standard-output descriptor,
    followed by a newline. Return [0] only after the descriptor accepts all
    bytes. On a partial or failed write, report an indeterminate outcome and
    return [1], without retrying issuance. *)
