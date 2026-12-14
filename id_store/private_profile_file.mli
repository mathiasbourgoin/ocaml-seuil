(** Canonical private bounded startup reads. No installed raw-secret API. *)

val read :
  gate:(unit -> (unit, unit) result) ->
  limit:int ->
  string ->
  (string, unit) result
(** Read an existing pinned owner0600 regular file, revalidating its descriptor
    and path before delivery. Gates cooperatively check the original budget;
    regular-file IO is not a hard OS deadline. Cleanup preserves the primary
    exception/backtrace and refuses successful delivery if close fails. *)
