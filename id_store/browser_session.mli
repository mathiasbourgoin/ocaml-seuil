(** Store-backed synchronizer hashes for authenticated browser sessions.
    The HTTP adapter passes raw header occurrences and form token to
    {!Browser_request.check}, using {!lookup} as its callback. *)

val bind : Connection.t -> session:string -> csrf:string -> (unit, Connection.error) result
(** Attach the CSRF digest to a session in the caller's existing transaction.
    A missing or revoked session refuses. Only hashes are written. *)

val lookup :
  Connection.t -> now:int -> session_hash:string -> (string option, Connection.error) result
(** Return the raw 32-byte synchronizer digest of a live session, or [None]
    when absent, revoked, idle for 12 hours or absolutely expired. The
    session handle and synchronizer plaintext never leave the caller. This
    read does not advance [last_seen_at]. *)
