(** Browser POST gate for the future id HTTP service. The caller supplies raw
    header occurrences and a synchronizer value extracted from the form body.
    This module makes no database writes and grants no resource authority. *)

type denial =
  | Invalid_origin
  | Origin_mismatch
  | Unknown_session
  | Missing_csrf
  | Csrf_mismatch
  | Unavailable  (** Public refusals carry no cookie, CSRF value, or hash. *)

val session_context_cookies : (string * string) list -> (string * string) option
(** Extract exactly one nonempty bounded token for each fixed session/CSRF
    cookie across all raw Cookie occurrences. Bare malformed occurrences count
    as empty occurrences, so a valid-plus-bare duplicate is refused. This only
    parses the pair; it does not authenticate it or grant authority. *)

val check :
  issuer:string ->
  headers:(string * string) list ->
  csrf_token:string option ->
  lookup:(session_hash:string -> (string option, 'e) result) ->
  (unit, denial) result
(** [check] requires exactly one [Origin] equal byte-for-byte to [issuer],
    exactly one nonempty [__Host-id_session] cookie, and a nonempty CSRF token
    whose SHA-256 digest equals the 32-byte digest returned by [lookup] for that
    session's hash. Headers are matched case-insensitively by name. Duplicate
    session cookies, including across Cookie fields, are refused. [lookup]
    receives a hash only and must return the synchronizer hash bound to that
    live browser context. Its error or exception denies. The caller must invoke
    this gate before a browser state change; machine token routes use their own
    client authentication and do not call it. *)
