(** Private joined enrollment implementation. Dune does not export this module;
    ordinary callers use {!Local_enrolment}, whose API has no bootstrap flag
    or connection-taking entrypoint. *)

type t
(** Fixed validated location and RP configuration. *)
type begin_result = { handle : string; challenge : string }
(** Existing committed ceremony values. *)
type error =
  | Invalid_configuration
  | Path_refusal of Local_db.error
  | Clock_refusal of Recovery_clock.error
  | Refused
  | Entropy_unavailable
  | Challenge_refused
  | Unavailable of Connection.error
  | Indeterminate of Connection.error
(** Existing enrollment refusal and uncertain-write classifications. *)

val error_message : error -> string
(** Existing fixed enrollment diagnostic projection. *)
val configure : Local_db.location -> rp_id:string -> origin:string -> (t, error) result
(** Bind a checked location to the exact narrow HTTPS RP profile. *)
val begin_ : t -> grant_secret:string -> (begin_result, error) result
(** Ordinary owned Begin; bootstrap-linked grants refuse. *)
val begin_browser : t -> grant_secret:string -> browser:Sealed_prelogin.context ->
  mono_ns:(unit -> int64) ->
  (begin_result, error) result
(** Bind an authenticated browser scope to the grant-backed ceremony. *)
val finish : t -> grant_secret:string -> context_handle:string ->
  response:Seuil.registration_response -> (string, error) result
(** Ordinary owned Finish; no browser session and no bootstrap bypass. *)
val finish_browser : t -> grant_secret:string -> context_handle:string ->
  response:Seuil.registration_response -> browser:Sealed_prelogin.context ->
  mono_ns:(unit -> int64) ->
  (string, error) result
(** Consume the exact browser scope in the registration transaction. *)
val begin_on_connection : Connection.t -> t -> bootstrap:bool ->
  grant_secret:string -> (begin_result, error) result
(** Trusted internal Begin joined to the enclosing custody transaction.
    The private caller must establish the exact custody/browser join first. *)
val finish_on_connection : Connection.t -> t -> bootstrap:bool ->
  grant_secret:string -> context_handle:string ->
  response:Seuil.registration_response -> (string, error) result
(** Trusted internal Finish joined to the enclosing custody transaction.
    The caller owns permanent closure and commit-before-output. *)

val begin_replacement_on_connection : Connection.t -> t -> grant_secret:string ->
  (begin_result, error) result
(** Private replacement caller must prove exact custody and unchanged old set
    under the enclosing write lock; ordinary Begin remains first-only. *)
val finish_replacement_on_connection : Connection.t -> t -> old_credential:string ->
  grant_secret:string -> context_handle:string -> response:Seuil.registration_response ->
  (string, error) result
(** Genuine registration plus first old-key revocation, joined to caller's
    transaction. Partial core revocation results are errors, never completion. *)
