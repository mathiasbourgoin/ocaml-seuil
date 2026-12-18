(** Opt-in first-passkey registration for a new opaque subject.  The caller
    owns admission and abuse control; this module owns the WebAuthn binding,
    one-use persistence and historical registration provenance.  It never
    issues a login session, role, scope or resource authority. *)

type t
(** One configured consumer profile and calling domain. *)

type error =
  | Invalid_configuration
  | Refused
  | Busy
  | Rate_limited
  | Entropy_unavailable
  | Clock_refused
  | Store_unavailable
  | Indeterminate
(** A possibly committed write is [Indeterminate], never a retry instruction. *)

type begin_result = {
  operation : string;
  binding : string;
  challenge : string;
  subject : string;
  rp_id : string;
}
(** Opaque operation/binding and WebAuthn challenge for the admitted subject. *)

type status = Awaiting_registration | Completed | Closed | Unknown
(** Short-lived status bound to the original browser and custody. *)

type provenance = Validated | Absent
(** Historical registration under this exact profile, not current credential
    activity or an authorization decision. [Absent] says nothing about another
    registration path. *)

type provenance_error = Invalid_subject | Unavailable
(** Invalid opaque input is refused.  Identity, deadline or storage failure is
    [Unavailable], never [Absent] or [Validated]. *)

val configure :
  Local_db.location ->
  profile:string -> rp_id:string -> origin:string ->
  now:(unit -> float) -> mono_clock:(unit -> Mtime.t) ->
  (t, error) result
(** [configure] does not create or migrate a database. [profile] is a
    nonempty 1..64 byte ASCII identifier restricted to letters, digits,
    hyphen and underscore.  RP and HTTPS origin must match. *)

val issue :
  deadline:Mtime.t -> t -> admit:(unit -> bool) ->
  ((string * string), error) result
(** [issue] calls mandatory consumer admission before allocating a fresh
    32-byte random opaque subject.  A false or raising callback refuses.
    Returns [(subject, invitation)] only after committed issuance.  The
    invitation is delivered once, stored only by digest, expires after 600s,
    and has issuer [consumer-admission] in distinct durable storage.
    Indeterminate must not trigger automatic second issuance.  The consumer
    owns account mapping, quotas and bot controls. *)

val begin_ :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  invitation:string -> (begin_result, error) result
(** Requires a verified sealed browser context, valid invitation and prior
    transport Origin/framing checks. Binds subject, profile, browser,
    RP/origin, UV and a 60-second challenge. At most three operations are
    retained per invitation. *)

val finish :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  operation:string -> binding:string ->
  response:Seuil.registration_response -> (unit, error) result
(** Genuine UV ceremony.  First credential insertion, invitation/challenge
    consumption, operation completion and historical provenance commit in one
    write transaction.  Any credential history or replay refuses.  A lost
    response is reconciled by a separate signed login plus [provenance], not
    by automatic Finish or Issue retry. *)

val provenance :
  deadline:Mtime.t -> t -> subject:string ->
  (provenance, provenance_error) result
(** Read-only, deadline-bounded lookup for a well-formed opaque subject.  The
    caller must first authenticate with an independent signed assertion and
    compare that login's subject.  The record survives operation cleanup and
    passkey revocation or replacement.  No migration is performed. *)

val cancel :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  operation:string -> binding:string -> (unit, error) result
(** Cancel only the original pending operation. *)

val status :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  operation:string -> binding:string -> (status, error) result
(** Exact short-lived receipt; [Unknown] does not imply rollback. *)

val close : deadline:Mtime.t -> t -> (unit, error) result
(** Terminalize this custody's pending operations without changing historical
    provenance. *)
