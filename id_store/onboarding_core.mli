(** Shared private coordinator for operator-invited and consumer-admitted first
    passkeys. The public views are {!Local_onboarding} and
    {!Consumer_onboarding}; neither view exposes the other's issuance mode. *)

type t
(** Opaque domain-owned coordinator with one fixed issuer and profile. *)

type error =
  | Invalid_configuration
  | Refused
  | Busy
  | Rate_limited
  | Entropy_unavailable
  | Clock_refused
  | Store_unavailable
  | Indeterminate
(** Typed write outcomes shared by the two public views. *)

type begin_result = {
  operation : string;
  binding : string;
  challenge : string;
  subject : string;
  rp_id : string;
}
(** Operation-bound first-passkey challenge. *)

type status = Awaiting_registration | Completed | Closed | Unknown
(** Short-lived, exact-browser operation receipt. *)

type provenance = Validated | Absent
(** Historical consumer admission for this profile. *)

type provenance_error = Invalid_subject | Unavailable
(** A malformed subject is distinct from lookup failure. *)

val configure :
  Local_db.location -> rp_id:string -> origin:string ->
  now:(unit -> float) -> mono_clock:(unit -> Mtime.t) ->
  (t, error) result
(** Configure the existing operator-invited mode. *)

val configure_consumer :
  Local_db.location -> profile:string -> rp_id:string -> origin:string ->
  now:(unit -> float) -> mono_clock:(unit -> Mtime.t) ->
  (t, error) result
(** Configure the distinct consumer-admission mode. *)

val issue : deadline:Mtime.t -> t -> subject:string -> (string, error) result
(** Issue an operator invitation for an explicitly selected subject. *)

val issue_consumer :
  deadline:Mtime.t -> t -> admit:(unit -> bool) ->
  ((string * string), error) result
(** Refuse absent/failed admission, then allocate a fresh opaque subject and
    issue its one-use consumer invitation. *)

val begin_ :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  invitation:string -> (begin_result, error) result
(** Begin a profile-bound ceremony under a verified sealed browser context. *)

val finish :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  operation:string -> binding:string ->
  response:Seuil.registration_response -> (unit, error) result
(** Atomically verify and register the first credential with consumption and,
    for consumer mode, durable provenance. *)

val provenance :
  deadline:Mtime.t -> t -> subject:string ->
  (provenance, provenance_error) result
(** Read the consumer profile's durable registration fact. *)

val cancel :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  operation:string -> binding:string -> (unit, error) result
(** Cancel only the exact pending operation. *)

val status :
  deadline:Mtime.t -> t -> browser:Sealed_prelogin.context -> csrf:string ->
  operation:string -> binding:string -> (status, error) result
(** Query the short-lived exact-browser receipt. *)

val close : deadline:Mtime.t -> t -> (unit, error) result
(** Close this custody without erasing historical provenance. *)
