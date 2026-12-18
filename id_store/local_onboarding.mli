(** Dedicated local-admin invitation to one first resident passkey. No recovery
    grant, session, role, scope or application admission is issued. *)

type t
(** Opaque coordinator owned by one configured location and calling domain. *)

type error =
  | Invalid_configuration
  | Refused
  | Busy
  | Rate_limited
  | Entropy_unavailable
  | Clock_refused
  | Store_unavailable
  | Indeterminate

type begin_result = {
  operation : string;
  binding : string;
  challenge : string;
  subject : string;
  rp_id : string;
}

type status = Awaiting_registration | Completed | Closed | Unknown

val configure :
  Local_db.location ->
  rp_id:string ->
  origin:string ->
  now:(unit -> float) ->
  mono_clock:(unit -> Mtime.t) ->
  (t, error) result
(** Pure configuration and bounded entropy only. Current owned database is
    revalidated by each deadline-bearing action, never created or migrated. *)

val issue : deadline:Mtime.t -> t -> subject:string -> (string, error) result
(** Trusted local caller only: subject is valid UTF-8 of 1..64 bytes and has no
    credential history and is not the configured bootstrap owner, even with zero
    keys. In the same transaction, removes at most64 expired unreferenced
    invitations of this profile only; all operation receipts and live/referenced
    or other-profile invitations are retained. One600s digest-only invitation;
    plaintext is delivered once after commit within the original budget.
    Indeterminate never authorizes automatic second issuance, plaintext
    retrieval or rotation. *)

val begin_ :
  deadline:Mtime.t ->
  t ->
  browser:Sealed_prelogin.context ->
  csrf:string ->
  invitation:string ->
  (begin_result, error) result
(** Requires a verified sealed browser context and a valid invitation. Binds
    one 60-second challenge to the fixed subject/RP/origin and 120-second
    custody. At most three operations are retained per invitation. *)

val finish :
  deadline:Mtime.t ->
  t ->
  browser:Sealed_prelogin.context ->
  csrf:string ->
  operation:string ->
  binding:string ->
  response:Seuil.registration_response ->
  (unit, error) result
(** Genuine checked UV registration, one transaction for all consumption and
    no-history credential insertion. No session is created. Late possibly
    committed delivery is Indeterminate; do not retry automatically. *)

val cancel :
  deadline:Mtime.t ->
  t ->
  browser:Sealed_prelogin.context ->
  csrf:string ->
  operation:string ->
  binding:string ->
  (unit, error) result
(** Pending own operation only, under immutable phase/custody and original
    budget. *)

val status :
  deadline:Mtime.t ->
  t ->
  browser:Sealed_prelogin.context ->
  csrf:string ->
  operation:string ->
  binding:string ->
  (status, error) result
(** Own exact binding only. Logical expiry+600s is Unknown without a later
    Begin. Unknown does not imply rollback. Does not renew a challenge or
    custody. *)

val close : deadline:Mtime.t -> t -> (unit, error) result
(** Monotone cleanup of this opaque custody only. May terminalize expired rows
    under original caller budget; terminal time cannot extend logical retention.
*)
