(** Local persistence for a passkey that seuil has already verified.

    This is deliberately a storage boundary, not a browser ceremony and not
    an HTTP handler.  A caller gives {!register} only the result of
    {!Seuil.registration_ceremony}; a caller gives {!advance_sign_count} only
    the counter from an accepted {!Seuil.assertion_ceremony}.  The guarded
    update is what prevents two successful assertions from silently moving a
    non-zero counter backwards. *)

type lookup =
  | Found of { subject : string; credential : Seuil.stored_credential }
      (** An active passkey, with exactly the material the verification
          ceremony needs. *)
  | Unknown_or_inactive
      (** No active passkey has this identifier.  A row of another method and
          a revoked passkey deliberately have the same result. *)
(** The result of looking up one credential identifier for a passkey
    ceremony. *)

type advance =
  | Advanced
      (** The supplied next counter replaced exactly the expected counter. *)
  | Stale_or_inactive
      (** The row was absent, revoked, changed concurrently, or was not a
          passkey.  This is a fail-closed outcome. *)
  | Invalid_sign_count
      (** The proposed transition is not WebAuthn's 0/0 exception or a strict
          increase. *)
(** The result of persisting a passkey signature counter. *)

type first_registration = Registered | Active_passkey_exists
(** Outcome of the conditional first-passkey insert. *)

val register :
  Connection.t -> subject:string -> Seuil.enrolled_credential -> (unit, Connection.error) result
(** [register c ~subject enrolled] stores the public key and credential
    identifier returned by a successful registration ceremony, as one active
    ["passkey"] credential with counter zero.  It never stores an
    attestation response, a challenge, or a browser secret. *)

val register_first :
  Connection.t -> subject:string -> Seuil.enrolled_credential ->
  (first_registration, Connection.error) result
(** [register_first c ~subject enrolled] takes the credential a caller
    obtained from a successful ceremony and inserts it only while the subject
    has no active passkey on this connection. The [NOT EXISTS] guard is in the
    insert itself. The caller must hold the enclosing write transaction for
    the complete redemption. *)

type new_subject_registration = New_subject_registered | Credential_history_exists
(** Closed first-identity outcome; revoked and other-method rows count as history. *)

val register_new_subject :
  Connection.t -> subject:string -> Seuil.enrolled_credential ->
  (new_subject_registration, Connection.error) result
(** Conditional insert only when no credential row for [subject] exists, inside
    the caller's owned transaction. Material comes from the checked registration
    ceremony. Does not create sessions, grant roles or seal bootstrap custody;
    dedicated onboarding admission separately rejects configured owner subjects. *)

val lookup : Connection.t -> credential_id:string -> (lookup, Connection.error) result
(** [lookup c ~credential_id] returns an active passkey's subject and stored
    verification material.  It does not return a revoked row nor a row of
    another credential method. *)

val advance_sign_count :
  Connection.t -> credential_id:string -> previous:int -> next:int -> (advance, Connection.error) result
(** [advance_sign_count c ~credential_id ~previous ~next] performs one
    guarded update.  It advances only an active passkey whose stored counter
    is exactly [previous], and only when [next] is a strict increase, except
    for WebAuthn's permitted [0] to [0] synced-passkey transition.  It does
    not issue a session; a future local login coordinator must do that only
    after this accepted persistence step. *)
