(** Checked hash-only WebAuthn challenges over the local SQLite store.
    A distinct schema-v4 table preserves relying-party fields and subsecond
    times without encoding a binding or reinterpreting legacy challenge rows.
    This is not browser context, enrollment authority or a login coordinator. *)

val checked_storage :
  Connection.t -> now:float ->
  (module Seuil.CHECKED_CHALLENGE_ISSUANCE_STORAGE
     with type binding = Seuil.relying_party and type challenge_ref = string)
(** Fallible insertion plus hash-keyed lookup/expiry and guarded consumption.
    Insert commits only finite times with a strictly later expiry and nonempty
    RP/origin. Database failures return [Storage_unavailable]. Read failures
    yield [None]; consume failures yield [Not_consumed]. Rows stay answerable
    after consumption/expiry for Seuil's replay/expiry diagnostics.
    [now] is one fixed injected instant for all guarded consumes on this store;
    it must be the instant supplied to the ceremony. No callback or clock is
    read implicitly, and nonfinite [now] refuses consumption.
    The stored UV flag is retained policy metadata: Seuil's legacy RP equality
    compares RP id and origin only. The ceremony's trusted caller must supply
    its fixed UV policy; this adapter does not authorize a policy downgrade. *)

val storage :
  Connection.t -> now:float ->
  (module Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)
(** Read/consume subset for {!Seuil.assertion_ceremony_read} and
    {!Seuil.registration_ceremony_read}. No fake infallible insert is exposed. *)

val issue :
  Connection.t -> relying_party:Seuil.relying_party -> now:float -> ttl:float ->
  (string, Seuil.denial) result
(** Generate through {!Seuil.Challenge_checked} and deliver the plaintext only
    after checked durable insertion. Persist only its Seuil hash and public
    binding/times; no secret goes to a statement observer, log or argv.
    A caller issuing inside an enclosing transaction must withhold delivery
    until that enclosing transaction commits. This function creates no session,
    opens no network listener and does not authorize a subject. *)
