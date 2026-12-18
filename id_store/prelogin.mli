(** Read-only, hash-scoped WebAuthn challenge adapter for authenticated
    registration paths. Browser pre-login contexts and challenges are sealed
    in memory by {!Sealed_prelogin}; this module has no context constructor,
    quota, cleanup or durable pre-authentication write. *)

val scoped_storage :
  Connection.t -> now:float -> challenge_hash:string ->
  (module Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)
(** Permit [find] only for the exact 32-byte challenge digest bound to an
    invitation or authenticated session operation. The digest comparison uses
    Digestif's constant-time equality. Seuil still checks signed client data,
    relying party, origin, UV policy and the response. *)
