(** Hash-scoped WebAuthn challenge adapter for authorized registration
    paths. Browser pre-login contexts and challenges are sealed in memory by
    {!Sealed_prelogin}; this module has no context constructor, quota, cleanup
    or durable pre-authentication write. *)

val scoped_storage :
  Connection.t -> now:float -> challenge_hash:string ->
  (module Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)
(** Permit [find], [expiry], and [consume_challenge] only for the exact 32-byte
    challenge digest bound to an invitation or authenticated session operation.
    [consume_challenge] updates that challenge row. Callers must place it
    inside an authorized registration transaction; this adapter does not
    validate invitation or session authority. Digest comparisons use
    Digestif's constant-time equality. Seuil still checks signed client data,
    relying party, origin, UV policy and the response. *)
