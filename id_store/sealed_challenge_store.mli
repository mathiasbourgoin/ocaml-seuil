(** Read adapter for a candidate sealed WebAuthn challenge. The caller must
    build it inside the immediate completion transaction. Core Seuil remains
    responsible for checking the signed assertion and credential counter. *)

val storage :
  Connection.t -> keyring:Sealed_prelogin.keyring ->
  relying_party:Seuil.relying_party ->
  context:Sealed_prelogin.context option -> candidate:string ->
  now:float -> mono_ns:(unit -> int64) ->
  ((module Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string),
   unit) result
(** [find] answers only if the digest requested by core Seuil matches the
    exact candidate extracted from signed client data. [expiry] derives from
    remaining monotonic lifetime. [consume_challenge] resamples the monotonic
    clock under the writer lock and inserts a unique digest-only scope. *)
