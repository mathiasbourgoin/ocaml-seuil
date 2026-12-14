(* Positive control for [token_digest_plaintext_exported.ml]: a use of the
   abstract type that reads nothing back out of it must compile. *)
let read (d : Seuil.token_digest) : Seuil.token_digest = d
