(* [No_plaintext_secret]'s obligation-matrix referent. [token_digest]
   is the abstract, secret-keyed lookup key for a bearer credential;
   nothing exported turns one back into the string it was derived
   from, so naming a reader for it must be a compiler refusal. *)
let leaked (d : Seuil.token_digest) = Seuil.token_plaintext d
