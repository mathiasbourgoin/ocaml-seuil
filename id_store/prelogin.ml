(* Read-only challenge scoping for the remaining grant and session ceremonies.
   Browser contexts are sealed by Sealed_prelogin and never stored here. *)

let equal_digest a b =
  if String.length a <> 32 || String.length b <> 32 then false
  else
    try
      Digestif.SHA256.equal
        (Digestif.SHA256.of_raw_string a)
        (Digestif.SHA256.of_raw_string b)
    with _ -> false

let scoped_storage c ~now ~challenge_hash =
  let module Real = (val Webauthn.storage c ~now) in
  let module Scoped = struct
    include Real
    let find digest =
      if equal_digest (Adapters.digest_bytes digest) challenge_hash then Real.find digest
      else None
  end in
  (module Scoped : Seuil.WEBAUTHN_CHALLENGE_READ_STORAGE with type challenge_ref = string)
