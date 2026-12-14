(* [Reason] carries the internal causes [collapse] discards, and
   [lib/seuil.mli] does not export the module: naming it must be a compiler
   refusal, not a convention nobody checks. *)
let describe (r : Seuil.reason) : string = Seuil.Reason.cause_message r
