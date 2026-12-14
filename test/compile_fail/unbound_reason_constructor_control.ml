(* Positive control for [unbound_reason_constructor.ml]: the same function,
   read through [reason_message] alone with no attempt to pattern-match a
   constructor, must compile. *)
let describe (r : Seuil.reason) : string = Seuil.reason_message r
