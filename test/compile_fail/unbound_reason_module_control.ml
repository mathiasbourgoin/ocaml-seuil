(* Positive control for [unbound_reason_module.ml]: the same call through the
   exported [reason_message], with no reference to the internal [Reason]
   module, must compile. *)
let describe (r : Seuil.reason) : string = Seuil.reason_message r
