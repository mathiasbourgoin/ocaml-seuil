(* [type reason] is exported with no representation at all: no
   alias, no constructor. Matching on a cause by name, even without
   qualifying the module, must be a compiler refusal. *)
let describe (r : Seuil.reason) : string =
  match r with
  | Wrong_credential -> "wrong"
  | _ -> Seuil.reason_message r
