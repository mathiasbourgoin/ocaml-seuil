val parse : ?max_fields:int -> string -> (string * string) list option
(** Bounded ASCII JSON string-field shape. Default five preserves ordinary
    callers; explicit ceilings up to seven support the opt-in add assertion.
    Existing six-field callers retain their own bound. Invalid bounds refuse.
    Callers must enforce their exact key set, including duplicate refusal. *)
