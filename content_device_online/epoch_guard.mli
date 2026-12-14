(** Private exact-epoch comparison shared by online authority and its focused
    source-removal proof. *)

val equal : observed:int64 -> bound:int64 -> bool
(** [equal ~observed ~bound] holds only when the freshly observed epoch is the
    epoch captured by the bound authority. *)
