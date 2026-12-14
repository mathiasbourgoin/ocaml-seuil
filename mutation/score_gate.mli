(** A generic baseline gate for a classified mutation report.

    The minimum and actual values are percentages in the inclusive range
    [0.] to [100.]. {!Report.score} excludes {!Outcome.Not_compiled} from
    both sides of its arithmetic, so this gate does too. *)

type failure =
  | No_score
  | Below_minimum of { minimum : float; actual : float }

val minimum_of_string : string -> (float, string) result
(** Parse a command-line percentage in the inclusive range [0] to [100]. *)

val verdict : minimum:float -> Report.t -> (unit, failure) result
(** Refuses a missing score rather than treating it as zero. *)

val failure_message : failure -> string
(** A command-line-ready explanation of a failed baseline. *)
