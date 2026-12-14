(** The report over a set of evaluated mutants, and the score it does and does
    not compute.

    One rule shapes everything here (Law #7): a mutant that did not compile is
    excluded from {b both} the numerator and the denominator of any score, and
    is listed by name. Counting it as a kill inflates the number this project
    exists to make honest; counting it as a survivor invents a test gap that
    does not exist; leaving it out silently loses the signal that the mutation
    operator could not express the guarantee at all. So it is subtracted from
    the arithmetic and added to the prose. *)

type classified = {
  mutant : string;
  outcome : Outcome.t;
  build_exit : int;
  test_exit : int option;
}
(** One mutant, with the outcome and the two exit codes it came from. The
    codes are kept in the report so a reader can see which invocation decided
    the outcome rather than trusting the label. *)

type t

type score = {
  killed : int;
  survived : int;
  considered : int;  (** [killed + survived] — never the total number of mutants *)
  ratio : float option;
      (** [killed / considered], or [None] when nothing compiled. A run in
          which no mutant compiled has no mutation score: answering 0% would
          read as "the suite kills nothing" and 100% as "the suite kills
          everything", and both are claims about a suite that never ran. The
          two ways to reach [None] read differently in {!render}: no mutant at
          all is a library with nothing to mutate, while mutants that all
          failed to compile is an operator that could express nothing. *)
}

val of_evaluations : Outcome.evaluation list -> (t, Outcome.error) result
(** Classifies every evaluation. [Error] as soon as one of them describes a
    build that succeeded with no test run. *)

val classified : t -> classified list
(** Every mutant of the report with the outcome it was assigned, in the order
    they were evaluated. This is the whole of what a report holds; the
    projections below are conveniences over it. *)

val with_outcome : t -> Outcome.t -> string list
(** The mutants assigned one particular outcome, by name. Written once and
    specialised below rather than three times, so the three outcomes cannot
    drift apart in their filtering. *)

val killed : t -> string list
(** The mutants the suite caught: built cleanly and failed the tests. This is
    the numerator of {!score} and the evidence Law #7 asks for. *)

val survivors : t -> string list
(** The mutants that built cleanly and that the suite did not catch — the
    triage list of the full tier, and the gap in the suite. *)

val not_compiled : t -> string list
(** Every mutant that did not compile, by name. This list is printed by
    {!render} in both tiers. *)

val score : t -> score
(** The score of the report, with {!Outcome.Not_compiled} excluded from both
    the numerator and the denominator. A run in which nothing compiled has no
    score at all rather than a [0.] or a [1.]: both would be claims about a
    suite that never ran. *)

val module_of_mutant : string -> string
(** [module_of_mutant "lib/guard:3"] is ["guard"] — the instrumented module
    the mutant belongs to, which is how a mutant is attributed to a guarantee.
    A mutant carries the path mutaml names it by; a guarantee names a module
    stem, so the directory is dropped here and only here. *)

val killed_modules : t -> string list
(** The modules with at least one killed mutant, deduplicated. *)

val not_compiled_rate : t -> string -> float option
(** [not_compiled_rate report module_] is the fraction of [module_]'s mutants
    that did not compile, or [None] when it has none. A high rate on a module
    carrying a security invariant is a signal and not noise — see
    {!Tier.triage}. *)

val render : t -> list_survivors:bool -> string
(** The report as text. The counts, the score, and the explicit list of
    mutants that did not compile are always printed. Surviving mutants are
    listed only when asked, which is the full tier's business: the per-change
    tier gates on per-guarantee coverage and a list of survivors there would
    read as a to-do list attached to a passing build. *)
