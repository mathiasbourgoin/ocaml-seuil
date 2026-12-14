(** The three outcomes a mutant can have, and the rule that assigns one.

    Law #7: {e a mutant that does not compile does not count as killed}. The
    tool's own output conflates the two — it runs one command and reads one
    exit code — so the harness never lets that output stand as the report. It
    runs the build and the suite as two invocations, records their exit codes
    separately, and classifies from the pair:

    - [dune build] non-zero {b → NOT_COMPILED}
    - build zero and [dune test] non-zero {b → KILLED}
    - build zero and test zero {b → SURVIVED}

    The three are disjoint and they are all there is. A build that succeeded
    with no test run is not a fourth outcome: it is a harness that did not do
    its job, and it is reported as an [Error] rather than guessed at
    (Law #5 — nothing here raises). *)

type t = Not_compiled | Killed | Survived

type evaluation = {
  mutant : string;  (** the tool's identifier for this mutant, e.g. ["guard:3"] *)
  build_exit : int;  (** the exit code of the build invocation *)
  test_exit : int option;
      (** the exit code of the test invocation, or [None] when the build
          failed and the suite was therefore never run. *)
}
(** What two invocations recorded about one mutant. The two codes are kept
    apart on purpose: a single combined code cannot say whether the compiler
    or the suite refused, which is exactly the distinction Law #7 rests on. *)

type error = Test_not_run of string
(** [Test_not_run mutant]: the build succeeded and no test exit code was
    recorded, so no outcome can be assigned. *)

val all : t list
(** The three outcomes, exactly. *)

val to_string : t -> string
(** ["NOT_COMPILED"], ["KILLED"] or ["SURVIVED"] — the names the decision
    uses, so a report and a specification can be read side by side. *)

val classify : evaluation -> (t, error) result
(** The rule above, applied to every pair of exit codes rather than to the
    three that happen to be common: a test runner that signals failure with
    124 or 255 kills its mutant like one that signals with 1. *)

val error_message : error -> string
(** A message naming the mutant and what went missing. *)

val counts_towards_a_score : t -> bool
(** [false] for {!Not_compiled} and [true] for the other two. A score's
    numerator and denominator are both built from this predicate, so a mutant
    that did not compile cannot inflate either one. *)
