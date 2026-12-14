(** The mutation gate's manual pre-release audit — a third check, distinct from both automated tiers in
    {!Tier}.

    {!Tier.Per_change} gates on per-guarantee coverage, but only inside one
    pull request's ten-minute ceiling, and only over the mutants that
    ceiling can afford to evaluate. {!Tier.Full} runs the whole mutated
    surface with no ceiling, but by design gates on nothing: its report is a
    nightly triage signal, and a global mutation score can be met while one
    invariant stays unproven, which is the exact failure mode a gate must not
    read as success.

    A human auditor must certify a stronger result before a
    release: a run with no ceiling, over the same guard-and-authentication
    surface {!Tier.Per_change} mutates, that fails unless {b both} (1) every
    guarantee a module carries has a mutant the suite killed, and (2) every
    surviving mutant is named in a written {!Equivalence} record. This module
    is that certification, run once by hand and never by CI. *)

type failure =
  | Guarantee_gap of Guarantee.coverage_failure list
      (** A guarantee whose modules exist and whose mutants the suite let
          live — the same failure {!Tier.verdict} reports for
          {!Tier.Per_change}, and for the same reason: a guarantee still
          {!Guarantee.Unmapped} is {e outstanding}, printed by
          {!Tier.outstanding} on every run, and never counted here as a
          failure either. *)
  | Unexplained_survivors of string list
      (** Every surviving mutant with no entry in the {!Equivalence} record
          passed to {!verdict} — the rule "no mutant survives
          unexplained", as a list rather than a sentence. *)
  | Malformed_equivalences of string list
      (** Every mutant {!Equivalence.well_formed} rejects in the record
          passed to {!verdict} — a blank reason or a mutant named twice.
          Such an entry is not a written explanation, so it must not let a
          surviving mutant satisfy {!Unexplained_survivors} on its strength. *)

val verdict :
  Report.t ->
  mapping:Guarantee.mapping ->
  equivalences:Equivalence.t list ->
  (unit, failure list) result
(** The audit's own pass criterion. [Ok ()] exactly when all three hard
    conditions hold: {!Guarantee.coverage} reports no
    {!Guarantee.Uncovered} guarantee for [mapping] against [report]'s killed
    modules, {!Equivalence.well_formed} accepts [equivalences], and
    {!Equivalence.unexplained} finds no survivor of [report] missing from
    [equivalences]. All failures are reported together rather than the first
    one found, the same way {!Guarantee.coverage} already does for its own
    two ways to fail. *)

val failure_message : failure -> string
(** A message naming what failed: every uncovered guarantee in full, every
    survivor with no recorded reason, or every mutant named in a malformed
    equivalence entry. *)

val triage_rule : string
(** The bounded, three-way decision for a surviving mutant: kill it
    with a new test, record it as equivalent with a written reason, or — if
    it touches a location designated for one of the eight invariants — treat
    it as a defect in that invariant's proof and fix the proof. Published so
    the command line prints the same rule this module's own documentation
    states, rather than a second paraphrase of it. Only the middle outcome is
    a state {!Equivalence} can record: the other two both produce a
    different run in which the mutant is no longer a survivor at all. *)
