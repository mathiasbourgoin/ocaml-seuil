(** The mutation harness on the command line — what CI runs.

    {[
      seuil-mutation --tier per-change|full [--project DIR]
        [--test-alias ALIAS]
        [--minimum-score PERCENT]
      check_mutation.exe --self-check
      check_mutation.exe --audit [--project DIR] [--test-alias ALIAS]
    ]}

    The full tier evaluates generated mutants and prints a classified report.
    The per-change tier credits exact named source removals when its current
    mapping has no module-wide generated-mutant surface. It runs the named
    controls and mutants under the same absolute 600-second deadline. An
    overrun is reported here, not as an unexplained CI timeout.

    [--self-check] builds a throwaway project carrying the same
    instrumentation stanza as [lib/] and requires a real classified report out
    of it. The criterion is that {e the tool is run over a
    trivial module and produces a mutant report rather than a build or
    instrumentation error} — expressed as a command that exits non-zero rather
    than as a sentence in a document.

    [--audit] runs the manual pre-release audit over the full generated-mutant surface, with no ceiling,
    and printing survivors the same way {!Tier.Full} does. Unlike either tier,
    it fails on an unexplained
    survivor — one named in no {!Seuil_mutation.Equivalence} entry — as well
    as on an uncovered guarantee ({!Seuil_mutation.Audit.verdict}). It is
    never run by CI.

    {2 Exit codes}

    [0] when the run passes: the self-check obtained a report in which the
    suite killed something, or the tier's verdict is [Ok]. [1] for a handled
    failure, with the reason on stderr — an unusable environment, a failed
    build, a harness that lost a mutant test exit code, or a verdict listing
    guarantee gaps and overruns. An uncaught runtime exception can exit [2].

    When no guarantee credits a generated module-wide kill, the per-change
    tier still runs the named source-removal proof script; missing scripts,
    skipped selections, failed controls and failed mutants are failures.
    The not-yet-implemented invariant remains explicitly listed as unproven.

    Nothing here is part of the [seuil] library: this is CI's entry point to
    [mutation/], and consumers link none of it. *)

val mutaml_environment : (string * string) list
(** The environment every build and test invocation of a run inherits:
    [MUTAML_MUT_RATE=100] so the operators mutate every expression they can
    express rather than a sample, and [MUTAML_SEED=42] so two runs over one
    tree produce the same mutants and a report can be compared with the one
    before it. *)

val die : string -> 'a
(** [die message] prints [message] on stderr and raises an internal command
    failure. The top-level handler exits [1] after active finalisers run.
    Used for the conditions under which no report exists at all — no [dune],
    a failed build, or a harness that lost an exit code. It does not handle
    the verdict, which is a value ({!Seuil_mutation.Tier.verdict}) and not an
    exception. *)

val dune : unit -> string
(** The [dune] resolved through {!Seuil_guard.Probe} on the ambient [PATH],
    or {!die} when there is none. Resolved once and passed down, so every
    invocation of one run is made by the same binary — a run whose build and
    test phases resolved differently would classify from two toolchains. *)

val remove_tree : string -> unit
(** Delete a path and, recursively, everything under it. Used on the
    self-check's throwaway project, from a [Fun.protect] finaliser, so a
    failing self-check attempts to remove its half-built project. A cleanup
    failure is reported and makes the command fail. A path that does not
    exist is not an error. *)

val write : string -> string -> unit
(** [write path content] writes [content] to [path], creating or truncating
    it. The self-check's fixture is written with this and nothing else, so the
    project it measures is visible in one function rather than assembled from
    a template on disk. *)

val instrumented_build : dune:string -> project:string -> int
(** Build [project] with [--instrument-with mutaml] and return dune's exit
    code. The instrumentation flag belongs to the {e build} phase and is
    asserted there: an uninstrumented build hands an instrumentation failure
    to the test phase, where it would be recorded as a kill. *)

val evaluate :
  dune:string ->
  project:string ->
  mutants:string list ->
  Seuil_mutation.Outcome.evaluation list * float
(** [evaluate ~dune ~project ~mutants] runs the two-invocation protocol over
    every mutant and returns what was recorded together with the wall-clock
    seconds the whole set took. The elapsed time is measured around the
    evaluation and not around the process, so the ceiling is compared against
    the work the harness did rather than against dune's start-up. *)

val report_of :
  Seuil_mutation.Outcome.evaluation list -> Seuil_mutation.Report.t
(** The classified report, or {!die} on
    {!Seuil_mutation.Outcome.Test_not_run} — a mutant that compiled and whose
    suite exit code went missing. That is a broken harness rather than a
    fourth outcome, and reporting it as one would be a score computed from a
    run that never happened. *)

type discovery = Mutants of string list | Nothing_to_mutate | Not_instrumented
(** What a discovery build found. Finding no mutant is two situations and only
    one of them is a defect: {!Not_instrumented} means dune kept no
    preprocessed source, so the backend never ran and any report would be a
    report about nothing; {!Nothing_to_mutate} means it kept some and none
    carries a mutation, so the operators found no expression to change — the
    true state of a library holding one constant, and not something to fail a
    nightly job over. *)

val discover : project:string -> discovery
(** Read [project]'s build context through {!Seuil_mutation.Harness.discover},
    falling back to
    {!Seuil_mutation.Harness.instrumented_sources} to tell the two empty cases
    apart. *)

val mutants_or_die : project:string -> string list
(** The mutants of [project]: the list for {!Mutants}, the empty list for
    {!Nothing_to_mutate}, and {!die} for {!Not_instrumented} with a message
    naming the project and saying that the backend never ran. *)

val of_the_mutated_surface : string list -> string list
(** The mutants whose module is named by {!Seuil_mutation.Guarantee.mapping} —
    the per-change tier's surface. While the mapping is empty this is the
    empty list, which is why the tier reports {e unmapped} rather than
    passing. *)

val run_tier : ?minimum_score:float -> Seuil_mutation.Tier.t -> project:string -> unit
(** Build, discover, evaluate, print the report and the elapsed time, then
    apply the tier's verdict. In the generic full tier, [minimum_score] is an
    optional percentage baseline evaluated by {!Seuil_mutation.Score_gate}; a
    missing score fails clearly rather than being treated as zero. Without a
    baseline, the full tier remains a triage run and gates nothing. *)

val minimum_score : string -> float
(** Parse a command-line percentage through {!Seuil_mutation.Score_gate}, or
    report its usage error through {!die}. *)

val self_check : unit -> unit
(** Build a throwaway project carrying the same instrumentation stanza as
    [lib/] over a module with two mutable expressions, evaluate its mutants,
    and print the classified report with its survivors. The command exits [1]
    unless the suite killed at least one mutant: a report with no killed mutant
    is a run in which the harness never observed a failing suite, which is the
    one thing it exists to observe. *)

val run_audit : project:string -> unit
(** Build [project] instrumented, evaluate the mutants of its
    guard-and-authentication surface with no ceiling, print the report with
    its survivors, then apply {!Seuil_mutation.Audit.verdict} against
    {!Seuil_mutation.Equivalence.all}: exit [0] on [Ok], or print every
    failure together with {!Seuil_mutation.Audit.triage_rule} and exit [1]. *)
