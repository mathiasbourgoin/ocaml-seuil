(** The two mutation tiers, their ceilings, and what each one gates on.

    {b Per-change}, on every trusted-main change: verify the credited named
    source removals under a hard wall-clock ceiling of ten minutes. A future
    guarantee with an independently attributable generated-mutant surface may
    use module-level coverage, but the current mapping credits none. A
    guarantee no module carries yet is unproven, and {!outstanding} says so
    on every run — but it is not a failure of
    the change under test, because there is nothing to mutate for it and a
    gate red until the last implementation lands is a gate nobody acts on.

    {b Full}, nightly and before every release: the complete mutation set over
    the whole library, with no time limit, and the surviving mutants listed
    for triage. It gates nothing — the global score is a triage signal, not a
    pass criterion, because a score can be met while one invariant remains
    unproven.

    A run that exceeds the per-change ceiling is a defect to fix, by narrowing
    the mutated surface or by speeding up the suite, and {b never} a reason to
    raise the ceiling. That is why {!per_change_ceiling_seconds} is a
    published value and {!remedies} a published list: prose forbidding a
    remedy cannot fail a build, whereas a suite that reads both can. *)

type t = Per_change | Full

val all : t list
(** The two tiers, exactly. There is no third: a run is gated per change or it
    is a triage signal, and a tier that gated on something in between would be
    a global mutation score, which this project deliberately does not gate
    on. *)

val name : t -> string
(** ["per-change"] or ["full"] — the spelling the command line accepts and the
    report prints, so a log and this signature can be read side by side. *)

val per_change_ceiling_seconds : float
(** Ten minutes, in seconds. *)

val ceiling_seconds : t -> float option
(** [Some per_change_ceiling_seconds] for {!Per_change}, [None] for {!Full}. *)

val lists_survivors : t -> bool
(** Whether this tier's report lists surviving mutants for triage. *)

val nothing_to_mutate : Guarantee.mapping -> bool
(** [true] while no guarantee credits a generated module-level mutant. The
    command line then runs exact named source-removal proofs; it does not
    report an empty success. *)

val outstanding : Guarantee.mapping -> Guarantee.t list
(** The guarantees no module carries yet: unproven, printed in full by every
    per-change run, and not a build failure. Reporting them is the whole
    difference between "not proven yet" and "proven" — {!verdict} never counts
    one as covered, and {!Guarantee.coverage} still returns every one of them
    as {!Guarantee.Unmapped}. *)

val structurally_proven : Guarantee.mapping -> (Guarantee.t * string list) list
(** The guarantees no value mutation can express, with the names of the
    signature mutations that prove them instead. Every per-change run prints
    them, saying plainly that this gate is not what proves them — the run that
    does is the test suite's. Counting them here would be the coarse reading
    this tier exists to refuse: a kill in a module carrying two invariants is
    evidence about the one the operator could change and about no other. *)

val driven_proven : Guarantee.mapping -> (Guarantee.t * string list) list
(** The guarantees a value mutation {e could} express, but a module-wide
    generated kill could not independently prove. Each names exact source
    removals verified by the per-change suite. *)

type signal =
  | Guarantee_not_expressible of {
      guarantee : Guarantee.t;
      module_ : string;
      not_compiled : int;
      total : int;
    }

val not_compiled_signal_threshold : float
(** The fraction of a module's mutants that must fail to compile before the
    rate is reported. Published and pinned: a threshold raised past every rate
    worth reporting satisfies any check written in terms of it. *)

val triage : Report.t -> mapping:Guarantee.mapping -> signal list
(** A module carrying a security invariant whose mutants mostly refuse to
    compile is reported, not ignored. The mutation operator cannot express
    removal of that guarantee, so per Law #7 the invariant still lacks its
    proof and needs a different mutation or a compile-fail fixture. *)

val signal_message : signal -> string
(** Names the module, the rate, and where the missing proof must come from. *)

type failure =
  | Overran of { tier : t; elapsed : float; ceiling : float }
  | Guarantee_gap of Guarantee.coverage_failure list

val verdict :
  t ->
  Report.t ->
  mapping:Guarantee.mapping ->
  elapsed:float ->
  (unit, failure list) result
(** The tier's own pass criterion: no overrun, and no guarantee whose modules
    were mutated without the suite killing one of their mutants. An overrun
    fails the per-change tier on its own, whatever the coverage: a gate that
    could be satisfied by a run nobody waited for is not a ceiling. The
    guarantees no module carries are {!outstanding}, not failures — see the
    note there. *)

val failure_message : failure -> string
(** A message naming what failed and the value that triggered it: the elapsed
    time against the ceiling, or every guarantee gap in the run. *)

val remedies : failure -> string list
(** What may be done about a failure. For an overrun this is exactly
    ["narrow the mutated surface"] and ["speed up the suite"] — the list is
    read by the suite, so a third entry raising the ceiling fails the build
    that adds it. *)

val render : t -> Report.t -> mapping:Guarantee.mapping -> string
(** The tier's report: the counts and the explicit NOT_COMPILED list from
    {!Report.render}, survivors when the tier triages them, then the coverage
    verdict and every triage signal. *)
