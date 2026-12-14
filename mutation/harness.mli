(** Finding the mutants the tool created, and evaluating each one.

    Two things happen here, and they are separate on purpose.

    {1 Discovery}

    [mutaml] writes one [<module>.muts] file per instrumented module into
    dune's build context, listed in [mutaml-mut-files.txt]. Those files are
    not declared as dune targets, so from [dune 3.3] onwards dune deletes them
    again as stray artifacts, and a harness that can only read them finds
    nothing on this repository's own [dune 3.24]. The identifiers survive
    elsewhere: they are the string constants the instrumented module compares
    [MUTAML_MUTANT] against, and they sit in the preprocessed source
    [<module>.pp.ml], which {e is} a declared target. Both readers exist,
    {!discover} prefers the documented one and falls back to the other, and
    both are exercised — a fallback nobody has watched fire decides nothing.

    {1 Evaluation}

    {!evaluate} runs the build, and runs the suite {e only} if the build
    returned zero. That is the whole of Law #7's requirement in one function:
    two invocations, two exit codes, and no suite run on a mutant that never
    compiled. The commands are supplied as a {!runner} so the protocol can be
    read back from a recording instead of inferred from a result. *)

type phase = Build | Test

val phase_to_string : phase -> string
(** ["build"] or ["test"]. *)

type runner = phase -> string -> int
(** [runner phase mutant] runs one phase for one mutant and returns its exit
    code. Nothing else about the command is the harness's business. *)

val evaluate : runner:runner -> string -> Outcome.evaluation
(** [evaluate ~runner mutant] is the build invocation, then the test
    invocation when — and only when — the build returned zero. *)

val evaluate_all : runner:runner -> string list -> Outcome.evaluation list
(** [evaluate] over a list, in order. *)

type deadline
(** One absolute wall-clock deadline, shared across phases and mutants. *)

val deadline_after : seconds:float -> (deadline, string) result
(** Construct a finite, non-negative budget starting now. Zero expires before
    dispatch. Uses the same Unix wall clock as the tier's elapsed measurement. *)

type execution_error =
  | Deadline_expired of {
      phase : phase;
      mutant : string;
      elapsed : float;
      ceiling : float;
    }
  | Execution_failed of { phase : phase; mutant : string; message : string }
(** Incomplete execution, not a fourth mutant outcome. No error here can be
    passed to the score/classifier as an invented exit code. *)

val execution_error_message : execution_error -> string
(** Names the undecided phase/mutant and, for expiry, the budget and remedies. *)

type bounded_runner = phase -> string -> (int, execution_error) result

val evaluate_bounded :
  runner:bounded_runner -> string -> (Outcome.evaluation, execution_error) result
(** Same build/test protocol; stop at the first incomplete phase. *)

val evaluate_all_bounded :
  runner:bounded_runner -> string list ->
  (Outcome.evaluation list, execution_error) result
(** Ordered evaluation; no partial report or later dispatch after an error. *)

val dune_runner_bounded :
  deadline:deadline -> dune:string -> project:string -> env:(string * string) list ->
  bounded_runner
(** The additive bounded runner. Before expiry it preserves genuine program
    exits, including124. It confines commands to an owned session/process
    group, terminates inherited descendants and reaps its worker before
    returning. Deliberately detached descendants are outside that group
    contract. Cleanup grace is not additional execution budget. Existing
    {!dune_runner} remains unlimited and unchanged. *)

val named_proof_runner_bounded :
  deadline:deadline -> project:string -> (int, execution_error) result
(** Run the checked-in per-change source-removal proof inside the same owned
    process group and absolute deadline as generated-mutant evaluations. A
    missing script, missing test selection, or failed control is not a pass. *)

val mutants_of_muts_file :
  build_context:string -> string -> (string list, string) result
(** The identifiers recorded in one [<module>.muts] file, sorted by number
    with duplicates removed. They are named the way mutaml names them: the
    file's path {e under [build_context]} with its extension removed, then the
    number — [lib/seuil:0], not [seuil:0]. *)

val mutants_of_instrumented_source :
  build_context:string -> string -> (string list, string) result
(** The identifiers embedded in one [<module>.pp.ml], found by the same
    spelling the instrumented code compares against, and named the same way.

    The path matters, and it is the one thing here that can be wrong without
    anything failing: [MUTAML_MUTANT] is compared against that exact string at
    run time, so a harness that named the module alone would select no mutant
    at all. Every mutant of every module below the project root would then
    build, run a suite with nothing mutated, and be recorded SURVIVED — a
    score computed from runs that mutated nothing. An occurrence preceded by
    an identifier character belongs to another module and is not taken. *)

val instrumented_sources : build_context:string -> string list
(** The preprocessed sources dune kept under [build_context]. This is what
    separates a library with nothing to mutate — the ppx ran and the operators
    found no expression to change — from a build the instrumentation never
    touched. {!discover} refuses both, correctly, because neither yields a
    mutant; only the caller knows which of the two is a defect. *)

val discover : build_context:string -> (string list, string) result
(** Every mutant of every instrumented module under [build_context]:
    [mutaml-mut-files.txt] when it survived, the preprocessed sources
    otherwise. [Error msg] names [build_context] when neither yields a
    mutant — an empty mutation set is a broken harness, not an empty report. *)

val dune_arguments : project:string -> phase -> string list
(** The command line each phase runs, published so the suite can read it.
    Two parts of it carry the whole protocol and neither shows up in an
    outcome: [--instrument-with mutaml] on the {b build} phase, because that
    phase is the one that decides NOT_COMPILED and an uninstrumented build
    would hand an instrumentation failure to the test phase to be recorded as
    a kill; and [--force] on the test phase, because dune would otherwise
    serve the previous mutant's result from its cache and every mutant after
    the first would be classified from a run that never happened. *)

val dune_runner :
  dune:string -> project:string -> env:(string * string) list -> runner
(** A {!runner} that runs {!dune_arguments} for each phase, with
    [MUTAML_MUTANT] naming the mutant. *)

type test_alias
(** Validated project-relative Dune alias; not a claim about test coverage. *)

val test_alias : string -> (test_alias, string) result
(** At most 256 bytes, nonempty ASCII path segments using letters, digits,
    underscore, hyphen and dot; no dot/dot-dot or option-leading segment. *)

type test_scope = Whole_project | Alias of test_alias
(** Explicit selection for generated-mutant tests only. *)

val dune_arguments_with_scope :
  scope:test_scope -> project:string -> phase -> string list
(** Whole_project preserves {!dune_arguments} exactly. Alias runs forced
    instrumented [dune build @alias] for Test only; Build remains unchanged.
    Syntax validation cannot prove that an alias runs any tests. *)

val dune_runner_with_scope :
  scope:test_scope -> dune:string -> project:string ->
  env:(string * string) list -> runner
(** Explicit-scope counterpart of {!dune_runner}; no shell interpolation. *)

val dune_runner_bounded_with_scope :
  scope:test_scope -> deadline:deadline -> dune:string -> project:string ->
  env:(string * string) list -> bounded_runner
(** Explicit-scope counterpart with the same deadline and owned cleanup
    contract as {!dune_runner_bounded}. No scope changes named proofs. *)
