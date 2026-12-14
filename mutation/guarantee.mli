(** The eight security guarantees, and how each one is proven.

    The per-change mutation tier does not gate on a global mutation score. A
    score can be met while one specific invariant remains unproven, and the
    unproven one is the only thing anybody cares about. It gates on
    {e per-guarantee coverage}: each invariant a value mutation can express
    must have at least one mutation the suite kills.

    That makes the mapping from invariant to {e proof} the load-bearing datum,
    and it makes the coarse reading the dangerous one. Two things follow.

    "Every module carrying this guarantee has a killed mutant" is trivially
    true of a guarantee no module carries, so a gate written the obvious way
    passes it and reports an invariant proven by nothing at all. {!coverage}
    therefore reports an unmapped guarantee as {!Unmapped} — never as covered.

    And a module carries more than one invariant. [lib/seuil.ml] carries five,
    so an arbitrary killed mutant there cannot identify which invariant was
    removed. The fail-closed answer is a [bool] an operator can turn from
    [false] into [true], but its credited proof is a named edit of that exact
    branch, not an arbitrary module-wide kill. "Only the guard constructs an [authorized]
    value" and "a denial reveals only its class" are shapes of types — an
    abstract type and a one-constructor variant — which no expression-level
    operator touches at all. Single-use consumption and bearer-token expiry
 are different again: an operator {e can} turn [Not_consumed]
    into [Consumed], weaken the binding-equality check, or turn the expiry
    comparison into an unconditional [true], so each removal is a real
    expression-level mutation — but crediting either from a kill anywhere in
    [lib/seuil.ml] would let the fail-closed guarantee's own mutants vouch for
    it too, and a guarantee proven by a kill in unrelated code is the same
    defect whether the reason is "no operator can express this" or "a kill in
    this module cannot be attributed to just one guarantee." A mapping that
    named the module for all five would report every one of them as covered
    on the strength of kills in the role comparison. So a guarantee names a
    {!proof}: {!By_mutation} for an independently attributable generated
    surface (none is credited by the current mapping),
    {!By_signature_mutation} for the guarantees no value mutation can express
    at all, whose removals are applied to the shipped sources and put to a
    real compiler by the test suite, {!By_driven_mutation} for a guarantee
    that *is* expressible as a value mutation but would be miscredited by the
    coarse per-module gate, so it is instead proven by a named removal applied
    directly, compiled, linked against a driver and run — outside the
    module-level accounting — and {!Unproven} for the invariant no module
    implements yet. The CI per-change command runs the checked-in named
    removals under the same 600-second deadline. *)

type t =
  | No_path_to_authorized
  | Authorized_constructible_only_by_the_guard
  | Single_use_challenge
  | No_plaintext_secret
  | Revoked_eligibility_never_authorizes
  | Monotone_role_resolution
  | Unclassified_resource_denied
  | Denial_reveals_only_its_class

val all : t list
(** The eight guarantees in their stable order. *)

val name : t -> string
(** A stable short identifier, e.g. ["single-use-challenge"]. *)

val statement : t -> string
(** What the invariant guarantees, in one sentence. *)

type proof =
  | By_mutation of string list
      (** The instrumented modules whose killed mutants prove it, by module
          stem — the same spelling {!Report.module_of_mutant} returns. *)
  | By_signature_mutation of string list
      (** The named removals that prove it instead, for a guarantee no value
          mutation can express. Each is an edit of the library's shipped
          sources that takes the guarantee away; the suite compiles the result,
          requires it to build — a mutant that does not compile does not count
          as killed — and requires the check that holds on the shipped
          interface to fail on the mutated one. *)
  | By_driven_mutation of string list
      (** The named removals that prove a guarantee which {e is} expressible
          as a value mutation, but where a kill anywhere in its module would
          not be attributable to this invariant. Each
          removal here is applied to the shipped sources, compiled, linked
          against a driver program and run — exit zero against the shipped
          library, non-zero once the removal is applied — the same apparatus
          {!By_signature_mutation} uses for a behavioural (rather than
          type-level) guarantee. The per-change job executes these proofs
          explicitly, never crediting an unrelated generated kill. *)
  | Unproven
      (** No module implements the invariant yet, so nothing proves it. This is
          the honest state of two of the eight and it is never coverage. *)

type mapping = (t * proof) list
(** How each guarantee is proven. *)

val mapping : mapping
(** This repository's mapping. Total over {!all}: a guarantee absent from it
    could not be reported unproven, only forgotten. *)

val proof : mapping -> t -> proof
(** How a mapping says one guarantee is proven, {!Unproven} when it says
    nothing. *)

val modules : mapping -> t -> string list
(** The modules a mapping mutates for one guarantee — empty unless its proof
    is {!By_mutation}. Empty for {!By_driven_mutation}: its independent proof
    is an exact named removal rather than a module-wide kill. *)

val mutated_surface : mapping -> string list
(** Every module any guarantee mutates: the surface the per-change tier
    mutates, and nothing else. *)

val unmapped : mapping -> t list
(** The guarantees nothing proves yet — {!Unproven}, and a {!By_mutation}
    naming no module. A structurally or driven-proven one is not among them:
    it is proven, just not by this gate. *)

val structural : mapping -> (t * string list) list
(** The guarantees proven by signature mutation because no value mutation can
    express their removal, with the names of their removals. The per-change
    tier reports these rather than counting them: the run that proves them is
    the test suite's, not this one's. *)

val driven : mapping -> (t * string list) list
(** Guarantees proven by exact named value removals, rather than unrelated
    module-level kills. The names are checked against the test suite's driver. *)

val signature_mutations : mapping -> string list
(** Every removal named by every {!By_signature_mutation} or
    {!By_driven_mutation}, sorted and without duplicates. Published for the
    reason every list in this repository is: the suite reads it and runs
    exactly it, so a name recorded here with no mutation behind it fails the
    build, and so does a mutation the suite runs that nothing here names. *)

val structural_message : t -> string list -> string
(** What a per-change run prints about a structurally proven guarantee: that
    no value mutation can express its removal, which list of removals proves
    it instead, and that this gate is therefore not what proves it. *)

val driven_message : t -> string list -> string
(** What a per-change run prints about a driven-proven guarantee: its own
    named shipped-source removal, not an arbitrary module-wide kill. *)

type coverage_failure = Unmapped of t | Uncovered of t

val coverage :
  mapping -> killed_modules:string list -> (unit, coverage_failure list) result
(** [Ok ()] when every guarantee is proven: a {!By_mutation} one by a kill in
    one of its modules, a {!By_signature_mutation} or {!By_driven_mutation}
    one by the suite that runs its removals. Otherwise every failing
    guarantee, in one answer rather than the first one found. *)

val coverage_failure_message : coverage_failure -> string
(** A message naming the guarantee, stating it in full, and saying which of
    the two things went wrong: no module carries it, or the modules that do
    had no mutant killed. An {!Unmapped} guarantee is never reported as
    covered — "every module of this guarantee has a killed mutant" is
    trivially true of a guarantee no module carries, which is the one way this
    gate could pass while proving nothing. *)
