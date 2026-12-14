(** A survivor's only durable, written disposition: the mutation gate's
    hand-authored record of surviving mutants known to be equivalent, and why.

    Triage of a surviving mutant has three outcomes: kill
    it with a new test, record it here as equivalent with a written reason,
    or — when it touches a location designated for one of the eight
    invariants — treat it as a defect in that invariant's proof and fix the
    proof. The first and third outcomes both produce a *different* run in
    which the mutant is no longer a survivor at all: a new test turns it
    {!Outcome.Killed}, and a fixed proof is mutated over again by a different
    expression. This module is the record for the one outcome that leaves the
    mutant surviving on purpose. *)

type t = {
  mutant : string;  (** the tool's own identifier, e.g. ["guard:3"] *)
  reason : string;  (** why no test can tell this mutant from the original *)
}

val all : t list
(** This repository's equivalence record. Total in the sense every other
    published list here is: a survivor named nowhere in it is, by
    {!unexplained}, unexplained — never silently accepted. *)

val mutants : t list -> string list
(** The mutants an equivalence list names, in order. *)

val reason_for : t list -> mutant:string -> string option
(** The written reason recorded for one mutant, or [None] when the list names
    no entry for it. *)

val well_formed : t list -> (unit, string list) result
(** [Ok ()] when no mutant is named twice and every reason is non-empty once
    trimmed. A blank reason is not a written one, and a mutant named twice
    could disagree with itself about why it survives; both are refused rather
    than accepted on the strength of whichever entry a lookup happens to find
    first. [Error] names every offending mutant, once each. *)

val unexplained : t list -> survivors:string list -> string list
(** [unexplained equivalences ~survivors] is every survivor with no entry in
    [equivalences] — the residue Law #8 forbids leaving unrecorded: "no
    mutant survives unexplained" is exactly the claim that this
    list is always empty. *)
