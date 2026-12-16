# Rocq role-order models

This standalone Dune project checks an abstract form of Seuil's role
combination. Run `opam exec -- sh verification/roles/check_proofs.sh` from the
repository root after installing Rocq 9.1.1, `rocq-stdlib` and Dune. Public CI
pins Rocq 9.1.1 in the `rocq-machines` job and runs this checker after the
existing boundary machines. The checker also accepts a local Rocq 9.3.0
installation.
It kernel-checks all four compiled modules and asks Rocq for the assumptions
of all 21 theorem and lemma declarations. `Contracts.v` also typechecks the
exact conclusions and premise lists of the four public generic theorems and
the two natural-rank preservation theorems. It also pins eight definition
bodies used by those statements, so replacing `dominates` with an always-true
predicate cannot make the check pass. The four comparator laws below
remain **premises of the generic theorems**; an empty global-axiom report
does not discharge them.

`GenericRoleOrder.v` defines `choose`, resource-level combination and the
administrator raise over an arbitrary role type. Its relation `at_least`
must be reflexive and transitive. Its Boolean `compare_positive` models the
result of `R.compare_role first second > 0` and must satisfy both directions:

| Comparator result | Required relation |
| --- | --- |
| `true` | `at_least first second` |
| `false` | `at_least second first` |

Under these laws, the chosen effective role dominates both the container
role and the resource role. Container preservation needs all four laws;
resource preservation needs only reflexivity and the `false` comparator law.
Administrator preservation uses reflexivity, transitivity and the `true`
comparator law. When administration is active, the result also dominates the
administrative role. Independently of the comparator laws, the result can
only come from the held container role, the resource role or, when
administration is active, the administrative role. The administrator role
need not be the greatest role:
the raise preserves an already greater held role. `None` means no role and
does not erase a role held at another level.

`NatRankOrder.v` proves the four laws for a mathematical rank function
`nat -> nat`; equal ranks are allowed. `NatRankResolution.v` instantiates
the generic container and resource preservation results with that function.
This is a concrete mathematical witness for the assumptions, not a validation
of a consumer's OCaml comparator. A consumer may supply a changing comparator, incomplete
role enumeration or callbacks whose facts change during one decision.

The public [Guard role matrix](../guard/README.md) checks 6,656 decisions
against the compiled API, and its finite Quint model explores 38,016 states.
Those checks cover finite inputs; they do not prove that every `Guard.decide`
execution refines these Rocq definitions. The general OCaml refinement and
the provenance and stability of consumer policy facts remain open. These
theorems do not certify Seuil as a whole.
