# Guard role decision matrix

`test/guard_role_matrix.ml` calls the published `Seuil.Guard` API for every
combination of three role labels under all 13 total preorders, including
ties. Each order is checked by `Seuil.Ordering.validated`. For each order,
the test varies the container role, resource role and required role over
`None` and the three labels, and varies eligibility, exclusion and global
administration. That is 13 × 4 × 4 × 4 × 8 = 6,656 decisions. It compares
the result with a separately written threshold calculation and checks the
subject and resource identifiers returned by each successful witness.

Three additional requests each grant with a healthy comparator. Their
first comparison occurs, respectively, while raising an administrative
role, raising a resource role, and checking the required role. Making that
comparison raise must return `Denied`. The test checks the number of
comparisons on each healthy path. A keyed request also requires all four
policy callbacks to receive the subject and resource or container IDs of
the decision at least once.

A separate deliberately wrong calculation lets a resource role lower a
container role. The matrix requires cases that distinguish it from the
reference calculation. The repository's existing
`resource-role-lowers-the-container-role` removal in
`test/signature_mutation.ml` changes `lib/seuil.ml` to take that lower role;
`test/security_proof_cases.ml` requires this mutant to compile and its
driver to fail.

`test/guard_comparator_gap.ml` records a consumer trust assumption:
validating an ascending `Ordering` value does not bind that comparator to a
separate `Guard` instantiation. Two `Guard` instances with the same policy
facts make opposite decisions when their resource modules supply ascending
and descending comparators. Consumers must currently supply a trustworthy
comparator. This is a witness for the bare `Guard` functor; it says nothing
about Seuil's other entry points. If a future API binds the validated
order to `Guard`, this test should be updated with that contract.

The matrix is exhaustive only over the stated finite domain. Its main
cases use constant callbacks and `now = 1` between 0 and 10;
storage errors, callback exceptions, boundary times, inverted windows and
non-finite times are outside this matrix. The administrative role is fixed
at label 2, which is not the greatest role in every tested order. The
`Ordering` validation in the matrix uses a separate module that `Guard`
does not consume. These tests do not establish policy freshness or a
general refinement relation to a formal model. They make no certification
claim.

Run the cases with `dune exec test/guard_role_matrix.exe` and
`dune exec test/guard_comparator_gap.exe`. The normal `dune runtest` alias
also runs them with the rest of the suite.

## Request description drift

`test/guard_description_snapshot.ml` uses mutable subject and resource records
to change identifiers, container, required role and administrator flag during
one call. It checks which keys each policy callback receives and which values
the resulting witness records. Grant issuance uses the same recorded values
for its prechecks and fresh decision. CI runs
`verification/guard/check_description_mutations.py`: each listed removal is
built, then the focused test must fail. A mutant that fails to compile does
not count.

The recorded values are read sequentially before policy callbacks, not as an
atomic view of a concurrently changing request. The API does not copy mutable
interiors of identifier or role values and does not freeze policy callbacks,
their stores or their comparator. A callback retaining a mutable identifier
can later mutate the identifier inside an abstract witness; consumers that
need a stable witness must use immutable identifier values.

### Four generated description paths

`description_replay.qnt` models one `Guard.decide` call in four deliberately
mutable consumer fixtures: a callback changes the subject and resource IDs,
the required role, the administrator flag, or the container. It carries
separate entry and post-callback values. TLC checks 12 reachable states and
six predicates: the outcome and role match an independent expectation for
these four cases, a successful witness keeps the entry IDs, a denial has no
witness, the entry values stay fixed, and each intended callback mutation
actually occurs. Four false reachability properties establish that every
scenario is exercised. Fourteen compiling model changes include late reads of
the required role, administrator flag, container and both witness IDs; each
must produce a counterexample. These are model checks, separate from the 19
compiling **OCaml** description mutations above.

`check_description_traces.py` regenerates 1,000 Quint ITF traces and checks that
the four committed paths occur in that output. It refuses altered state data,
step metadata, noncanonical integers, duplicate keys, header status and a wrong
path label. With the optional, pinned
`ocaml-quint-connect` package, `test/guard_description_replay.ml` then replays
all four paths through the public Guard API. Four deliberately wrong drivers
must diverge: one returns the post-callback IDs, and the other three fabricate
an acceptance after the required role, administrator flag or container
changes. They show that the projected fields are compared; the separate OCaml
description mutation gate exercises changes to the Guard itself. The
`guard-models` CI job checks the model and trace
provenance; the existing optional replay job also runs the OCaml driver.

```sh
cd verification/guard
python3 check_description_traces.py
cd ../..
SEUIL_GUARD_REPLAY=true dune build test/guard_description_replay.exe
SEUIL_GUARD_TRACE_DIR=verification/guard/traces \
  ./_build/default/test/guard_description_replay.exe
```

The checker needs Quint 0.32.0 and Java for TLC; the OCaml replay needs
`ocaml-quint-connect` 0.2.0. The CI job pins that package to a commit. These
four schedules are a checked link between model states and public OCaml calls,
not a general refinement proof. They assume immutable returned identifier and
role values, policy answers that reflect the queried keys, and a stable
comparator. The adversarial callbacks still mutate the caller's records. The model does
not cover concurrent mutation during the sequential description reads or
changes to the underlying stores. One OCaml call runs while the logical model
enters its post-callback state; the replay exposes its result in the following
state, so those two model transitions are observation points rather than
instrumented OCaml control-flow steps.

## Finite decision model

`role_matrix.qnt` models one decision in three steps: eligibility, exclusion,
then role comparison. Three role labels receive every one of the 27 rank
assignments, which present all 13 total preorders with duplicates. Optional
container, resource and required roles have four values each; eligibility,
exclusion and global administration have two each. TLC explores all 13,824
initial states and 38,016 reachable states. Apalache checks the same 15 state
invariants through four steps. The invariants cover the exact decision and
denial reason against a separately implemented rank and source-role oracle,
the order of the stages, and equality of live inputs with an initialization
snapshot. Five deliberately false properties witness grants, including one
from each role source and one with tied ranks; a sixth witnesses denial by an
insufficient role. Fourteen compiling model changes must
produce counterexamples, including one that flips the administrative input.

Run the standalone checker with:

```sh
cd verification/guard
npm ci --ignore-scripts --no-audit --no-fund
python3 check_models.py
```

The npm lockfile pins Quint 0.32.0; the checker checks the observed TLC 2.19
and Apalache 0.56.1 output. The first run needs network access to obtain the
Java model-checker artifacts; their versions are checked, but their download
checksums are not pinned here. Temporary files and logs are discarded when
the checker exits. The `guard-models` CI job runs the same command on pull
requests and `main`.

The model holds callback outcomes fixed for one decision and assumes a total
preorder. The administrative role is label 2 and can raise an absent
container role. An absent role ranks below every label; an absent required
role denies even an administrator. The three stage gates and denial reasons
are a transcription of the intended Guard behavior, not a checked mapping
from OCaml instructions. A coordinated change to live input fields and their
snapshot, or a jump between otherwise reachable states, can escape its state
invariants and state-count check. The model does not prove that `Guard.decide` refines these
transitions, that consumer callbacks remain stable or trustworthy, or that
authorization witnesses stay valid across actions or time. The executable
API matrix above and this model check different, bounded claims; together
they do not constitute a security certification.
