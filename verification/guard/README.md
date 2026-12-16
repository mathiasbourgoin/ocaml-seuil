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
