# Guard role decision matrix

`test/guard_role_matrix.ml` calls the published `Seuil.Guard` API for every
combination of three role labels under all 13 total preorders, including
ties. Each order is checked by `Seuil.Ordering.validated`. For each order,
the test varies the container role, resource role and required role over
`None` and the three labels, and varies eligibility, exclusion and global
administration. That is 13 × 4 × 4 × 4 × 8 = 6,656 decisions. It compares
the result with an independent finite reference calculation and checks the
subject and resource identifiers returned by each successful witness.

The test also makes the comparator raise at each of its three decision
stages and requires `Guard.decide` to deny. Its reference calculation
includes a resource-role override that would lower a container role; the
matrix requires at least one case that distinguishes that calculation from
the published API.

`test/guard_comparator_gap.ml` records a separate boundary: validating an
ascending `Ordering` value does not bind that comparator to a later `Guard`
instantiation. A resource module can supply a reversed comparator and get a
different authorization decision. Consumers must currently supply a
trustworthy comparator. This test exposes that gap; it does not close it.

The matrix is exhaustive only over the stated finite domain and these
specific callback outcomes. It does not prove that consumer comparators
are trustworthy, that policy data is fresh, or that all OCaml executions
refine a formal model. It makes no certification claim.

Build with `dune build test/guard_role_matrix.exe
test/guard_comparator_gap.exe`, then run both binaries from the repository
root. The normal `dune runtest` alias also runs them with the rest of the
suite.
