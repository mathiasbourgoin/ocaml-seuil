# Grant issuance models

These two finite Quint models state what grant issuance must do before it
releases a secret. They accompany the OCaml grant transaction contract and
the storage conformance tests. They are executable checks with explicit
limits, not a certificate for every store, scheduler or failure mode.

## Properties

| Model | Checked property | Concrete check |
| --- | --- | --- |
| `issuance.qnt` | In a finite snapshot of current actor, name, classification, eligibility, exclusion, role and TTL facts, refusal writes no row and success writes once. | `test/grant_issuance_matrix.ml` and `test/grant_issuance_atomicity.ml`. |
| `outcomes.qnt` | A stated transaction contract releases a secret only after a reported commit, refuses nesting and rolls back a definite pre-execution commit failure. | `test/grant_issuance_commit_failure.ml` and the 27-case `Enrolment_grant_kit` in `storage_conformance/`. |

`id_store/test/grant_shared_connection.ml` checks owner-thread and callback
boundaries plus a real deferred-constraint failure at SQLite `COMMIT`;
`id_store/test/grant_sql_prearm.ml` checks the main-table readback
against shadow tables and row-changing triggers. SQL-bearing tests live under
the SQLite adapter's own directory.

The checker explores 256 and 75 reachable states respectively. Two issuance
reachability controls show both success and expired refusal. Five outcome
controls expose the known bad legacy or unchecked paths and show that a valid
checked issuance can succeed. Three model mutations typecheck and cause the
relevant property to fail. The outcome properties run under TLC and Apalache.

Run the checks from this directory with Node.js, npm, Java, Python 3 and
Quint's backend dependencies available:

```sh
npm ci
python3 check_models.py
```

With the OCaml switch and test dependencies installed at the repository root,
run `python3 check_code_mutations.py` from this directory. It archives the
current Git commit into a private, disposable directory, requires five public
test executables to pass, then compiles eleven targeted source mutations and
requires each to fail at its named assertion. A compilation failure is
reported as `NOT_COMPILED`, never credited as a kill. The package CI job runs
this check after the normal tests.
For a checked assertion, the driver requires Alcotest's exact `FAIL <label>`
line; a passing `ASSERT <label>` printed before some other failure gives no
credit. The one expected exception is matched by its exact exception line.

`package-lock.json` pins Quint 0.32.0; the checker also refuses a different
version and explicitly requests Apalache 0.56.1. Quint may fetch that backend
distribution when the local cache is empty; npm's lock file does not hash
that separate download. Its `tlc-runtime.json` fixes the TLC runtime settings. The checker
uses a temporary directory for mutated models and leaves no generated proof
in the repository.

## Scope and assumptions

Both models abstract identifiers and policy callbacks into Booleans. The
issuance model assumes the issuer obtains fresh, truthful facts at its
decision point and that they stay fixed through its abstract issue step. The
OCaml decision and transaction are separate operations, so the model does not
prove freshness during a wait for a database lock. It does not prove that
consumer callbacks are truthful. The outcome model defines reported commit
success and durable row from the same abstract fault rule, so it checks the
contract's consistency and reachable failure paths, not the adapter's
correctness. It assumes rollback removes uncommitted writes and that the
transaction adapter accurately reports commit completion. The concrete
SQLite tests exercise selected failure schedules; the models do not establish
a general refinement from arbitrary OCaml executions, an uncertain commit
outcome, a power loss, or a
malicious storage implementation. The grant remains usable only under the
documented storage contract, and a successful commit is an observation of
the adapter rather than a proof of disk durability under every fault.
