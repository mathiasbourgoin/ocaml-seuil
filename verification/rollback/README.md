# SQLite rollback quarantine checks

`rollback.qnt` models the decision after a transaction's `ROLLBACK`: whether
the connection may run another statement, or must be closed or quarantined.
It covers a rollback error that leaves a transaction active, an error after
SQLite has already rolled it back, an inconclusive probe, and a false success
that leaves the transaction active.

The implementation probes transaction end on the same connection. It executes
an internal deferred `BEGIN` and rolls that empty transaction back. A failed
`BEGIN` or failed probe cleanup cannot establish safety and causes quarantine.
The probe bypasses the SQL observer and startup deadline, while retaining the
connection's owner and reentrancy checks. A successful close makes the handle
unusable; if close fails, its quarantine flag refuses every operation except
another close attempt.

| Property | Concrete witness |
| --- | --- |
| A rollback error with an active transaction cannot leave an available writer. | `rollback_quarantine` case 0 |
| A failed close retains the logical quarantine. | case 1 |
| An error after SQLite already rolled back preserves a usable handle. | case 2 |
| A false rollback success cannot leave an available writer. | case 3 |
| An inconclusive `BEGIN` probe cannot leave an available writer. | case 4 |
| A failed cleanup of the empty probe transaction cannot leave an available writer. | case 5 |
| An ordinary deadline-clock exception during rollback cannot escape cleanup or retain the writer. | case 6 |
| An interrupt during implicit close propagates and leaves the handle unavailable. | case 7 |
| `Sys.Break` and `Out_of_memory` outrank an already captured ordinary deadline-clock error. | `rollback_priority` cases 0 and 2 |
| An ordinary result still propagates that captured clock error. | `rollback_priority` case 1 |

Seven cases use the test-only `id_store/test/rollback_fault_shim.c`
with `LD_PRELOAD` on Linux. It intercepts the SQLite C API and injects one
named fault per process. Case 6 uses a supplied deadline clock that raises an
ordinary exception after the transaction opens; the rollback path must return
a typed error and close the handle. Case 7 uses a signal raised from the close
shim to verify that fatal cleanup interruption is not swallowed. The test
executable is not linked into the library or installed. `check_code_mutations.py`
builds a disposable source archive, runs all eight fault witnesses and the
priority cases, checks that the first fault case fails without injection,
then requires twelve compiling source
mutations to fail at their named assertions.
A compile failure is `NOT_COMPILED`, never a killed mutation.

`check_models.py` typechecks the finite model, exhausts 30 reachable states
under TLC, checks seven safety and usability properties under TLC and
Apalache, requires four deliberately false reachability controls to produce
the expected counterexamples, and kills five compiling model mutations.
It requires Quint 0.32.0 and requests Apalache 0.56.1; `package-lock.json`
pins the Quint package. Run these checks from this directory after `npm ci`:

```sh
python3 check_models.py
python3 check_code_mutations.py
```

The model has five finite modes and abstracts the SQLite transaction state
and probe result. Its inconclusive-probe mode includes both a refused `BEGIN`
and a failed cleanup `ROLLBACK`; the C shim tests these separately. The shim
witnesses those modes on the compiled OCaml binding, but it does not prove
that every possible SQLite I/O failure has the
same behavior. The code check proves the tested safety responses on this
adapter and build; it does not certify durability after process or power
failure, or arbitrary third-party stores. The full Seuil assurance argument
must keep those assumptions visible.

Cases 1, 6 and 7 examine implementation details outside the finite model:
physical close refusal, ordinary callback exceptions and fatal interruption.
The separate `rollback_priority` executable compiles a test-only copy of the
exact `connection.ml` source without its public interface. It drives the
private latched-clock state with a fatal callback, so the priority is checked
deterministically without a runtime test hook in the installed library.
The model's `quarantined` flag means logically unavailable whether the
underlying handle has already closed or is waiting for a close retry. Its
probe result assumes that SQLite reports `BEGIN` and the empty cleanup
`ROLLBACK` truthfully; the code checks fail closed if either reports an error.
