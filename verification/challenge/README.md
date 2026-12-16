# Challenge expiry at the SQLite write lock

`Adapters.Challenges.storage` samples its integer clock after `BEGIN IMMEDIATE`
has acquired SQLite's write lock. `Single_use.consume_with_clock` uses that one
sample for both `expires_at > now` and `consumed_at = now`. The owner connection
stays busy through the callback, observer, statement preparation and step, so
those callbacks cannot change the row or finish the transaction through the
same connection. The lock prevents a different SQLite writer from changing the
row over that interval.

```mermaid
flowchart LR
  A[Acquire write lock] --> B[Sample clock]
  B --> C[Optional deadline check]
  C --> D[Notify observer]
  D --> E[Guarded UPDATE]
  E --> F[Commit or rollback]
```

The **decision time is the clock sample**. The update may finish after wall
time advances past expiry. The model assumes a truthful monotonic clock and
SQLite's single writer rule. It does not claim that completion occurs before
expiry, that an arbitrary callback is pure, or that a successful commit is
durable under every storage failure.

| Check | Claim | Deliberate counterexample |
| --- | --- | --- |
| `clock_sample.qnt` | Acceptance uses a live sample taken with the write lock held. | A sample taken before `BEGIN IMMEDIATE` can outlive a lock wait. Time can also advance between sample and update. |
| `callback_guard.qnt` | An attempted same-connection callback write is refused; an expired row remains denied. | If the reentry guard is removed, a callback can extend the row. |
| `id_store/test/challenge_clock_drift.ml` | A controlled clock that expires during `BEGIN` is refused; clock and observer reentry cannot extend an expired row; callback errors and a spent deadline deny without consumption. | The pre-lock adapter call and a removed connection busy guard both compile and fail this test. |
| `id_store/test/challenge_clock_lock_wait.ml` | A contender waits for a real SQLite writer lock and samples expiry after release. | Its old pre-lock call would consume with the stale sample. |

Run the OCaml tests and the two compiling code mutations under the repository
switch:

```sh
opam exec -- dune runtest id_store/test
opam exec -- python3 verification/challenge/check_code_mutations.py
```

Run the finite Quint models with Quint 0.32.0 and Java installed:

```sh
npm ci --prefix verification/challenge --ignore-scripts --no-audit --no-fund
python3 verification/challenge/check_models.py
```

The model checker explores 30 clock states and 104 callback states. It checks
eight safety predicates, reaches six intended counterexamples, and kills two
compiling model mutations. The OCaml checker separately kills two compiling
source mutations. These checks cover this boundary only; they are not a
certificate for the library or the service.
