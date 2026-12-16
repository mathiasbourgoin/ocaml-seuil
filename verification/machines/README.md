# Rocq machines for Seuil boundaries

This directory is a standalone Dune project. The parent `verification/dune`
excludes it from the normal OCaml build. Run `./check_proofs.sh` with Rocq 9.1.1 and
[`rocq-machines`](https://gitlab.com/nomadic-labs/ai-harness/rocq-machines)
0.1.0 at commit `dd9a8f31549946ad2c9a013607ee1a4ec2f4d4b2`. The latter
is distributed under MIT. The CI job pins that dependency commit and Rocq
core 9.1.1; other opam and system dependencies resolve when the job runs. It
checks the compiled proof objects with the Rocq kernel.

`MachineBridge.v` proves that every reachable grant in its three-bit boundary
machine is classified and not excluded. `BearerMachine.v` proves that every
reachable bearer grant in its seven-fact machine has an active row, matching
digest, finite clock and expiry, time before expiry, and returning clock and
lookup callbacks. The reachable-state results follow from inductive invariants,
but the safety conditions are defined by the guards in these small machines.
Each machine also has a two-step witness ending in a granted state, so the
results cannot pass merely because the model never grants.

The three challenge machines make different premises explicit:

| Machine | Checked statement | Premise and limit |
| --- | --- | --- |
| `StatementGuard.v` | For any sequence of its abstract callback and write events starting under a full guard, `trace_safe` keeps the row equal to the locked sample and acceptance requires that sample to be live. Separate witnesses show acceptance with no guard or with activation after a write. | The full guard is encoded in the transition rule; late activation is outside the quantified event traces. Calls inside `sqlite3_step`, other handles, clock correctness and SQLite failures are outside this machine. |
| `ClockInterleavings.v` | Any number of clock ticks and writer attempts preserve the sampled deadline under its writer lock; an accepted run had a live sample. A witness shows that the wall clock can pass expiry before return. | The lock behavior is assumed, and the theorem says nothing about freshness at return. |
| `ExternalWriter.v` | Any number of external writer attempts leave the sampled row unchanged while the first writer holds its lock; retry becomes possible after finish. A deferred-lock witness changes an expired row. | The single-writer rule is encoded in the machine. The theorem does not prove that every SQLite schedule follows it. |

The corresponding controlled SQLite checks are in
`id_store/test/challenge_clock_drift.ml` and
`id_store/test/challenge_clock_lock_wait.ml`. They test selected executions;
they do not establish a general refinement from the adapter to these machines.

These are theorems about **the transition systems defined in these files**.
Their transitions implement their stated guards and lock rules by definition.
They do not prove that `Guard.decide`, `bearer_authenticate`, the challenge
adapter, callback implementations, SQLite or any consumer storage obey those
transitions.
The general refinement from OCaml to these machines remains open. In
particular, this package is not a certificate for the whole library.
