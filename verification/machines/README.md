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

These are theorems about **the transition systems defined in these files**.
Their `Decide` and `Authenticate` transitions implement their stated Boolean
guards by definition. They do not prove that `Guard.decide`, `bearer_authenticate`,
the callback implementations, or any consumer storage obey those transitions.
The general refinement from OCaml to these machines remains open. In
particular, this package is not a certificate for the whole library.
