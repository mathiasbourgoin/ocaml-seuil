# Changelog

## 0.2.0 — 2026-12-19

- Browser login, enrolment and onboarding now issue sealed contexts without an
  anonymous durable write. Several challenges may coexist for one context,
  but only one can complete; pending tokens cease to work after service restart
  or on another independently started instance.
- Replace the shared anonymous pre-login quota with bounded in-memory
  observations of invalid assertions, per-invitation onboarding bounds, per-session
  passkey-add bounds and a rolling per-session browser runner issuance bound.
  Schema version 19 removes `prelogin_contexts`; operators
  must run the versioned migration before starting the updated service.
- Check the finite browser-authority model and replay generated anonymous
  flood and signature-replay paths against the SQLite adapter in CI. This
  does not bound anonymous request-processing cost.
- Permit a valid signed assertion after repeated invalid signatures for the
  same known credential; bounded failure observations no longer lock it out.
  Signature-verification cost per request remains unbounded by this store.
- Authenticate sealed login tokens before requesting the SQLite writer lock.
  Forged, expired and mismatched tokens, and consumed browser contexts, are
  refused before that lock. A validly sealed context with an unknown credential
  or bad signature, and a replayed context-free challenge, can still reach it.
  Recheck mutable state inside the completion transaction.
- On Linux, hold exclusive advisory custody of the SQLite file for each live
  login instance; a second current-version instance refuses startup. Stop
  older binaries without this custody before upgrading. Other platforms
  refuse login startup at this boundary. After creating a new keyring, startup
  clears prior-instance digests in batches and refuses a key-ID collision.
  A completed login purges expired digests in its existing write transaction,
  keeps live digests, and refuses a digest at its exclusive expiry.
- Check a bounded Quint model for known-credential invalid assertions and
  forged browser-context finish attempts, then replay two witnesses against SQLite in
  CI. This is a finite model and trace check, not a general security proof.
- Read each subject and resource description once before Guard policy lookups
  and reuse those results in the decision and enrolment grant prechecks. These
  accessor calls are now eager; issuance precheck exceptions deny. The reads
  are sequential and do not freeze mutable identifier or role values or the
  caller's policy callbacks.
- Require a typed grant insertion result and a confirmed top-level commit before
  returning an enrolment grant secret. This changes the
  `ENROLMENT_GRANT_STORAGE` signature for consumers.
- Bind each SQLite connection to its opening domain and systhread, reject
  reentrant SQL callbacks, and keep internal rollback independent of the SQL
  observer. `Connection.observe` now returns a typed result.
- Extend the grant conformance kit and executable SQLite fault witnesses; add
  finite Quint models with a separate CI check.
- Sample challenge expiry after acquiring SQLite's write lock; keep the
  connection guarded through the update and check the boundary with SQLite
  races, compiling mutations and finite Quint models.
- Replay generated Quint challenge paths against the actual SQLite adapter
  through an optional, pinned `ocaml-quint-connect` CI job.
- Check three abstract Rocq machines for challenge statement guards and writer
  locks, including counterexample witnesses for weaker rules.
- Compare 6,656 Guard decisions with an independent finite oracle and check a
  38,016-state Quint role-decision model in CI.
- Kernel-check generic Rocq role-order theorems and a natural-rank instance.
  The generic results require four explicit comparator laws and do not prove
  that any consumer's callbacks satisfy them.

## 0.1.0 — 2026-12-14

- Initial public release of the Seuil library and separately pinned packages.
- MIT licensing, public build and test workflow, and private vulnerability
  reporting.
- Legacy `ssh-dss` keys refused before SSH signature verification.
