# Changelog

## Unreleased

- Require a typed grant insertion result and a confirmed top-level commit before
  returning an enrolment grant secret. This changes the
  `ENROLMENT_GRANT_STORAGE` signature for consumers.
- Bind each SQLite connection to its opening domain and systhread, reject
  reentrant SQL callbacks, and keep internal rollback independent of the SQL
  observer. `Connection.observe` now returns a typed result.
- Extend the grant conformance kit and executable SQLite fault witnesses; add
  finite Quint models with a separate CI check.

## 0.1.0 — 2026-12-14

- Initial public release of the Seuil library and separately pinned packages.
- MIT licensing, public build and test workflow, and private vulnerability
  reporting.
- Legacy `ssh-dss` keys refused before SSH signature verification.
