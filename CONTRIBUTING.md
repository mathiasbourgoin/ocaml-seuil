# Contributing

Use OCaml 5.3 and the repository-root opam switch described in the
[README](README.md). Keep linked worktrees free of their own `_opam` switch.

Before opening a pull request, run:

```sh
opam exec -- dune build @install
opam exec -- dune runtest
opam exec -- dune build @compile-fail mutation/check_mutation.exe
```

CI also builds and tests the separately pinned `channel_crypto/` project.
Changes to a security guarantee need a compiling mutation or another
executable proof, as described in [security rules](docs/security-rules.md).
Public documentation and examples must stand on their own and contain no
secrets.

For a suspected vulnerability, follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.
