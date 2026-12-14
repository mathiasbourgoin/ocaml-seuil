<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/seuil-logo-on-dark.png">
  <img src="assets/brand/seuil-logo-on-light.png" alt="Seuil logo" width="360">
</picture>

# Seuil

Seuil is an OCaml identity and authorization library. Its core package has no
HTTP listener and does not choose a database engine: applications implement its
storage signatures. The repository also contains separately pinned packages
for a local identity store and loopback service, storage conformance helpers,
and an optional OpenSSL based channel cryptography provider.

## Packages

| Package | Source | Purpose |
| --- | --- | --- |
| `seuil` | repository root | Authentication and authorization library |
| `seuil-id` | repository root | Local SQLite store and loopback service |
| `seuil-conformance` | repository root | Storage adapter test helpers |
| `seuil-id-test-fixtures` | repository root | Test-only recipient and membership fixtures |
| `seuil-channel-crypto` | `channel_crypto/` | Optional OpenSSL 3.2+ provider |

The local service is a loopback profile. Deployment, TLS termination, key
custody, backups and consumer authorization policy belong to its operator.
The channel provider supplies cryptographic operations and does not establish
an end-to-end protocol on its own.

## Pin from a clone

The packages are distributed from this Git repository; they are not published
to the central opam repository. With OCaml 5.3 and opam installed:

```sh
git clone https://github.com/mathiasbourgoin/ocaml-seuil.git
cd ocaml-seuil
opam switch create . ocaml-base-compiler.5.3.0 --no-install
opam pin add seuil .
opam pin add seuil-id .
# Optional, for storage adapter tests:
opam pin add seuil-conformance .
# Optional, for downstream test fixtures:
opam pin add seuil-id-test-fixtures .
# Optional, for the OpenSSL provider:
opam pin add seuil-channel-crypto ./channel_crypto
```

The switch lives in this checkout's `_opam` directory. Add `--with-test` to
`opam pin add` when installing a package's test dependencies. The optional
channel provider needs the OpenSSL development headers.

Contributors can place linked worktrees under `.seuil-worktrees/<branch>/`.
Those worktrees share the root `_opam`; they must not contain a second switch.
The switch guard checks the layout and the resolved OCaml toolchain in CI.

For a switch that already exists, a Git pin can fetch the package directly:

```sh
opam pin add seuil git+https://github.com/mathiasbourgoin/ocaml-seuil.git
opam pin add seuil-channel-crypto \
  git+https://github.com/mathiasbourgoin/ocaml-seuil.git \
  --subpath=channel_crypto
```

## Build and test

```sh
opam exec -- dune build @install
opam exec -- dune runtest
opam exec -- dune build @compile-fail mutation/check_mutation.exe
opam exec -- ./_build/default/mutation/check_mutation.exe --self-check
opam exec -- ./_build/default/mutation/check_mutation.exe --tier per-change --project .
cd channel_crypto
opam exec -- dune build --root . --profile release @install
opam exec -- dune runtest --root . --profile test
```

The root and `channel_crypto/` are separate Dune projects. CI builds and tests
both on GitHub hosted runners. The tests cover the core authorization library,
storage conformance, schema migration, token vectors and basic key-set loading.
The loopback HTTP service needs
separate integration testing before deployment.

The source is available under the [MIT license](LICENSE). The core security
contract is recorded in [security rules](docs/security-rules.md). For every
installed executable, its arguments, profile format and exit behaviour, see
the [command-line reference](docs/cli.md).
