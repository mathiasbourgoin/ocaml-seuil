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
| `seuil-id` | repository root | SQLite store, loopback browser service, online mutual-TLS service and operator commands |
| `seuil-conformance` | repository root | Storage adapter test helpers |
| `seuil-id-test-fixtures` | repository root | Test-only recipient and membership fixtures |
| `seuil-channel-crypto` | `channel_crypto/` | Optional OpenSSL 3.2+ provider |

The local browser service is a loopback profile. Deployment, TLS termination, key
custody, backups and consumer authorization policy belong to its operator.
Ordinary login starts and assertion begins now issue sealed tokens without a
database write; a verified completion consumes a unique digest with the
counter and session transaction. Enrolment and onboarding page views now use
sealed contexts; registration writes require a valid grant or invitation.
Passkey addition is bounded per authenticated session, and browser runner
issuance is limited to 60 credentials per session in a rolling minute. The
former shared anonymous-context quota and table are removed in schema version 19. Request
processing cost is still unbounded by the store, so an ingress admission
policy remains necessary, and exposure beyond the isolated loopback
profile is unsupported. See the
[security policy](SECURITY.md) and
[loopback guide](id_http/README.md).
The channel provider supplies cryptographic operations and does not establish
an end-to-end protocol on its own.

For vulnerability reports, use the [security policy](SECURITY.md) and its
private reporting channel.

## Pin from a clone

The packages are distributed from this Git repository; they are not published
to the central opam repository. With OCaml 5.3 and opam installed:

```sh
git clone https://github.com/mathiasbourgoin/ocaml-seuil.git
cd ocaml-seuil
opam switch create . ocaml-base-compiler.5.3.0 --no-install
opam pin add seuil .
opam pin add seuil-conformance .
opam pin add seuil-id .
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

To keep a reproducible release instead of following `main`, pin the tag:

```sh
opam pin add seuil.0.2.0 git+https://github.com/mathiasbourgoin/ocaml-seuil.git#v0.2.0
opam pin add seuil-id.0.2.0 git+https://github.com/mathiasbourgoin/ocaml-seuil.git#v0.2.0
```

The opam files live in this Git repository; the packages are not published to
the central opam repository. [Changes between releases](CHANGELOG.md) are
listed here.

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
SQLite storage conformance, schema migration, single-use state, token vectors,
basic key-set loading and the loopback HTTP boundary. The HTTP tests launch the
default, enrolment, onboarding, passkey-add and replacement-socket profiles on
synthetic databases; the runner profile is checked for refusal with missing
custody files. Deployment still requires integration testing with the intended
browser, authenticator and HTTPS ingress.

The [verification packages](verification/) include finite Quint models for
grant, rollback, [challenge expiry](verification/challenge/README.md) and
[Guard role decisions and description traces](verification/guard/README.md), plus
[Rocq machines](verification/machines/README.md) and
[role-order theorems](verification/roles/README.md). Their documented assumptions
and checked properties are local to those boundaries; they do not certify
the whole library.

The [cryptographic inventory and post-quantum threat model](docs/cryptography-inventory.md)
records the current algorithm boundaries and the limits of any future claim.

The source is available under the [MIT license](LICENSE). The core security
contract is recorded in [security rules](docs/security-rules.md). For every
installed executable, its arguments, profile format and exit behaviour, see
the [command-line reference](docs/cli.md).
