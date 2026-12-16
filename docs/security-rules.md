# Security rules

These rules govern the `seuil` library. Its test and mutation suites check the
library's implementation and public interface against them. Source comments
that cite "Law #N" refer to the numbered rule N below.
The optional loopback service's shared pre-login quota and deployment boundary
are described in [SECURITY.md](../SECURITY.md).

1. The core library opens no network listener and supplies no database schema.
   Applications implement its storage signatures.
2. Cryptographic operations use established libraries. The library does not
   implement cryptographic primitives itself.
3. `Guard.authorized` is abstract. Only `Guard.decide` constructs it through the
   public interface.
4. Authorization fails closed when a resource, credential, eligibility record,
   role or required storage result is missing or invalid.
5. Authorization returns typed results and catches exceptions from application
   callbacks at the decision boundary.
6. Plaintext secrets are neither persisted nor logged nor passed as process
   arguments by the library; storage signatures accept digests instead.
7. A security claim needs a compiling mutation that the tests kill. A mutation
   that does not compile supplies no evidence.
8. A documented guarantee needs an executable check. An unproven guarantee is
   identified explicitly, not counted as coverage.

The mutation runner's per-change tier reports `no-path-to-authorized` as
outstanding. The library does not yet provide a single API that couples
credential authentication to `Guard.decide` for every application. Until that
API and its proof exist, callers must compose and test that boundary.
