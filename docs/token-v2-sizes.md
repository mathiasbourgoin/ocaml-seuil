# Token v2 size and transport report

This report calculates bounds for the proposed [token](token-v2.md) and
[key set](key-set-v2.md). It inventories this repository at public main
`5a409fd` (2026-12-20). A reserved algorithm's size is a planning input,
not an implemented signature or a performance claim.

## Arithmetic

The unchanged v1 claim table has a maximum payload of 1,369 bytes. The v2
envelope adds a 16-byte signer ID and the signatures fixed by the trusted
signer. Its unpadded base64url body has `4 * floor(n / 3) + {0:0, 1:2,
2:3}[n mod 3]` characters; `v2.` adds three. The sizes of ML-DSA-65 and
SLH-DSA-SHA2-192s are from [FIPS 204 Table 2](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf)
and [FIPS 205 Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf).

| Signer components | Signature bytes | Envelope bytes at max claims | Token characters | Implemented now? |
|---|---:|---:|---:|---|
| Ed25519 | 64 | `16 + 1369 + 64 = 1449` | 1,935 | no v2 implementation yet; provider available |
| Ed25519 + distinct Ed25519 | 128 | `16 + 1369 + 128 = 1513` | 2,021 | no v2 implementation yet; both primitives available |
| Ed25519 + ML-DSA-65 | 3,373 | `16 + 1369 + 64 + 3309 = 4758` | 6,347 | ML-DSA ID reserved and refused |
| two SLH-DSA-SHA2-192s | 32,448 | `16 + 1369 + 2 * 16224 = 33833` | 45,114 | IDs reserved and refused; defines format ceiling |

A key-set file with the maximum 255-byte issuer has a fixed 294-byte
prefix and scalar-field part: `16 prefix + (1+2+255) iss + 2*(1+1+8)
= 294`. A signer record is `16 sid + 1 count + sum(1 algorithm + public
key bytes) + 1 status`. Add one key-list tag, its canonical length and
one to eight records:

| Signer components | Record bytes | One-signer file bytes | Eight-signer file bytes |
|---|---:|---:|---:|
| Ed25519 | 51 | `294 + 1 + 1 + 51 = 347` | `294 + 1 + 2 + 8*51 = 705` |
| Ed25519 + Ed25519 | 84 | 380 | 969 |
| Ed25519 + ML-DSA-65 | 2,004 | 2,301 | 16,329 |
| ML-DSA-65 + ML-DSA-65 | 3,924 | 4,221 | `294 + 1 + 3 + 8*3924 = 31690` |

These key-set bounds include algorithms that are currently refused. Eight
single ML-DSA-65 records use `8 * (16+1+1+1952+1) = 15768` bytes in the
key-list value, within v1 TLV's 16,383-byte two-octet limit. Eight
*two-component* ML-DSA-65 records use 31,392 bytes and need the proposed
three-octet key-list length. No compression, truncation or missing signature
is part of this design.

| Key-set profile | One signer vs v1 file cap (689 bytes) | Eight signers vs v1 file cap | Eight signers vs proposed v2 cap (31,690 bytes) |
|---|---|---|---|
| Ed25519 | 347 fits | 705 exceeds | fits |
| Ed25519 + Ed25519 | 380 fits | 969 exceeds | fits |
| Ed25519 + ML-DSA-65 | 2,301 exceeds | 16,329 exceeds | fits, algorithm refused today |
| ML-DSA-65 + ML-DSA-65 | 4,221 exceeds | 31,690 exceeds | equals ceiling, algorithm refused today |

The v1 reader takes at most 690 bytes to detect an oversize file and the
v1 loader accepts at most 689. The proposed v2 loader needs its own
31,690-byte accepted bound and a 31,691-byte overflow probe. Raw key and
host-profile limits below apply to different provisioning formats, so they
do not bound a v2 key-set file.

## Repository path and limits (inventory)

| Path | Source evidence and bound | Consequence |
|---|---|---|
| Issuance | `id_store/runner_issuance.ml:72-77` signs v1 in memory; `:153-175` verifies its result, writes credential and audit rows and returns token text. `id_store/browser_routes.ml:856-884` returns it as JSON from `/runner/issue`. | This repository **does issue** tokens; stage 4 needs a configured v2 issuer. The browser response body carries the token; the token is not installed as a cookie by this route. |
| Local verification | `id_client/token_v1.ml` verifies; `id_client/key_set_v1.ml:257-261` verifies under a loaded set; `id_client/reloader.ml:90-96` may reload once on unknown kid. `id_store/runner_activation_ledger.ml:77-89,96-117,199-209` calls `Token.verify` and checks issuer plus live database state. `id_store/runner_issuance.ml:158-160` self-verifies. `id_http/runner_online_id.ml:41-43,70-74` calls the ledger directly. `id_http/activation_service.ml` is a separate raw-key entry exposed by `runner_authority.ml`. | V2 must retain issuer, audience, expiry and live-state checks at every caller. `Reloader` does not replace the ledger's live check. The separate authority entry stays v1-only until an explicit v2 variant is designed. |
| Online carriage | `id_http/runner_online_wire.ml:50-66` puts token text in JSON, checks `Token_v1.max_token_chars` (1,935) and caps the **entire** body at 4,096 bytes (`:32-33`). `id_http/runner_online_service.ml:1-46` also caps request and response body at 4,096 bytes, reads at most 4,096 header bytes and requires a fixed request line; `id_http/runner_online_client.ml:43-55` sends it. `id_http/runner_online_id.ml:138` and `id_http/runner_online_client.ml:29` each use a 4,097-byte bounded reader. `id_http/runner_online_authority.ml` holds the token in memory. | Ed25519 dual can fit after an explicit v2 wire change; Ed25519 + ML-DSA-65 cannot fit the current body cap even alone (6,347 token characters). The 4,096-byte header bound is separate: this token is in the body, not an Authorization header. |
| Loopback HTTP | `id_http/browser_http.ml:73-85` caps request body at 16,384 bytes; `:149-153` sets a 32,768-byte parser buffer, 65,536-byte framing drain and 32 requests/connection; `:188-202` checks Content-Length. The response writer at `:155-173` has no token-specific body cap. `id_store/browser_routes.ml:889-894` also caps body at 16,384 bytes and header count at 32. `id_http/bootstrap_http.ml:98-120` has a 16,384-byte request body limit on its private socket. A test-fixtures consumer at `id_store/content_device_test_fixture/membership_online_fixture.ml:846-869` reads the issue response with a 32,768-byte bound. | The issued token is a **response** from `/runner/issue`, so these request-body caps do not prove a response or intermediary will accept it. The test-fixtures reader can fit 6,347 token characters within its total response bound, but not the 45,114-character format ceiling; it does not establish a production client or proxy bound. No in-repository cookie carrying this access token was found. |
| Storage and logs | `id_store/runner_issuance.ml:162-174` stores hashed `jti`/`sid`, timestamps, scopes and fixed audit event, not token text; `id_store/schema.ml:255-270` makes the hashes 32-byte BLOBs. `id_http/seuil_id_loopback.ml:1-3,40-46` emits fixed event categories. No token-text database column, token log, or log truncation rule was found on these paths. | There is no database column-size obstacle to larger *token text* here; this does not establish a bound for consumers or reverse proxies. Token text is held in an in-memory verification context (`id_store/runner_activation_ledger.ml:10-16`). |
| Key-set file | `id_client/key_set_v1.ml:48-64` opens a root-trusted path and reads at most 690 bytes; `:212-246` validates the 689-byte v1 ceiling and persists generation plus raw SHA-256 digest per issuer; `id_client/reloader.ml:40-64` rereads its configured path and atomically replaces in-memory set and state. No production writer of the v1 key-set file was found in the repository; `test/key_set_smoke.ml:13-40` and `conformance/generate_token_v1_vectors.py:92-94` construct fixtures. | V2 needs a larger bounded reader and a persisted **format marker**. The `persisted_entries`/`restore_persisted` API (`id_client/key_set_v1.ml:152-174`) exposes `(issuer,generation,digest)` triples but defines no on-disk serializer here. |
| Other installed key material | `id_operator/online_operator.ml:174-185` loads up to 16 raw 32-byte public keys from profile paths under a 512 KiB aggregate read budget (`:116-124`); `id_store/runner_host_profile.ml:65,123-155` caps its profile at 8,192 bytes and its Ed25519 seed file at 32 bytes. Neither reads a v1 key-set file. | These provisioning formats also need deliberate changes before a larger-key issuer can run. Raising the v2 key-set bound alone does not migrate them. |
| CLI | `id_http/seuil_id_loopback.ml` starts the loopback issuer; `id_operator/seuil_online_id.ml` starts the online service. No CLI path that emits or accepts the runner access-token text was found. `id_store/cli_output.ml:30-31` has a generic secret-output helper used by other administrative commands, not by runner issuance. | No CLI token-size bound was found; do not infer one from generic secret output. |

The local `runner_online_wire` JSON encoder has other bounded fields:
registration and runner names up to 128 characters each, two 43-character
base64url digests, operation and budget fields. A calculation with both
names filled with 128 double quotes (requiring JSON escaping) gives 2,752
bytes for a 2,021-character dual-Ed token and 7,078 bytes for a
6,347-character Ed+ML-DSA token. This is a conservative modeled JSON size,
not a network test. The second exceeds the 4,096-byte body limit. An
explicitly versioned, bounded online wire change is a possible remedy;
compression or dropping a signature is not.

| Token profile | Characters | Current online token field (1,935 chars) | Current online JSON body (4,096 bytes) | Loopback request body (16,384 bytes) | Loopback issue response |
|---|---:|---|---|---|---|
| Ed25519 | 1,935 | length fits; v1 verifier rejects v2 | modeled body 2,666 bytes fits | not this token's issue path | writer has no token-specific cap |
| Ed25519 + Ed25519 | 2,021 | exceeds | modeled body 2,752 bytes fits | not this token's issue path | writer has no token-specific cap |
| Ed25519 + ML-DSA-65 | 6,347 | exceeds | modeled body 7,078 bytes exceeds | not this token's issue path | writer has no token-specific cap |

The online bounded readers accept at most the same 4,096-byte body; the
4,097th byte is used to detect overflow. A token in this route is in the
body, so the 4,096-byte header and fixed request-line bounds do not constrain
its token text directly. None of these repository bounds establishes what an
external proxy or browser will accept.

## Implementation stages

Stage 1 is these three documents; stage 2 is the
Ed25519-only key-set loader and token verifier, durable state, vectors and
online verifier integration; stage 3 is strict policy with type-level
two-signature evidence; stage 4 is opt-in issuance; stage 5 is security and
release documentation. Each implementation stage has its own pull request.

For stage 2, the opt-in v2 production profile must load the trusted signer
file and durable format/generation state, pass that set to the online ledger,
and use a version-2 request wire whose token-text bound admits 2,021
characters; the version-1 request remains v1-only.
The 4,096-byte total body bound still fits the modeled 2,752-byte dual-Ed
request. A test must drive that token through the online entry point and
the ledger's live-state checks. The existing raw-key v1 profile remains
v1-only. Stage 4 adds v2 issuance with private signing keys matched to the
same signer file. A later algorithm provider needs a separate wire version
or bound change to carry the 7,078-byte modeled Ed25519 + ML-DSA-65 request;
this specification does not raise the current body limit.

## Verification cost

A temporary measurement job on the repository's GitHub Actions
`ubuntu-26.04` runner used two distinct fixed Ed25519 fixture keys, a
1,400-byte signing input (`15 domain + 16 sid + 1369 payload`),
`Mirage_crypto_ec.Ed25519` 2.4.1 and OCaml 5.3.0. The source was compiled
natively with `ocamlopt`; each case ran 100,000 verifications. The
[CI job log](https://github.com/mathiasbourgoin/ocaml-seuil/actions/runs/50594618670/job/156115777059)
from measurement commit `7ca823d` records the following elapsed times on
2026-12-20. The temporary job and source are absent from the final PR diff;
an equivalent self-contained benchmark is preserved here because CI logs expire:

| Case | Elapsed | Mean per token | Scope |
|---|---:|---:|---|
| one Ed25519 signature | 3.371 s | 33.7 µs | signature primitive only |
| two distinct Ed25519 signatures, both always attempted | 6.826 s | 68.3 µs | signature primitives only |

```ocaml
module E = Mirage_crypto_ec.Ed25519
let key seed =
  match E.priv_of_octets (String.make 32 seed) with
  | Ok k -> k | Error _ -> failwith "fixture key"
let () =
  let msg = "suite-token-v2\000" ^ String.make 16 's' ^ String.make 1369 'p' in
  let k1 = key '\001' and k2 = key '\002' in
  let p1 = E.pub_of_priv k1 and p2 = E.pub_of_priv k2 in
  let s1 = E.sign ~key:k1 msg and s2 = E.sign ~key:k2 msg in
  let count = 100000 in
  let bench label verify =
    let start = Unix.gettimeofday () in
    for _ = 1 to count do
      if not (Sys.opaque_identity (verify ())) then failwith "verify"
    done;
    let elapsed = Unix.gettimeofday () -. start in
    Printf.printf "%s count=%d elapsed=%.6f s mean=%.3f us\n%!"
      label count elapsed (elapsed *. 1e6 /. float count)
  in
  bench "one" (fun () -> E.verify ~key:p1 s1 ~msg);
  bench "two" (fun () ->
    let a = E.verify ~key:p1 s1 ~msg in
    let b = E.verify ~key:p2 s2 ~msg in
    a && b)
```

The job installed `ocamlfind`, `mirage-crypto-ec`, `mirage-crypto-rng` and
`digestif`, then compiled with
`ocamlfind ocamlopt -linkpkg -package unix,digestif.c,mirage-crypto-rng.unix,mirage-crypto-ec`.

These figures omit base64url, `sid` lookup, payload parsing, live-state checks
and HTTP. They are a measurement of the existing Ed25519 primitive, not of a
shipped v2 verifier.

Published figures are only context, not measurements of Seuil: the
[Post-Quantum Cryptography Alliance's mldsa-native benchmark](https://pqca.org/blog/2026/lfx-mentorship-contributing-to-the-first-release-of-mldsa-native/)
reports 101,816 cycles for ML-DSA-65 verification on an Intel Xeon 8488C;
[Alin Tomescu's RustCrypto table](https://alinush.github.io/post-quantum-signatures)
reports 232.93 µs for SLH-DSA-SHA2-192s verification, without a stated CPU.
Neither algorithm is implemented or benchmarked in Seuil.

## Transport conclusion

No v2 token is accepted end-to-end by the current online observation path:
it calls the v1 verifier. A single-Ed25519 v2 token can fit its text and JSON
bounds once that path is versioned; a dual-Ed25519 token fits the JSON body
but requires a higher token-text bound. The anticipated Ed25519 + ML-DSA-65
token exceeds both the current text bound and 4,096-byte JSON body cap. A
versioned, bounded online wire change is a viable remedy. Neither the
loopback issue response nor an external intermediary has a demonstrated
6,347-character acceptance bound today.
