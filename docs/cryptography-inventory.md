# Cryptographic inventory and post-quantum threat model

Status: initial inventory for [issue #29](https://github.com/mathiasbourgoin/ocaml-seuil/issues/29), checked against `v0.2.0`. It is a planning document, not a security certification or a claim that Seuil is post-quantum. The exact profile and parameter levels are still undecided.

## Boundary and audience

Seuil is an identity and authorization library. `seuil-id` adds a local store and loopback service; `seuil-channel-crypto` is an optional cryptographic provider, not an end-to-end protocol. An application controls its transport, browser, authenticator, secret storage, key custody, and deployment. None of those becomes post-quantum because Seuil supports a new algorithm.

The first proposed profile is for **software-controlled machine and service identities**. A human passkey is bound to an origin, requires user verification, and may keep its private key in hardware. A general software key has none of those properties by default. A future post-quantum WebAuthn path belongs in the inventory when a standard and real authenticators are available; an [ML-DSA WebAuthn proposal](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/) is currently an individual Internet-Draft.

The attacker may passively record encrypted traffic today and attempt to decrypt it with a future quantum computer. This is a present risk for data that must remain confidential over that horizon. A future active attacker may also forge classical public-key signatures, including those from a persistent machine identity. A short-lived token does not retroactively grant access after its expiry, but its persistent issuer key must be migrated before such an attacker can forge new tokens. Current phishing, malicious software, stolen software keys, poor key custody, replay, and downgrade remain in scope; post-quantum algorithms alone do not address them.

## Shipped paths

“Excluded” means that a proposed strict post-quantum profile must reject the path. “Conditional” means its algorithm or protocol needs a target-level assessment and tests. “External” means Seuil cannot make the claim for it. No strict profile exists yet.

| Package and source | Function and present mechanism | Proposed profile status | Reason or remaining decision |
| --- | --- | --- | --- |
| `seuil`, `lib/seuil.ml` | Password verification with `kdf` PBKDF2-HMAC-SHA256 | Excluded from the first machine profile | Human-chosen secret entropy and online/offline guessing need their own threat model. The hash alone does not qualify password authentication. |
| `seuil`, `lib/seuil.ml` | SSH signature verification through `ssh-keygen` over allowed classical key types | Excluded | Accepted key types and the external verifier are classical; a strict profile cannot silently fall back to them. |
| `seuil`, `lib/seuil.ml` | WebAuthn enrolment and assertion verification using ES256/P-256 | Excluded | Current browser authenticator and credential format are classical. Preserve this path for current human users outside the proposed profile. |
| `seuil`, `lib/seuil.ml` | SHA-256 digests of tokens, challenge data and other non-secret identifiers | Conditional | These are not public-key establishment or signatures. Assess their output length, use, and target security level individually. |
| `seuil-id`, `id_client/` and `id_store/runner_issuance.ml` | Token v1 signed with Ed25519, locally verified against a trusted key set; maximum lifetime 300 seconds | Excluded | A new, explicitly selected verification profile and larger token/key-set format are required. Token v1 fixes the algorithm in trusted verifier configuration, so there is no token-supplied algorithm switch to remove. |
| `seuil-id`, `id_store/` | HMAC-SHA256 sealed browser contexts, SHA-256 commitments, digests and replay records | Conditional | Symmetric primitives need a target-level review; the surrounding browser login still depends on classical WebAuthn. |
| `seuil-id`, `id_http/`, `id_checkpoint/`, `id_operator/`, `content_device/` | X.509/TLS client configuration and SHA-256 pins, commitments and checkpoints | Conditional or external | Pins and hashes do not establish the negotiated TLS key exchange. Transport configuration and remote peer behavior require separate evidence. |
| `seuil-channel-crypto`, `channel_crypto/openssl_engine.c` | OpenSSL HPKE Auth with P-256, HKDF-SHA256 and AES-128-GCM | Excluded for post-quantum confidentiality | P-256 key establishment is vulnerable to a future quantum attacker. This provider does not establish a complete end-to-end channel; changing its KEM alone would not preserve the Auth protocol's authentication property. |
| `seuil-conformance` and test fixtures | Tests and adapter helpers | Outside a runtime claim | Tests can supply evidence about a named path, not secure a consumer deployment. |
| Consumer browser, authenticator, TLS termination, WebRTC/DTLS when used, and key custody | Chosen by the application and its environment | External | Record negotiated algorithms and key management in the consumer's own inventory. Do not attribute their protection to Seuil. |

## Decisions needed before a strict profile

1. **Target and time horizon.** State the confidentiality retention period and the desired post-quantum security level. Compare ML-DSA-44 and ML-DSA-65 for routine machine signatures, and SLH-DSA-SHA2-128s with larger variants for a separately designed recovery protocol. Assess AES-256 and hash output sizes against the target level; do not infer a choice from a scheme name.
2. **Hybrid transition.** Specify how a classical and a post-quantum signature are bound to the same statement and how both are required. Select the classical parameter set using current guidance. The [ANSSI recommends hybrid post-quantum constructions](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/); its hash-based signature exception does not make an unreviewed recovery protocol safe.
3. **Provider and custody.** Use maintained, established implementations outside the core library. Review license, versions, supported platforms, randomness, key validation, serialization, side channels, and native-boundary tests before use. Key rotation and revocation must be specified along with the cryptography.
4. **Confidentiality path.** If the optional provider protects data with long retention, specify an authenticated hybrid key-establishment protocol, its transcript binding, downgrade handling, and symmetric suite. Prioritize this based on actual use rather than on the order of signature work. External transports require their own investigation.
5. **Claim.** Only a mechanically enforced, end-to-end software-identity path could be described as a post-quantum profile. That wording must name the included packages and excluded paths; it must not imply that current passkeys or arbitrary applications are post-quantum.

The [NIST standards](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved/) define ML-KEM, ML-DSA and SLH-DSA. Their publication is evidence for algorithm selection, not evidence that a Seuil integration or deployment is secure.

## Change detector

`python3 scripts/check_crypto_inventory.py --check` compares direct cryptographic API references in shipped OCaml/C source with [the committed source index](cryptography-source-index.txt). Run `--write` after reviewing any change. CI runs `--check` on pull requests. The check exercises a new source file and a changed call in a fixture, so a source-index mismatch cannot silently pass. The index is a change detector: it does not parse OCaml or C, identify indirect cryptography, prove a protocol property, or recognize every future library name. Reviewers must update this semantic inventory whenever a new path or dependency is introduced, even if a lexical marker did not change.
