#!/usr/bin/env python3
"""Token v1 conformance vectors.

An encoder and signer independent of the OCaml code, written from the text
of docs/token-v1.md: its constants, wire format, claim table, canonical
encoding rules and denial table. Signatures come from the pinned
`cryptography` package (conformance/requirements.txt), never from the
library under test.

Run it with no argument to rewrite the committed files beside it, or with
`--out DIR` to write them into DIR. Every key, jti and sid is derived from
the fixed seeds below and Ed25519 signing is deterministic, so two runs
write the same bytes.

Exit status: 0 on success; 3 when the importable `cryptography` is not the
pinned version; 2 for a command-line usage error (argparse); 1 for every
other failure, among them requirements.txt not pinning `cryptography`
exactly once and the importable package's Ed25519 disagreeing with RFC 8032.
In those two cases and on exit 3, nothing is written.
"""

import argparse
import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def pinned_version():
    with open(os.path.join(HERE, "requirements.txt"), encoding="ascii") as f:
        pins = [
            line.strip()[len("cryptography==") :]
            for line in f
            if line.strip().startswith("cryptography==")
        ]
    if len(pins) != 1:
        sys.exit("requirements.txt must pin cryptography exactly once")
    return pins[0]


def load_cryptography():
    pin = pinned_version()
    try:
        import cryptography
    except ImportError:
        print(f"cryptography=={pin} is required: pip install -r requirements.txt", file=sys.stderr)
        sys.exit(3)
    if cryptography.__version__ != pin:
        print(
            f"cryptography {cryptography.__version__} is importable, the pin is {pin}",
            file=sys.stderr,
        )
        sys.exit(3)
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization

    return ed25519, serialization


# ---------------------------------------------------------------------------
# docs/token-v1.md, "Constants"
# ---------------------------------------------------------------------------

DOMAIN_PREFIX = b"suite-token-v1\x00"
KID_DOMAIN_PREFIX = b"suite-kid-v1\x00"
TEXT_PREFIX = "v1."
KID_BYTES = 16
SIGNATURE_BYTES = 64
MAX_LIFETIME_SECONDS = 300
CLOCK_SKEW_SECONDS = 30
MAX_TIME = 253402300799
MAX_TOKEN_CHARS = 1935

# docs/token-v1.md, "Claims": tag and name, in table order.
CLAIMS = [
    (0x01, "iss"),
    (0x02, "sub"),
    (0x03, "aud"),
    (0x04, "exp"),
    (0x05, "iat"),
    (0x06, "nbf"),
    (0x07, "jti"),
    (0x08, "scope"),
    (0x09, "client_id"),
    (0x0A, "auth_time"),
    (0x0B, "sid"),
]
TAG = dict((name, tag) for tag, name in CLAIMS)

# docs/key-set-v1.md, "Constants": a prefix of another format, signed over
# by one of the wrong-prefix vectors.
KEY_SET_PREFIX = b"suite-keyset-v1\x00"

# ---------------------------------------------------------------------------
# Fixed seeds
# ---------------------------------------------------------------------------

# RFC 8032 section 7.1: TEST 1, 2, 3 and SHA(abc), as published. main()
# checks the pinned package against every one before any token is signed.
RFC8032 = [
    (
        "rfc8032-test-1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "rfc8032-test-2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "rfc8032-test-3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "rfc8032-test-sha-abc",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
]


def seeded(label, n):
    """The first n bytes of SHA-256 of a fixed seed string."""
    return hashlib.sha256(("token-v1 vectors " + label).encode("ascii")).digest()[:n]


ISSUER = "https://id.example"
OTHER_ISSUER = "https://other.example"
AUDIENCE = "echo"
IAT = 1_800_000_000
NOW = IAT + 10
JTI = seeded("jti", 16)
SID = seeded("sid", 16)
UNKNOWN_KID = seeded("unknown kid", KID_BYTES)

# ---------------------------------------------------------------------------
# Encoding, from docs/token-v1.md "Wire format"
# ---------------------------------------------------------------------------


def length_bytes(n):
    """Unsigned LEB128, one byte below 128, two from 128 to 16383."""
    if n < 0x80:
        return bytes([n])
    assert n < 0x4000
    return bytes([(n & 0x7F) | 0x80, n >> 7])


def element(tag, value, length=None):
    return bytes([tag]) + (length_bytes(len(value)) if length is None else length) + value


def encode(claims):
    return b"".join(element(TAG[name], value) for name, value in claims)


def be64(n):
    return n.to_bytes(8, "big")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def base_claims(
    iss=ISSUER,
    sub=b"user-1",
    aud=AUDIENCE,
    iat=IAT,
    exp=None,
    nbf=None,
    scope=b"read write",
    client_id=b"cli",
    auth_time=None,
):
    exp = iat + MAX_LIFETIME_SECONDS if exp is None else exp
    nbf = iat if nbf is None else nbf
    auth_time = iat - 10 if auth_time is None else auth_time
    return [
        ("iss", iss.encode("ascii") if isinstance(iss, str) else iss),
        ("sub", sub),
        ("aud", aud.encode("ascii") if isinstance(aud, str) else aud),
        ("exp", be64(exp)),
        ("iat", be64(iat)),
        ("nbf", be64(nbf)),
        ("jti", JTI),
        ("scope", scope),
        ("client_id", client_id),
        ("auth_time", be64(auth_time)),
        ("sid", SID),
    ]


def replace(claims, name, value):
    return [(n, value if n == name else v) for n, v in claims]


def drop(claims, name):
    return [(n, v) for n, v in claims if n != name]


class Key:
    def __init__(self, ed25519, serialization, secret_hex):
        self.private = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret_hex))
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        # docs/token-v1.md, "kid".
        self.kid = hashlib.sha256(KID_DOMAIN_PREFIX + self.public).digest()[:KID_BYTES]

    def entry(self, issuer=ISSUER):
        return f"{self.kid.hex()}:{self.public.hex()}:{issuer}"


def envelope(key, payload, kid=None, prefix=DOMAIN_PREFIX):
    """kid || payload || Ed25519(prefix || kid || payload)."""
    kid = key.kid if kid is None else kid
    return kid + payload + key.private.sign(prefix + kid + payload)


def text(env):
    return TEXT_PREFIX + b64url(env)


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------


def token_vectors(ed25519, serialization):
    key_a, key_b, key_c = (Key(ed25519, serialization, secret) for _, secret, _, _, _ in RFC8032[:3])
    vectors = []

    def add(name, outcome, token, now=NOW, audience=AUDIENCE, keys=None, claims=None):
        keys = [key_a.entry()] if keys is None else keys
        assert " " not in token and token, name
        claims_cell = (
            ",".join(f"{n}={v.hex()}" for n, v in claims) if outcome == "accepted" else "-"
        )
        vectors.append(f"{name} {outcome} {now} {audience} {','.join(keys)} {claims_cell} {token}")

    def signed(claims, key=key_a, **kw):
        return text(envelope(key, encode(claims), **kw))

    def raw(payload, key=key_a, **kw):
        return text(envelope(key, payload, **kw))

    base = base_claims()
    valid = signed(base)
    valid_env = envelope(key_a, encode(base))

    # Valid tokens, each with its exact claims.
    add("valid-key-a", "accepted", valid, claims=base)
    add(
        "valid-key-b",
        "accepted",
        signed(base, key=key_b),
        keys=[key_a.entry(), key_b.entry()],
        claims=base,
    )
    c = base_claims(exp=IAT + MAX_LIFETIME_SECONDS)
    add("valid-lifetime-300", "accepted", signed(c), claims=c)
    add("valid-iat-at-skew", "accepted", valid, now=IAT - CLOCK_SKEW_SECONDS, claims=base)
    c = base_claims(nbf=IAT + 5)
    add("valid-nbf-at-skew", "accepted", signed(c), now=IAT + 5 - CLOCK_SKEW_SECONDS, claims=c)
    add("valid-now-one-before-exp", "accepted", valid, now=IAT + MAX_LIFETIME_SECONDS - 1, claims=base)
    c = base_claims(auth_time=IAT)
    add("valid-auth-time-at-iat", "accepted", signed(c), claims=c)
    c = base_claims(scope=" ".join("s%03d" % i for i in range(30)).encode("ascii"))
    assert len(dict(c)["scope"]) >= 0x80
    add("valid-two-byte-length", "accepted", signed(c), claims=c)
    big = "x" * 255
    scope = " ".join("s%03d" % i for i in range(101)) + " s101xyz"
    c = base_claims(iss=big, aud=big, sub=b"x" * 128, scope=scope.encode("ascii"), client_id=b"x" * 128)
    largest = signed(c)
    assert len(scope) == 512 and len(largest) == MAX_TOKEN_CHARS
    add("valid-largest-token", "accepted", largest, audience=big, keys=[key_a.entry(big)], claims=c)

    # Step 1.
    add("clock-before-epoch", "Clock_out_of_range", valid, now=-1)
    add("clock-beyond-max-time", "Clock_out_of_range", valid, now=MAX_TIME + 1)

    # C1, step 2: oversized input.
    add("canonical-C1-oversized-by-one-char", "Token_too_large", largest + "A")
    add("canonical-C1-oversized-4096-chars", "Token_too_large", TEXT_PREFIX + "A" * (4096 - 3))

    # Step 3.
    add("unsupported-version-v2", "Unsupported_version", "v2." + valid[3:])
    add("unsupported-version-no-prefix", "Unsupported_version", valid[3:])

    # C2, step 4: noncanonical base64url.
    body = valid[3:]
    add("canonical-C2-padding", "Noncanonical_base64url", valid + "=")
    add("canonical-C2-standard-alphabet-plus", "Noncanonical_base64url", TEXT_PREFIX + "+" + body[1:])
    add("canonical-C2-standard-alphabet-slash", "Noncanonical_base64url", TEXT_PREFIX + "/" + body[1:])
    add("canonical-C2-dot-character", "Noncanonical_base64url", TEXT_PREFIX + "." + body[1:])
    padded = b64url(valid_env)
    add("canonical-C2-length-1-mod-4", "Noncanonical_base64url", TEXT_PREFIX + padded + "A" * ((1 - len(padded)) % 4))
    # A valid token whose last character carries unused bits, with one set:
    # it decodes to the very envelope the valid token does.
    for sub in (b"user-1", b"user-12", b"user-123"):
        c = base_claims(sub=sub)
        t = signed(c)
        if (len(t) - 3) % 4 != 0:
            break
    last = ALPHABET.index(t[-1])
    add("canonical-C2-nonzero-unused-bits", "Noncanonical_base64url", t[:-1] + ALPHABET[last | 1])

    # Step 5.
    add("truncated-envelope-79-bytes", "Truncated_envelope", text(b"x" * (KID_BYTES + SIGNATURE_BYTES - 1)))
    add("truncated-envelope-empty", "Truncated_envelope", TEXT_PREFIX)

    # Step 6: a retired key (RFC 8032 TEST 3, absent from the key set) and a
    # kid of no key.
    add("retired-kid", "Unknown_kid", signed(base, key=key_c), keys=[key_a.entry(), key_b.entry()])
    add("unknown-kid", "Unknown_kid", signed(base, kid=UNKNOWN_KID))

    # Step 7: wrong signature lengths, a flipped bit, other prefixes and
    # transplants.
    add("signature-length-63", "Bad_signature", text(valid_env[:-1]))
    add("signature-length-65", "Bad_signature", text(valid_env + b"\x00"))
    add("signature-length-0", "Bad_signature", text(valid_env[:-SIGNATURE_BYTES]))
    add("bad-signature-flipped-bit", "Bad_signature", text(valid_env[:-1] + bytes([valid_env[-1] ^ 1])))
    for name, prefix in [
        ("no-zero-byte", b"suite-token-v1"),
        ("v2", b"suite-token-v2\x00"),
        ("empty", b""),
        ("two-zero-bytes", b"suite-token-v1\x00\x00"),
        ("kid-domain", KID_DOMAIN_PREFIX),
        ("key-set", KEY_SET_PREFIX),
    ]:
        add("wrong-prefix-" + name, "Bad_signature", signed(base, prefix=prefix))
    other = encode(base_claims(sub=b"user-2"))
    add(
        "transplant-signature-onto-other-payload",
        "Bad_signature",
        text(key_a.kid + other + valid_env[-SIGNATURE_BYTES:]),
    )
    add(
        "transplant-kid-onto-other-trusted-key",
        "Bad_signature",
        signed(base, key=key_a, kid=key_b.kid),
        keys=[key_a.entry(), key_b.entry()],
    )

    # C3, step 8.
    add(
        "canonical-C3-unknown-tag-between-claims",
        "Unknown_tag",
        raw(encode(base[:1]) + element(0x0C, b"x") + encode(base[1:])),
    )
    add("canonical-C3-tag-zero-first", "Unknown_tag", raw(element(0x00, b"x") + encode(base)))

    # C4, step 9.
    add("canonical-C4-duplicate-iss", "Duplicate_tag", signed(base[:1] + base))
    i = [n for n, _ in base].index("scope")
    add("canonical-C4-duplicate-scope", "Duplicate_tag", signed(base[: i + 1] + base[i:]))

    # C5, step 10.
    add("canonical-C5-aud-before-sub", "Out_of_order_tag", signed([base[0], base[2], base[1]] + base[3:]))
    # (sid, the largest tag, cannot open a swap: what follows it is step 15's.)
    add("canonical-C5-client-id-before-scope", "Out_of_order_tag", signed(base[:7] + [base[8], base[7]] + base[9:]))

    # C6, step 11: sub's length written in two bytes.
    after_iss = encode(base[2:])
    add(
        "canonical-C6-length-6-in-two-bytes",
        "Non_minimal_length",
        raw(encode(base[:1]) + element(TAG["sub"], b"user-1", length=b"\x86\x00") + after_iss),
    )
    add(
        "canonical-C6-length-0-in-two-bytes",
        "Non_minimal_length",
        raw(encode(base[:1]) + element(TAG["sub"], b"", length=b"\x80\x00") + after_iss),
    )

    # C7, step 12.
    add("canonical-C7-empty-sub", "Claim_length_out_of_bounds", signed(replace(base, "sub", b"")))
    add("canonical-C7-jti-15-bytes", "Claim_length_out_of_bounds", signed(replace(base, "jti", JTI[:15])))
    add("canonical-C7-jti-17-bytes", "Claim_length_out_of_bounds", signed(replace(base, "jti", JTI + b"\x00")))
    add("canonical-C7-exp-7-bytes", "Claim_length_out_of_bounds", signed(replace(base, "exp", be64(IAT + 300)[1:])))
    add("canonical-C7-iss-256-bytes", "Claim_length_out_of_bounds", signed(replace(base, "iss", b"x" * 256)))
    add("canonical-C7-sub-129-bytes", "Claim_length_out_of_bounds", signed(replace(base, "sub", b"x" * 129)))
    add(
        "canonical-C7-three-byte-length",
        "Claim_length_out_of_bounds",
        raw(encode(base[:1]) + element(TAG["sub"], b"", length=b"\x86\x80\x01")),
    )

    # C8, step 15.
    add("canonical-C8-one-byte-after-sid", "Trailing_bytes", raw(encode(base) + b"\x00"))
    add("canonical-C8-sid-repeated", "Trailing_bytes", raw(encode(base) + encode(base[-1:])))

    # Step 13.
    add("truncated-element-sid-short", "Truncated_element", raw(encode(base)[:-1]))
    add(
        "truncated-element-length-cut",
        "Truncated_element",
        raw(encode(drop(base, "sid")) + bytes([TAG["sid"], 0x80])),
    )

    # Step 14.
    for name, claim, value in [
        ("space-in-sub", "sub", b"user 1"),
        ("del-in-iss", "iss", b"https://id.example\x7f"),
        ("scope-out-of-order", "scope", b"write read"),
        ("scope-duplicate", "scope", b"read read"),
        ("scope-double-space", "scope", b"read  write"),
        ("scope-leading-space", "scope", b" read"),
        ("exp-beyond-max-time", "exp", be64(MAX_TIME + 1)),
    ]:
        add("invalid-value-" + name, "Invalid_claim_value", signed(replace(base, claim, value)))

    # Step 16: each mandatory claim missing.
    for _, claim in CLAIMS:
        add("missing-" + claim, "Missing_claim", signed(drop(base, claim)))

    # Steps 17 and 18.
    add("wrong-issuer", "Wrong_issuer", signed(base_claims(iss=OTHER_ISSUER)))
    add("wrong-issuer-key-pinned-elsewhere", "Wrong_issuer", valid, keys=[key_a.entry(OTHER_ISSUER)])
    add("wrong-audience", "Wrong_audience", valid, audience="other")

    # Steps 19 to 25.
    add("exp-equals-iat", "Expiry_not_after_issuance", signed(base_claims(exp=IAT, nbf=IAT)))
    add("exp-before-iat", "Expiry_not_after_issuance", signed(base_claims(exp=IAT - 1, nbf=IAT)))
    add("lifetime-301", "Lifetime_exceeds_maximum", signed(base_claims(exp=IAT + MAX_LIFETIME_SECONDS + 1)))
    add("nbf-before-iat", "Not_before_out_of_range", signed(base_claims(nbf=IAT - 1)))
    add("nbf-at-exp", "Not_before_out_of_range", signed(base_claims(nbf=IAT + MAX_LIFETIME_SECONDS)))
    add("auth-time-after-iat", "Auth_time_after_issuance", signed(base_claims(auth_time=IAT + 1)))
    add("iat-beyond-skew", "Issued_in_future", valid, now=IAT - CLOCK_SKEW_SECONDS - 1)
    add(
        "nbf-beyond-skew",
        "Not_yet_valid",
        signed(base_claims(nbf=IAT + 5)),
        now=IAT + 5 - CLOCK_SKEW_SECONDS - 1,
    )
    add("now-equals-exp", "Expired", valid, now=IAT + MAX_LIFETIME_SECONDS)
    add("now-after-exp", "Expired", valid, now=IAT + MAX_LIFETIME_SECONDS + 1)

    return vectors


def rfc8032_vectors(ed25519, serialization):
    lines = []
    for name, secret, public, message, signature in RFC8032:
        key = Key(ed25519, serialization, secret)
        produced = key.private.sign(bytes.fromhex(message))
        if key.public.hex() != public or produced.hex() != signature:
            sys.exit(f"the pinned cryptography disagrees with RFC 8032 on {name}")
        lines.append(f"{name} {secret} {public} {message or '-'} {signature}")
    return lines


TOKEN_HEADER = """\
# Token v1 conformance vectors, written by
# conformance/generate_token_v1_vectors.py from docs/token-v1.md. Do not edit:
# rerun the generator.
#
# One vector per line, seven fields separated by single spaces:
#
#   name outcome now audience keys claims token
#
# outcome is accepted or the denial a verifier returns. now is the
# verifier's clock in seconds, audience its own audience. keys is its
# trusted key set, entries separated by commas, each kid:public_key:issuer
# with kid and public key in lowercase hex. claims is - for a refused
# token, otherwise every claim in table order as name=value with the value
# in lowercase hex, separated by commas. token is the token's text form.
"""

RFC8032_HEADER = """\
# RFC 8032 section 7.1 Ed25519 test vectors, written by
# conformance/generate_token_v1_vectors.py. Do not edit: rerun the generator.
#
# One vector per line, five fields separated by single spaces, each in
# lowercase hex, the empty message written -:
#
#   name secret public message signature
"""


MANIFEST_HEADER = """\
# Token v1 vector manifest, written by
# conformance/generate_token_v1_vectors.py. Do not edit: rerun the generator.
#
# One line per file, two fields separated by a single space:
#
#   sha256 path
#
# sha256 is the file's SHA-256 in lowercase hex, path its path from the
# repository root: first the specifications the vectors were generated from
# (docs/key-set-v1.md for the key-set prefix the wrong-prefix-key-set vector
# signs under), then the vector files themselves. The test suite fails
# when a file's current hash differs from the one recorded here, so neither
# specification can change without the vectors being regenerated.
"""

# The specifications the vectors are generated from, from the repository root.
SPECIFICATIONS = ["docs/token-v1.md", "docs/key-set-v1.md"]


def manifest(outputs):
    root = os.path.dirname(HERE)
    lines = []
    for path in SPECIFICATIONS:
        with open(os.path.join(root, path), "rb") as f:
            lines.append(hashlib.sha256(f.read()).hexdigest() + " " + path)
    for name, content in outputs.items():
        digest = hashlib.sha256(content.encode("ascii")).hexdigest()
        lines.append(digest + " conformance/" + name)
    return MANIFEST_HEADER + "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=HERE, help="the directory to write the vector files into")
    args = parser.parse_args()
    ed25519, serialization = load_cryptography()
    # First: a package that disagrees with RFC 8032 exits here, before any
    # token is signed with the RFC's keys.
    rfc8032 = rfc8032_vectors(ed25519, serialization)
    tokens = token_vectors(ed25519, serialization)
    outputs = {
        "token-v1-vectors.txt": TOKEN_HEADER + "\n".join(tokens) + "\n",
        "ed25519-rfc8032-vectors.txt": RFC8032_HEADER + "\n".join(rfc8032) + "\n",
    }
    outputs["token-v1-manifest.txt"] = manifest(outputs)
    for name, content in outputs.items():
        with open(os.path.join(args.out, name), "w", encoding="ascii", newline="\n") as f:
            f.write(content)


if __name__ == "__main__":
    main()
