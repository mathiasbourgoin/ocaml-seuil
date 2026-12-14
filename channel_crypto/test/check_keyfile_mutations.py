#!/usr/bin/env python3
"""Compiling driven removals for the descriptor PKCS#8 boundary."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

PROVIDER = Path(
    os.environ.get("SEUIL_PROVIDER_ROOT", Path(__file__).resolve().parents[1])
).resolve()


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(
            f"mutation anchor count is {text.count(old)}, expected 1: {old[:70]}"
        )
    return text.replace(old, new)


def replace_last(text: str, old: str, new: str) -> str:
    offset = text.rfind(old)
    if offset < 0:
        raise RuntimeError(f"mutation anchor absent: {old[:70]}")
    return text[:offset] + new + text[offset + len(old) :]


def replace_first(text: str, old: str, new: str) -> str:
    offset = text.find(old)
    if offset < 0:
        raise RuntimeError(f"mutation anchor absent: {old[:70]}")
    return text[:offset] + new + text[offset + len(old) :]


def project(c_source: str, keyfile_source: str, interface_source: str | None = None,
            stubs_source: str | None = None) -> Path:
    root = Path(tempfile.mkdtemp(prefix="seuil-keyfile-mutant-"))
    for name in (
        "openssl_engine.h",
        "seuil_channel_crypto.ml",
        "seuil_channel_crypto.mli",
        "seuil_channel_keyfile.mli",
    ):
        shutil.copy(PROVIDER / name, root / name)
    (root / "channel_crypto_stubs.c").write_text(
        stubs_source or (PROVIDER / "channel_crypto_stubs.c").read_text()
    )
    if interface_source is not None:
        interface_path = root / "seuil_channel_keyfile.mli"
        interface_path.chmod(0o600)
        interface_path.write_text(interface_source)
    (root / "openssl_engine.c").write_text(c_source)
    (root / "seuil_channel_keyfile.ml").write_text(keyfile_source)
    shutil.copy(PROVIDER / "test/keyfile_test.ml", root / "keyfile_test.ml")
    (root / "dune-project").write_text("(lang dune 3.24)\n(name keyfile_mutation)\n")
    (root / "dune").write_text(
        """(library
 (name seuil_channel_crypto)
 (modules seuil_channel_crypto)
 (foreign_stubs (language c) (names channel_crypto_stubs openssl_engine)
  (flags (:standard -Wall -Wextra -Werror -DSEUIL_TEST_HOOKS)))
 (c_library_flags -lcrypto -lpthread))
(library
 (name seuil_channel_keyfile)
 (modules seuil_channel_keyfile)
 (libraries seuil_channel_crypto unix))
(executable
 (name keyfile_test)
 (modules keyfile_test)
 (libraries seuil_channel_crypto seuil_channel_keyfile unix))
"""
    )
    return root


def structural_oracle(root: Path) -> None:
    interface = (root / "seuil_channel_keyfile.mli").read_text()
    if interface.count("val generate_to_fd") != 1 or interface.count("val with_key_fd") != 1:
        raise AssertionError("keyfile interface changed")
    if interface.count("\nval ") != 2:
        raise AssertionError("extra OCaml-facing keyfile value")
    if " of string" in interface or " of bytes" in interface:
        raise AssertionError("non-redacted keyfile error payload")
    crypto_interface = (root / "seuil_channel_crypto.mli").read_text()
    if crypto_interface.count("val public_point") != 1:
        raise AssertionError("opaque public-point accessor absent")
    stubs = (root / "channel_crypto_stubs.c").read_text()
    for released in stubs.split("caml_enter_blocking_section();")[1:]:
        while_released = released.split("caml_leave_blocking_section();", 1)[0]
        if "HANDLE(" in while_released:
            raise AssertionError("OCaml custom block read while runtime lock released")
    load = stubs.split("CAMLprim value seuil_channel_key_load_from_fd", 1)[1].split(
        "CAMLprim value seuil_channel_create", 1
    )[0]
    if "caml_alloc_string" in load or "Bytes_val" in load:
        raise AssertionError("private DER crossed into an OCaml string allocation")


def outcome(name: str, c_source: str, ml_source: str, expect_success: bool,
            interface_source: str | None = None,
            stubs_source: str | None = None) -> None:
    root = project(c_source, ml_source, interface_source, stubs_source)
    try:
        env = dict(os.environ, SEUIL_CHANNEL_CRYPTO="enabled")
        subprocess.run(
            ["dune", "build", "--root", str(root), "keyfile_test.exe"],
            env=env,
            check=True,
        )
        try:
            structural_oracle(root)
            result = subprocess.run(
                [str(root / "_build/default/keyfile_test.exe")],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            succeeded = result.returncode == 0
        except AssertionError:
            succeeded = False
        if succeeded != expect_success:
            raise RuntimeError(
                f"{name}: expected success={expect_success}, success={succeeded}"
            )
        print(f"{name}: {'BASELINE_PASS' if expect_success else 'MUTANT_KILLED'}")
    finally:
        shutil.rmtree(root)


c = (PROVIDER / "openssl_engine.c").read_text()
ml = (PROVIDER / "seuil_channel_keyfile.ml").read_text()
mli = (PROVIDER / "seuil_channel_keyfile.mli").read_text()
stubs = (PROVIDER / "channel_crypto_stubs.c").read_text()
outcome("keyfile-baseline", c, ml, True)
outcome(
    "loaded-public-point-substitution",
    replace_once(
        c,
        "return ok && n == 65 ? 0 : UNAVAILABLE;",
        "memset(pub, 0, 65); return ok && n == 65 ? 0 : UNAVAILABLE;",
    ),
    ml,
    False,
)
outcome(
    "loaded-public-point-lock-bypass",
    replace_once(
        c,
        "int seuil_key_public(void *ptr, unsigned char *pub) {\n"
        "  key_handle *h = ptr;\n"
        "  int rc = lock(&h->lock);",
        "int seuil_key_public(void *ptr, unsigned char *pub) {\n"
        "  key_handle *h = ptr;\n"
        "  int rc = 0;",
    ),
    ml,
    False,
)
outcome(
    "retired-public-point-refusal-removal",
    replace_once(
        c,
        "if (!h->key) {\n"
        "    pthread_mutex_unlock(&h->lock);\n"
        "    return RETIRED;\n"
        "  }\n"
        "  size_t n = 0;",
        "if (!h->key) {\n"
        "    memset(pub, 0, 65);\n"
        "    pthread_mutex_unlock(&h->lock);\n"
        "    return 0;\n"
        "  }\n"
        "  size_t n = 0;",
    ),
    ml,
    False,
)
outcome(
    "pkcs8-generation-removal",
    replace_once(
        c,
        "info = EVP_PKEY2PKCS8(k);",
        "info = NULL;",
    ),
    ml,
    False,
)
outcome(
    "descriptor-ownership-removal",
    replace_once(
        c,
        "rc = write_exact(fd, der, (size_t)length);",
        "rc = write_exact(fd, der, (size_t)length); close(fd);",
    ),
    ml,
    False,
)
outcome(
    "der-bound-removal",
    replace_once(
        replace_once(c, "unsigned char der[KEYFILE_MAX_DER];",
                     "unsigned char der[KEYFILE_MAX_DER * 2];"),
        "if (content > KEYFILE_MAX_DER - header)", "if (false)"),
    ml,
    False,
)
outcome(
    "trailing-data-check-removal",
    replace_once(c, "rc = already_available_trailing(fd);",
                 "(void)already_available_trailing(fd); rc = 0;"),
    ml,
    False,
)
outcome(
    "pairwise-validation-removal",
    replace_last(
        c,
        "int valid = EVP_PKEY_pairwise_check(validation);\n"
        "  EVP_PKEY_CTX_free(validation);\n"
        "  if (valid != 1)",
        "(void)EVP_PKEY_pairwise_check(validation);\n"
        "  EVP_PKEY_CTX_free(validation);\n"
        "  if (false)",
    ),
    ml,
    False,
)
outcome(
    "p256-restriction-removal",
    replace_once(
        c,
        "if (!EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, group,\n"
        "                                      sizeof(group), &group_length) ||\n"
        "      strcmp(group, \"prime256v1\") != 0)",
        "if ((void)group, (void)group_length, false)",
    ),
    ml,
    False,
)
outcome(
    "callback-result-retirement-removal",
    c,
    replace_once(
        ml,
        "match retire key with",
        "match 0 with",
    ),
    False,
)
outcome(
    "callback-exception-retirement-removal",
    c,
    replace_once(
        ml,
        "ignore (retire key);",
        "ignore key;",
    ),
    False,
)
outcome(
    "callback-error-preservation-removal",
    c,
    replace_once(
        ml,
        "| Error callback_error -> Error (Callback_error callback_error)",
        "| Error _ -> Error (Keyfile_error Unavailable)",
    ),
    False,
)
outcome(
    "load-descriptor-ownership-removal",
    replace_last(c, "rc = wrap_key(k, out);", "rc = wrap_key(k, out); close(fd);"),
    ml,
    False,
)
outcome(
    "current-offset-removal",
    replace_once(c, "int seuil_key_load_from_fd(int fd, void **out) {",
                 "int seuil_key_load_from_fd(int fd, void **out) { lseek(fd, 0, SEEK_SET);"),
    ml,
    False,
)
outcome(
    "read-eintr-retry-removal",
    replace_first(c, "else if (errno != EINTR)\n      return IO_ERROR;",
                  "else return IO_ERROR;"),
    ml,
    False,
)
outcome(
    "write-eintr-retry-removal",
    replace_last(c, "else if (errno != EINTR)\n      return IO_ERROR;",
                 "else return IO_ERROR;"),
    ml,
    False,
)
outcome(
    "read-short-count-removal",
    replace_once(c, "used += (size_t)got;", "used = length;"),
    ml,
    False,
)
outcome(
    "write-short-count-removal",
    replace_once(c, "used += (size_t)wrote;", "used = length;"),
    ml,
    False,
)
outcome(
    "double-retirement",
    c,
    replace_once(ml, "| _ -> (\n            match result with",
                 "| _ -> ignore (retire key); (\n            match result with"),
    False,
)
outcome(
    "retirement-failure-semantics-removal",
    replace_once(c,
                 "return atomic_load_explicit(&keyfile_retire_failure, memory_order_relaxed)\n             ? UNAVAILABLE : 0;",
                 "return 0;"),
    ml,
    False,
)
outcome(
    "private-der-interface-exposure",
    c,
    ml + "\nlet private_der_for_test () = Bytes.empty\n",
    False,
    mli + "\nval private_der_for_test : unit -> bytes\n",
)
outcome(
    "private-der-ocaml-allocation",
    c,
    ml,
    False,
    stubs_source=replace_once(
        stubs,
        "CAMLprim value seuil_channel_key_load_from_fd(value fd) {",
        "CAMLprim value seuil_channel_key_load_from_fd(value fd) { caml_alloc_string(1);",
    ),
)
typed_mli = replace_once(mli, "| Retirement_failed", "| Retirement_failed\n  | Leaky of string")
typed_ml = replace_once(ml, "| Retirement_failed", "| Retirement_failed\n  | Leaky of string")
outcome("redacted-error-payload-removal", c, typed_ml, False, typed_mli)
outcome(
    "malformed-refusal-removal",
    replace_once(
        c,
        "if (!info || cursor != der + used)\n    goto done;",
        "if (!info) { k = EVP_PKEY_Q_keygen(NULL, NULL, \"EC\", \"P-256\"); "
        "if (k) { rc = wrap_key(k, out); k = NULL; } goto done; } "
        "if (cursor != der + used) goto done;",
    ),
    ml,
    False,
)
outcome(
    "truncated-refusal-removal",
    replace_once(
        c,
        "rc = read_exact(fd, der + header, content);\n  if (rc)\n    goto done;",
        "rc = read_exact(fd, der + header, content);\n"
        "  if (rc) { k = EVP_PKEY_Q_keygen(NULL, NULL, \"EC\", \"P-256\"); "
        "if (k) { rc = wrap_key(k, out); k = NULL; } goto done; }",
    ),
    ml,
    False,
)
print("KEYFILE_SECURITY_MUTATIONS_PASS")
