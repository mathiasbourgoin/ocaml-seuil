#!/usr/bin/env python3
"""Driven-removal checks for the native HPKE boundary's stated invariants."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

PROVIDER = Path(
    os.environ.get("SEUIL_PROVIDER_ROOT", Path(__file__).resolve().parents[1])
).resolve()
ROOT = PROVIDER.parent


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"mutation anchor count is {text.count(old)}, expected 1: {old[:60]}")
    return text.replace(old, new)


def project(c_source: str, test_source: str, stubs_suffix: str = "", stubs_source: str | None = None) -> Path:
    root = Path(tempfile.mkdtemp(prefix="seuil-hpke-mutant-"))
    for name in ("openssl_engine.h", "seuil_channel_crypto.ml", "seuil_channel_crypto.mli"):
        shutil.copy(PROVIDER / name, root / name)
    if stubs_source is None:
        shutil.copy(PROVIDER / "channel_crypto_stubs.c", root / "channel_crypto_stubs.c")
        (root / "channel_crypto_stubs.c").chmod(0o600)
    else:
        (root / "channel_crypto_stubs.c").write_text(stubs_source)
    (root / "openssl_engine.c").write_text(c_source)
    if stubs_suffix:
        with (root / "channel_crypto_stubs.c").open("a") as out:
            out.write(stubs_suffix)
    (root / "mutation_test.ml").write_text(test_source)
    (root / "dune-project").write_text("(lang dune 3.24)\n(name hpke_mutation)\n")
    (root / "dune").write_text(
        """(library
 (name seuil_channel_crypto)
 (modules seuil_channel_crypto)
 (foreign_stubs (language c) (names channel_crypto_stubs openssl_engine)
  (flags (:standard -Wall -Wextra -Werror -DSEUIL_TEST_HOOKS)))
 (c_library_flags -lcrypto -lpthread))
(executable
 (name mutation_test)
 (modules mutation_test)
 (libraries seuil_channel_crypto unix))
"""
    )
    return root


def outcome(name: str, c_source: str, test_source: str, expect_success: bool, stubs_suffix: str = "", stubs_source: str | None = None) -> None:
    root = project(c_source, test_source, stubs_suffix, stubs_source)
    try:
        env = dict(os.environ, SEUIL_CHANNEL_CRYPTO="enabled")
        subprocess.run(["dune", "build", "--root", str(root), "mutation_test.exe"], env=env, check=True)
        result = subprocess.run(
            [str(root / "_build/default/mutation_test.exe")],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if (result.returncode == 0) != expect_success:
            raise RuntimeError(f"{name}: expected success={expect_success}, exit={result.returncode}")
        print(f"{name}: {'BASELINE_PASS' if expect_success else 'MUTANT_KILLED'}")
    finally:
        shutil.rmtree(root)


c = (PROVIDER / "openssl_engine.c").read_text()
stubs = (PROVIDER / "channel_crypto_stubs.c").read_text()
ordinary = (PROVIDER / "test/channel_crypto_test.ml").read_text()

capability = subprocess.run(
    [
        "cc",
        "-std=c11",
        "-I" + str(PROVIDER / "test/openssl-3.1"),
        "-fsyntax-only",
        str(PROVIDER / "openssl_engine.c"),
    ],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)
if capability.returncode == 0:
    raise RuntimeError("OpenSSL 3.1 capability fixture unexpectedly compiled")
if "Optional HPKE boundary requires OpenSSL 3.2 or newer" not in capability.stdout:
    raise RuntimeError("OpenSSL 3.1 capability fixture missed the explicit refusal")
if "openssl/hpke.h" in capability.stdout:
    raise RuntimeError("OpenSSL 3.1 capability fixture reached the HPKE header")
print("openssl-3.1-capability: EXPLICIT_REFUSAL_PASS")

outcome("ordinary-baseline", c, ordinary, True)
outcome(
    "fixed-suite-removal",
    replace_once(c, "static const OSSL_HPKE_SUITE suite = {16, 1, 1};", "static const OSSL_HPKE_SUITE suite = {16, 1, 2};"),
    ordinary,
    False,
)
outcome(
    "plaintext-bound-removal",
    replace_once(c, "if (n > 65552 || a > 65536 || (seal && n > 65536))", "if (n > 65552 || a > 65536)"),
    ordinary,
    False,
    stubs_source=replace_once(
        stubs,
        "bool allowed = n <= 65552 && a <= 65536 && (!Bool_val(seal) || n <= 65536);",
        "bool allowed = n <= 65552 && a <= 65536;",
    ),
)
outcome(
    "info-bound-removal",
    replace_once(c, "  if (n > 1024)\n    return BOUND;", "  if (false)\n    return BOUND;"),
    ordinary,
    False,
    stubs_source=replace_once(stubs, "caml_string_length(peer) == 65 && n <= 1024 &&", "caml_string_length(peer) == 65 &&"),
)
outcome(
    "aad-bound-removal",
    replace_once(c, "if (n > 65552 || a > 65536 || (seal && n > 65536))", "if (n > 65552 || (seal && n > 65536))"),
    ordinary,
    False,
    stubs_source=replace_once(stubs, "bool allowed = n <= 65552 && a <= 65536 && (!Bool_val(seal) || n <= 65536);", "bool allowed = n <= 65552 && (!Bool_val(seal) || n <= 65536);"),
)
outcome(
    "ciphertext-bound-removal",
    replace_once(c, "if (n > 65552 || a > 65536 || (seal && n > 65536))", "if (a > 65536 || (seal && n > 65536))"),
    ordinary,
    False,
    stubs_source=replace_once(stubs, "bool allowed = n <= 65552 && a <= 65536 && (!Bool_val(seal) || n <= 65536);", "bool allowed = a <= 65536 && (!Bool_val(seal) || n <= 65536);"),
)

allocation_stubs = replace_once(
    stubs,
    "#include <stdlib.h>\n",
    "#include <stdlib.h>\n#include <stdatomic.h>\n"
    "static _Atomic size_t mutation_allocations = 0;\n"
    "static void *mutation_malloc(size_t n) {\n"
    "  atomic_fetch_add_explicit(&mutation_allocations, 1, memory_order_relaxed);\n"
    "  return malloc(n);\n}\n",
)
allocation_stubs = replace_once(allocation_stubs, "malloc(total)", "mutation_malloc(total)")
allocation_stubs = replace_once(
    allocation_stubs,
    "malloc(n + a + capacity + 1)",
    "mutation_malloc(n + a + capacity + 1)",
)
allocation_suffix = """
CAMLprim value seuil_channel_mutation_allocations(value unit) {
  (void)unit;
  return Val_long(atomic_load_explicit(&mutation_allocations, memory_order_relaxed));
}
"""
allocation_test = """
module C = Seuil_channel_crypto
external allocations : unit -> int = "seuil_channel_mutation_allocations"
let get = function Ok x -> x | Error _ -> failwith "unexpected"
let no_allocation operation =
  let before = allocations () in
  assert (operation () = Error C.Bound_exceeded);
  assert (allocations () = before)
let () =
  let sender_key, sender_public = get (C.generate_key ()) in
  let recipient_key, recipient_public = get (C.generate_key ()) in
  no_allocation (fun () ->
    C.sender ~key:sender_key ~recipient:recipient_public
      ~info:(Bytes.make 1025 '\\000'));
  let sender, enc =
    get (C.sender ~key:sender_key ~recipient:recipient_public ~info:Bytes.empty)
  in
  let receiver =
    get
      (C.receiver ~key:recipient_key ~sender:sender_public ~enc
         ~info:Bytes.empty)
  in
  no_allocation (fun () ->
    C.seal sender ~aad:(Bytes.make 65537 '\\000') Bytes.empty);
  no_allocation (fun () ->
    C.seal sender ~aad:Bytes.empty (Bytes.make 65537 '\\000'));
  no_allocation (fun () ->
    C.open_ receiver ~aad:Bytes.empty (Bytes.make 65553 '\\000'))
"""
outcome("pre-allocation-bounds-baseline", c, allocation_test, True, allocation_suffix, allocation_stubs)
outcome(
    "info-pre-allocation-guard-removal",
    c,
    allocation_test,
    False,
    allocation_suffix,
    replace_once(
        allocation_stubs,
        "caml_string_length(peer) == 65 && n <= 1024 &&",
        "caml_string_length(peer) == 65 &&",
    ),
)
for name, replacement in (
    ("aad", "bool allowed = n <= 65552 && (!Bool_val(seal) || n <= 65536);"),
    ("plaintext", "bool allowed = n <= 65552 && a <= 65536;"),
    ("ciphertext", "bool allowed = a <= 65536 && (!Bool_val(seal) || n <= 65536);"),
):
    outcome(
        f"{name}-pre-allocation-guard-removal",
        c,
        allocation_test,
        False,
        allocation_suffix,
        replace_once(
            allocation_stubs,
            "bool allowed = n <= 65552 && a <= 65536 && (!Bool_val(seal) || n <= 65536);",
            replacement,
        ),
    )

race_hook = """
#include <sched.h>
#include <stdatomic.h>
static _Atomic int mutation_apply_entered = 0;
static _Atomic int mutation_apply_release = 0;
int seuil_mutation_entered(void) {
  return atomic_load_explicit(&mutation_apply_entered, memory_order_acquire);
}
void seuil_mutation_release(void) {
  atomic_store_explicit(&mutation_apply_release, 1, memory_order_release);
}
"""
race_c = replace_once(c, "enum {", race_hook + "\nenum {")
race_c = replace_once(
    race_c,
    "  if (!h->context) {\n",
    "  atomic_store_explicit(&mutation_apply_entered, 1, memory_order_release);\n  while (!atomic_load_explicit(&mutation_apply_release, memory_order_acquire)) sched_yield();\n  if (!h->context) {\n",
)
race_stubs = """
extern int seuil_mutation_entered(void);
extern void seuil_mutation_release(void);
CAMLprim value seuil_channel_mutation_entered(value unit) {
  (void)unit;
  return Val_bool(seuil_mutation_entered());
}
CAMLprim value seuil_channel_mutation_release(value unit) {
  (void)unit;
  seuil_mutation_release();
  return Val_unit;
}
"""
race_ml = """
module C = Seuil_channel_crypto
external entered : unit -> bool = "seuil_channel_mutation_entered"
external release : unit -> unit = "seuil_channel_mutation_release"
let get = function Ok x -> x | Error _ -> failwith "unexpected"
let () =
  let sender_key, _ = get (C.generate_key ()) in
  let _, recipient_public = get (C.generate_key ()) in
  let context, _ = get (C.sender ~key:sender_key ~recipient:recipient_public ~info:Bytes.empty) in
  let worker = Domain.spawn (fun () -> C.seal context ~aad:Bytes.empty (Bytes.of_string "x")) in
  while not (entered ()) do Domain.cpu_relax () done;
  assert (C.close context = Error C.Busy);
  release ();
  assert (match Domain.join worker with Ok _ -> true | Error _ -> false);
  assert (C.close context = Ok ())
"""
outcome("close-vs-apply-baseline", race_c, race_ml, True, race_stubs)
close_mutant = replace_once(
    race_c,
    "  int rc = lock(&h->lock);\n  if (rc)\n    return rc;\n  OSSL_HPKE_CTX_free(h->context);",
    "  OSSL_HPKE_CTX_free(h->context);",
)
outcome("close-lock-removal", close_mutant, race_ml, False, race_stubs)

failure_c = replace_once(
    c,
    "  int ok = seal ? OSSL_HPKE_seal(h->context, out, outn, aad, a, data, n)\n                : OSSL_HPKE_open(h->context, out, outn, aad, a, data, n);",
    "  int ok = seal ? 0 : OSSL_HPKE_open(h->context, out, outn, aad, a, data, n);",
)
failure_ml = """
module C = Seuil_channel_crypto
let get = function Ok x -> x | Error _ -> failwith "unexpected"
let () =
  let sender_key, _ = get (C.generate_key ()) in
  let _, recipient_public = get (C.generate_key ()) in
  let context, _ = get (C.sender ~key:sender_key ~recipient:recipient_public ~info:Bytes.empty) in
  assert (C.seal context ~aad:Bytes.empty (Bytes.of_string "x") = Error C.Authentication_failed);
  assert (C.seal context ~aad:Bytes.empty (Bytes.of_string "x") = Error C.Retired)
"""
outcome("sender-failure-retirement-baseline", failure_c, failure_ml, True)
retirement_mutant = replace_once(
    failure_c,
    "  if (!ok) {\n    OSSL_HPKE_CTX_free(h->context);\n    h->context = NULL;\n  }",
    "  if (!ok) { /* mutation: keep failed context */ }",
)
outcome("sender-retirement-removal", retirement_mutant, failure_ml, False)
print("HPKE_SECURITY_MUTATIONS_PASS")
