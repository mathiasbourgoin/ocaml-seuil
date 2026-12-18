#!/usr/bin/env python3
"""Compile removals of stateless issuance and challenge scoping; require tests to fail."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TEST = "id_store/test/prelogin_refusal.exe"
CASES = (
    ("anonymous-context-write", "id_store/local_login.ml", 0,
     "| Ok context -> Ok (context, csrf)",
     """| Ok context ->
               ignore (Connection.run t.connection
                 "INSERT INTO consumed_prelogin_scopes (scope_hash,key_id,expires_mono_ns) VALUES (?1,?2,?3)"
                 [Connection.Blob (String.make 32 'x');
                  Connection.Blob (String.make 16 'y');
                  Connection.Blob (String.make 8 'z')]);
               Ok (context, csrf)"""),
    ("unscoped-challenge-reader", "id_store/prelogin.ml", 1,
     "if equal_digest (Adapters.digest_bytes digest) challenge_hash then Real.find digest",
     "if equal_digest (Adapters.digest_bytes digest) challenge_hash || true then Real.find digest"),
    ("unscoped-challenge-expiry", "id_store/prelogin.ml", 1,
     "if equal_digest reference challenge_hash then Real.expiry reference",
     "if true then Real.expiry reference"),
    ("unscoped-challenge-consumer", "id_store/prelogin.ml", 1,
     "if equal_digest reference challenge_hash then Real.consume_challenge reference",
     "if true then Real.consume_challenge reference"),
)


def run(tree: Path, args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=tree, env={**os.environ, "ALCOTEST_COLOR": "never"},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        check=False, timeout=timeout,
    )


def build(tree: Path) -> None:
    result = run(tree, ["dune", "build", "--root", str(tree), TEST], 180)
    if result.returncode:
        raise SystemExit(f"NOT_COMPILED:\n{result.stdout[-4000:]}")


def witness(tree: Path, index: int, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default" / TEST),
                        "test", "-v", "browser boundary", str(index)], 30)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")
    marker = "Test Successful" if should_pass else "1 failure!"
    if marker not in result.stdout:
        raise SystemExit(f"{label}: expected {marker}:\n{result.stdout[-4000:]}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="seuil-prelogin-mutation-") as temp:
        tree = Path(temp) / "source"
        shutil.copytree(SOURCE, tree, ignore=shutil.ignore_patterns(
            ".git", "_build", "_opam", "node_modules", "__pycache__"))
        originals = {path: (tree / path).read_text(encoding="utf-8")
                     for _, path, _, _, _ in CASES}
        build(tree)
        for _, _, index, _, _ in CASES:
            witness(tree, index, True, "baseline")
        for name, path, index, old, new in CASES:
            original = originals[path]
            if original.count(old) != 1:
                raise SystemExit(f"{name}: expected exactly one mutation site")
            (tree / path).write_text(original.replace(old, new), encoding="utf-8")
            try:
                build(tree)
                witness(tree, index, False, name)
            finally:
                (tree / path).write_text(original, encoding="utf-8")
            print(f"KILLED {name}")
    print(f"stateless-prelogin mutation PASS: {len(CASES)} compiled and killed")


if __name__ == "__main__":
    main()
