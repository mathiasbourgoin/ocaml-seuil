#!/usr/bin/env python3
"""Require compiling removals of the challenge clock guarantees to fail tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TEST = "id_store/test/challenge_clock_drift.exe"
CASES = (
    (
        "clock-sampled-before-write-lock",
        "id_store/adapters.ml",
        "Single_use.consume_with_clock c Single_use.Challenge ~hash ~now",
        "Single_use.consume c Single_use.Challenge ~hash ~now:(now ())",
        "0",
    ),
    (
        "connection-reentry-allowed",
        "id_store/connection.ml",
        "else if t.busy then Error Reentrant\n  else\n    (t.busy <- true;",
        "else if false then Error Reentrant\n  else\n    (t.busy <- true;",
        "1",
    ),
)


def run(tree: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=tree, env={**os.environ, "ALCOTEST_COLOR": "never"},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        check=False, timeout=180,
    )


def build(tree: Path) -> None:
    result = run(tree, ["dune", "build", "--root", str(tree), TEST])
    if result.returncode:
        raise SystemExit(f"NOT_COMPILED:\n{result.stdout[-4000:]}")


def witness(tree: Path, case: str, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default" / TEST),
                        "test", "-v", "expiry boundary", case])
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if should_pass is False else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")
    marker = "Test Successful" if should_pass else "1 failure!"
    if marker not in result.stdout:
        raise SystemExit(f"{label}: expected {marker}:\n{result.stdout[-4000:]}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="seuil-challenge-mutations-") as temp:
        tree = Path(temp) / "source"
        shutil.copytree(
            SOURCE, tree,
            ignore=shutil.ignore_patterns(
                ".git", "_build", "_opam", "node_modules", "__pycache__"
            ),
        )
        build(tree)
        for _, _, _, _, case in CASES:
            witness(tree, case, True, "baseline")
        for name, file, old, new, case in CASES:
            path = tree / file
            original = path.read_text(encoding="utf-8")
            if original.count(old) != 1:
                raise SystemExit(f"{name}: expected exactly one mutation site")
            path.write_text(original.replace(old, new), encoding="utf-8")
            try:
                build(tree)
                witness(tree, case, False, name)
            finally:
                path.write_text(original, encoding="utf-8")
            print(f"KILLED {name}")
    print(f"challenge code mutations PASS: {len(CASES)} compiled and killed")


if __name__ == "__main__":
    main()
