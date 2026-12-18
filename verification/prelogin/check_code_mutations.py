#!/usr/bin/env python3
"""Require the read-only pre-login refusal to kill a compiling write mutant."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TEST = "id_store/test/prelogin_refusal.exe"
OLD = "    let preflight = admission c ~now in"
NEW = """    let preflight =
      match Connection.immediate c (fun () ->
        let* _ = Connection.run c
            "DELETE FROM prelogin_contexts WHERE expires_at <= ?1"
            [Connection.Int now] |> Result.map_error (fun _ -> Unavailable) in
        Ok (admission c ~now)) with
      | Ok (Ok verdict) -> verdict
      | Ok (Error denial) -> Error denial
      | Error _ -> Error Unavailable in"""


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


def witness(tree: Path, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default" / TEST),
                        "test", "-v", "quota refusal", "0"], 30)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")
    marker = "Test Successful" if should_pass else "1 failure!"
    if marker not in result.stdout:
        raise SystemExit(f"{label}: expected {marker}:\n{result.stdout[-4000:]}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="seuil-prelogin-mutation-") as temp:
        tree = Path(temp) / "source"
        shutil.copytree(
            SOURCE, tree,
            ignore=shutil.ignore_patterns(
                ".git", "_build", "_opam", "node_modules", "__pycache__"
            ),
        )
        build(tree)
        witness(tree, True, "baseline")
        path = tree / "id_store/prelogin.ml"
        original = path.read_text(encoding="utf-8")
        if original.count(OLD) != 1:
            raise SystemExit("expected exactly one refusal mutation site")
        path.write_text(original.replace(OLD, NEW), encoding="utf-8")
        build(tree)
        witness(tree, False, "write-on-refusal")
    print("prelogin mutation PASS: write-on-refusal compiled and was killed")


if __name__ == "__main__":
    main()
