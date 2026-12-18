#!/usr/bin/env python3
"""Compile sealed-token removals and require their tests or source gate to fail."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
IMPLEMENTATION = "id_store/sealed_prelogin.ml"
TEST = "id_store/test/sealed_prelogin.exe"

CASES = (
    (
        "accept-any-mac",
        """let mac_equal expected actual =
  match Digestif.SHA256.of_raw_string_opt actual with
  | None -> false
  | Some supplied -> Digestif.SHA256.equal expected supplied""",
        "let mac_equal _ _ = true",
        2,
    ),
    (
        "accept-mac-prefix",
        "  | Some supplied -> Digestif.SHA256.equal expected supplied",
        "  | Some supplied -> String.starts_with ~prefix:(String.sub (Digestif.SHA256.to_raw_string expected) 0 1) (Digestif.SHA256.to_raw_string supplied)",
        2,
    ),
    (
        "expired-context-authorizes",
        "       || not (live ~now_ns issued_at context_age)",
        "       || false",
        4,
    ),
    (
        "unbound-challenge-authorizes",
        "        && digest_equal scope_hash c.scope_hash in",
        "        && true in",
        5,
    ),
    (
        "retired-key-never-expires",
        "                      && live ~now_ns prior.retired_at context_age ->",
        "                      && true ->",
        6,
    ),
    (
        "variable-time-mac-comparison",
        "  | Some supplied -> Digestif.SHA256.equal expected supplied",
        "  | Some supplied -> String.equal (Digestif.SHA256.to_raw_string expected) (Digestif.SHA256.to_raw_string supplied)",
        None,
    ),
    (
        "accept-duplicate-client-fields",
        "        | [ `String value ] -> Some value",
        "        | `String value :: _ -> Some value",
        8,
    ),
    (
        "accept-foreign-context-object",
        "          || not (context_owned ring ~now_ns c)",
        "          || false",
        1,
    ),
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


def case(tree: Path, index: int, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default" / TEST),
                        "test", "-v", "tokens", str(index)], 30)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")
    marker = "Test Successful" if should_pass else "1 failure!"
    if marker not in result.stdout:
        raise SystemExit(f"{label}: expected {marker}:\n{result.stdout[-4000:]}")


def constant_time_contract(source: str) -> bool:
    before = "let mac_equal expected actual =\n"
    after = "\nlet hash value ="
    if source.count(before) != 1 or source.count(after) != 1:
        return False
    body = source.split(before, 1)[1].split(after, 1)[0]
    return ("Digestif.SHA256.equal expected supplied" in body
            and "String.equal" not in body
            and "String.starts_with" not in body)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="seuil-prelogin-seal-mutations-") as temp:
        tree = Path(temp) / "source"
        shutil.copytree(
            SOURCE, tree,
            ignore=shutil.ignore_patterns(
                ".git", "_build", "_opam", "node_modules", "__pycache__"
            ),
        )
        path = tree / IMPLEMENTATION
        original = path.read_text(encoding="utf-8")
        build(tree)
        if not constant_time_contract(original):
            raise SystemExit("baseline constant-time comparison contract failed")
        for _, _, _, index in CASES:
            if index is not None:
                case(tree, index, True, "baseline")
        for name, old, new, index in CASES:
            if original.count(old) != 1:
                raise SystemExit(f"{name}: expected exactly one mutation site")
            path.write_text(original.replace(old, new), encoding="utf-8")
            try:
                build(tree)
                if index is None:
                    case(tree, 2, True, name)
                    if constant_time_contract(path.read_text(encoding="utf-8")):
                        raise SystemExit(f"SURVIVED {name}: source gate accepted it")
                else:
                    case(tree, index, False, name)
            finally:
                path.write_text(original, encoding="utf-8")
            print(f"KILLED {name}")
    print(f"sealed-token mutation PASS: {len(CASES)} compiled and killed")


if __name__ == "__main__":
    main()
