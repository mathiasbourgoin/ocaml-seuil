#!/usr/bin/env python3
"""Exercise SQLite rollback faults and require compiling removals to fail."""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TEST = "id_store/test/rollback_quarantine.exe"
PRIORITY_TEST = "id_store/test/rollback_priority.exe"
GROUP = "rollback failure"
SHIM = "id_store/test/rollback_fault_shim.c"
CASES = (
    (0, ("SEUIL_TEST_FAIL_ROLLBACK",), "SEUIL_SHIM_ROLLBACK_REFUSED"),
    (1, ("SEUIL_TEST_FAIL_ROLLBACK", "SEUIL_TEST_FAIL_CLOSE"),
     "SEUIL_SHIM_CLOSE_REFUSED"),
    (2, ("SEUIL_TEST_AUTO_ROLLBACK_ERROR",),
     "SEUIL_SHIM_ROLLBACK_EXECUTED_ERROR"),
    (3, ("SEUIL_TEST_FALSE_ROLLBACK_SUCCESS",),
     "SEUIL_SHIM_ROLLBACK_FALSE_SUCCESS"),
    (4, ("SEUIL_TEST_FAIL_PROBE_BEGIN",),
     "SEUIL_SHIM_PROBE_BEGIN_REFUSED"),
    (5, ("SEUIL_TEST_FAIL_PROBE_CLEANUP",),
     "SEUIL_SHIM_PROBE_CLEANUP_REFUSED"),
    (6, (), "SEUIL_CLOCK_PRIMARY_TRIGGERED"),
    (7, ("SEUIL_TEST_FAIL_ROLLBACK", "SEUIL_TEST_INTERRUPT_CLOSE"),
     "SEUIL_SHIM_CLOSE_INTERRUPT"),
)


@dataclass(frozen=True)
class Mutation:
    name: str
    old: str
    new: str
    case: int
    assertion: str


MUTATIONS = (
    Mutation("failure-skips-quarantine",
             "      quarantine t;\n      match result with",
             "      (* No quarantine. *)\n      match result with",
             0, "owner handle closed after rollback failure"),
    Mutation("failed-close-loses-flag",
             "  t.quarantined <- true;",
             "  t.quarantined <- false;",
             1, "unsafe handle is quarantined after failed close"),
    Mutation("quarantine-check-ignored",
             "  else if t.quarantined && not allow_quarantined then",
             "  else if false then",
             1, "unsafe handle is quarantined after failed close"),
    Mutation("false-success-trusted",
             "    if transaction_ended t then result",
             "    if true then result",
             3, "false rollback success cannot retain a writer"),
    Mutation("automatic-rollback-needlessly-closed",
             "    if transaction_ended t then result",
             "    if false then result",
             2, "safe handle remains usable"),
    Mutation("failed-probe-begin-trusted",
             "    | _ -> Ok false) with",
             "    | _ -> Ok true) with",
             4, "unverified rollback cannot retain a writer"),
    Mutation("failed-probe-cleanup-trusted",
             '    | Sqlite3.Rc.OK -> Ok (Sqlite3.exec db "ROLLBACK" = Sqlite3.Rc.OK)',
             '    | Sqlite3.Rc.OK -> ignore (Sqlite3.exec db "ROLLBACK"); Ok true',
             5, "probe cleanup failure cannot retain a writer"),
    Mutation("ordinary-primary-escapes-cleanup",
             "  | e ->\n      quarantine t;\n      Error (Sqlite (Printexc.to_string e))",
             "  | e -> raise e",
             6, "ordinary primary remains typed"),
    Mutation("close-interrupt-swallowed",
             "  t.quarantined <- true;\n  ignore (close t)",
             "  t.quarantined <- true;\n  try ignore (close t) with Sys.Break | Out_of_memory -> ()",
             7, "close interrupt propagates"),
)


def run(cwd: Path, argv: list[str], env: dict[str, str] | None = None,
        timeout: int = 240) -> tuple[int, str]:
    try:
        result = subprocess.run(argv, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, check=False, timeout=timeout,
                                env={**os.environ, "ALCOTEST_COLOR": "never",
                                     **(env or {})})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"command failed: {argv}: {error}") from error
    return result.returncode, result.stdout


def require_ok(cwd: Path, argv: list[str], label: str) -> str:
    code, output = run(cwd, argv)
    if code:
        raise SystemExit(f"{label} failed (exit {code}):\n{output[-6000:]}")
    return output


def build(tree: Path) -> None:
    code, output = run(tree, ["dune", "build", "--root", str(tree), TEST])
    if code:
        raise SystemExit(f"NOT_COMPILED rollback test or source:\n{output[-6000:]}")


def build_priority(tree: Path) -> None:
    code, output = run(tree, ["dune", "build", "--root", str(tree), PRIORITY_TEST])
    if code:
        raise SystemExit(f"NOT_COMPILED priority test or source:\n{output[-6000:]}")


def priority_case(tree: Path) -> tuple[int, str]:
    return run(tree, [str(tree / "_build/default" / PRIORITY_TEST),
                      "test", "-v", "priority", "0"])


def test_case(tree: Path, shim: Path | None, index: int) -> tuple[int, str]:
    env: dict[str, str] = {}
    if shim is not None:
        env["LD_PRELOAD"] = str(shim)
        for key in CASES[index][1]:
            env[key] = "1"
    return run(tree, [str(tree / "_build/default" / TEST), "test", "-v",
                      GROUP, str(index)], env=env)


def main() -> None:
    require_ok(SOURCE, ["git", "rev-parse", "HEAD"], "source revision")
    if require_ok(SOURCE, ["git", "status", "--porcelain"],
                  "source status").strip():
        raise SystemExit("source checkout must be clean; this check archives HEAD")
    with tempfile.TemporaryDirectory(prefix="seuil-rollback-mutations-") as temporary:
        base = Path(temporary)
        tree = base / "source"
        tree.mkdir(mode=0o700)
        archive = base / "source.tar"
        require_ok(SOURCE, ["git", "archive", "--format=tar", "--output",
                            str(archive), "HEAD"], "archive source")
        require_ok(SOURCE, ["tar", "-xf", str(archive), "-C", str(tree)],
                   "extract source")
        archive.unlink()
        shim = base / "rollback_fault_shim.so"
        require_ok(tree, ["cc", "-std=c11", "-shared", "-fPIC", "-Wall",
                          "-Wextra", "-Werror", "-o", str(shim),
                          SHIM, "-ldl"], "build fault shim")
        build(tree)
        build_priority(tree)
        code, output = priority_case(tree)
        if code or "Test Successful" not in output:
            raise SystemExit(f"baseline priority case failed:\n{output[-6000:]}")
        code, output = test_case(tree, None, 0)
        if code == 0 or "FAIL owner handle closed after rollback failure" not in output:
            raise SystemExit("negative control: the test also passed without fault injection")
        for index, _, marker in CASES:
            code, output = test_case(tree, shim, index)
            if code or marker not in output or "Test Successful" not in output:
                raise SystemExit(f"baseline fault case {index} failed:\n{output[-6000:]}")
            print(f"WITNESS rollback case {index}", flush=True)
        path = tree / "id_store/connection.ml"
        for mutation in MUTATIONS:
            original = path.read_text(encoding="utf-8")
            if original.count(mutation.old) != 1:
                raise SystemExit(f"{mutation.name}: expected exactly one mutation site")
            path.write_text(original.replace(mutation.old, mutation.new),
                            encoding="utf-8")
            try:
                build(tree)
                code, output = test_case(tree, shim, mutation.case)
                expected = f"FAIL {mutation.assertion}"
                marker = CASES[mutation.case][2]
                if code == 0 or expected not in output.splitlines() or marker not in output:
                    raise SystemExit(f"SURVIVED {mutation.name}:\n{output[-6000:]}")
            finally:
                path.write_text(original, encoding="utf-8")
            print(f"KILLED {mutation.name}", flush=True)
        path = tree / "id_store/connection.ml"
        original = path.read_text(encoding="utf-8")
        old = "       | `Fatal fatal -> raise fatal"
        new = ("       | `Fatal fatal ->\n"
               "           (match !(t.clock_primary) with\n"
               "           | Some primary -> Foreign_primary.propagate primary\n"
               "           | None -> raise fatal)")
        if original.count(old) != 1:
            raise SystemExit("fatal-clock-priority: expected exactly one mutation site")
        path.write_text(original.replace(old, new), encoding="utf-8")
        try:
            build_priority(tree)
            code, output = priority_case(tree)
            if (code == 0 or
                    "FAIL fatal wins over captured clock primary" not in output.splitlines()):
                raise SystemExit(f"SURVIVED fatal-clock-priority:\n{output[-6000:]}")
        finally:
            path.write_text(original, encoding="utf-8")
        print("KILLED fatal-clock-priority", flush=True)
        for name, old, new, case, assertion in (
            ("ordinary-primary-arm-removed",
             "           | Some primary -> Foreign_primary.propagate primary",
             "           | Some _ -> result",
             1, "ordinary result retains captured primary"),
            ("out-of-memory-classified-ordinary",
             "         | exception (Sys.Break | Out_of_memory as fatal) -> `Fatal fatal",
             "         | exception (Sys.Break as fatal) -> `Fatal fatal",
             2, "out of memory wins over captured clock primary"),
        ):
            original = path.read_text(encoding="utf-8")
            if original.count(old) != 1:
                raise SystemExit(f"{name}: expected exactly one mutation site")
            path.write_text(original.replace(old, new), encoding="utf-8")
            try:
                build_priority(tree)
                code, output = run(tree, [str(tree / "_build/default" / PRIORITY_TEST),
                                          "test", "-v", "priority", str(case)])
                if code == 0 or f"FAIL {assertion}" not in output.splitlines():
                    raise SystemExit(f"SURVIVED {name}:\n{output[-6000:]}")
            finally:
                path.write_text(original, encoding="utf-8")
            print(f"KILLED {name}", flush=True)
    print(f"rollback code mutations PASS: {len(MUTATIONS) + 3} compiled and killed",
          flush=True)


if __name__ == "__main__":
    main()
