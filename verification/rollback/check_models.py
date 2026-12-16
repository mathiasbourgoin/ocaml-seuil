#!/usr/bin/env python3
"""Check a finite rollback/quarantine abstraction and its deliberate removals."""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "rollback.qnt"
OUTPUT = ROOT.parents[1] / "_build/rollback-model"
MUTANTS = OUTPUT / "mutants"
LOCAL_QUINT = ROOT / "node_modules/.bin/quint"
QUINT = str(LOCAL_QUINT if LOCAL_QUINT.is_file()
            else shutil.which("quint") or "quint")
POSITIVE = (
    "activeFailureCannotReuse", "unknownFailureCannotReuse",
    "falseSuccessCannotReuse",
    "successfulRollbackCanReuse", "automaticRollbackCanReuse",
    "noActiveUnquarantinedFailure", "noActiveUnquarantinedSuccess",
)
NEGATIVE = (
    ("noActiveFailure", 1),
    ("noAutomaticRollback", 2),
    ("noUnknownState", 3),
    ("noFalseSuccess", 4),
)


def endpoint() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{listener.getsockname()[1]}"


def run(argv: list[str], log: Path | None = None) -> tuple[int, str]:
    result = subprocess.run(argv, cwd=OUTPUT, text=True, capture_output=True,
                            timeout=120, check=False)
    output = result.stdout + result.stderr
    if log is not None:
        log.write_text(output)
    return result.returncode, output


def verify(path: Path, invariant: tuple[str, ...], log: Path,
           backend: str = "tlc") -> tuple[int, str]:
    argv = [QUINT, "verify", str(path), f"--backend={backend}",
            "--apalache-version=0.56.1",
            "--server-endpoint", endpoint()]
    if backend == "tlc":
        argv += ["--tlc-config", str(ROOT / "tlc-runtime.json")]
    argv += ["--invariants", *invariant, "--max-steps", "8"]
    return run(argv, log)


def terminal(output: str) -> str:
    states = re.findall(r"State \d+:.*?\ns = \[(.*?)\]", output, re.S)
    if not states:
        raise SystemExit("rollback counterexample has no state")
    return states[-1]


def counterexample(name: str, mode: int) -> None:
    code, output = verify(SOURCE, (name,), OUTPUT / f"sqlite-rollback-{name}.log")
    if code == 0 or "[violation] Found an issue" not in output:
        raise SystemExit(f"{name}: expected counterexample is absent")
    final = terminal(output)
    if f"mode |-> {mode}" not in final or "phase |-> 5" not in final:
        raise SystemExit(f"{name}: wrong terminal witness: {final}")


def mutant(name: str, old: str, new: str, invariant: str) -> None:
    source = SOURCE.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"{name}: mutation site is not unique")
    path = MUTANTS / f"{name}.qnt"
    path.write_text(source.replace(old, new, 1))
    code, output = run([QUINT, "typecheck", str(path)])
    if code:
        raise SystemExit(f"{name}: mutation did not typecheck: {output[-1500:]}")
    code, output = verify(path, (invariant,),
                          OUTPUT / f"sqlite-rollback-mutant-{name}.log")
    if code == 0 or "[violation] Found an issue" not in output:
        raise SystemExit(f"{name}: compiling mutation survived {invariant}")


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    MUTANTS.mkdir(parents=True, exist_ok=True)
    code, version = run([QUINT, "--version"])
    if code or version.strip() != "0.32.0":
        raise SystemExit(f"unexpected Quint version: {version.strip()}")
    code, output = run([QUINT, "typecheck", str(SOURCE)])
    if code:
        raise SystemExit(f"rollback model did not typecheck: {output[-1500:]}")
    code, output = verify(SOURCE, POSITIVE,
                          OUTPUT / "sqlite-rollback-positive-tlc.log")
    if (code or "30 distinct states found" not in output or
            "[ok] No violation found" not in output):
        raise SystemExit("rollback TLC graph or verdict changed")
    code, output = verify(SOURCE, POSITIVE,
                          OUTPUT / "sqlite-rollback-positive-apalache.log",
                          backend="apalache")
    if code or "[ok] No violation found" not in output:
        raise SystemExit("rollback Apalache gate failed")
    for name, mode in NEGATIVE:
        counterexample(name, mode)
    mutant("quarantine-skipped",
           "quarantined: not(s.probeEnded)",
           "quarantined: false",
           "activeFailureCannotReuse")
    mutant("unknown-treated-safe",
           "quarantined: not(s.probeEnded)",
           "quarantined: not(s.probeEnded) and s.mode != 3",
           "unknownFailureCannotReuse")
    mutant("false-success-trusted",
           "quarantined: not(s.probeEnded)",
           "quarantined: s.rollbackFailed and not(s.probeEnded)",
           "falseSuccessCannotReuse")
    mutant("later-sql-ignores-quarantine",
           "laterSqlAllowed: not(s.quarantined)",
           "laterSqlAllowed: true", "activeFailureCannotReuse")
    mutant("auto-rollback-quarantined",
           "quarantined: not(s.probeEnded)",
           "quarantined: not(s.probeEnded) or s.mode == 2",
           "automaticRollbackCanReuse")
    print("SQLite rollback quarantine: 30 states, seven properties under TLC "
          "and Apalache, four reachable controls, five compiling model mutations")


if __name__ == "__main__":
    main()
