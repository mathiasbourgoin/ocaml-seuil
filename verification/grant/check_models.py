#!/usr/bin/env python3
"""Check the finite grant models, their reachability controls and mutations."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parent
TLC_CONFIG = ROOT / "tlc-runtime.json"
LOCAL_QUINT = ROOT / "node_modules/.bin/quint"
QUINT = str(LOCAL_QUINT if LOCAL_QUINT.is_file() else shutil.which("quint") or "quint")
RUN_DIRECTORY = ROOT


def command(*args: str, timeout: int = 300) -> tuple[int, str]:
    try:
        result = subprocess.run(args, cwd=RUN_DIRECTORY, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"command failed: {args[1:]}: {error}") from error
    return result.returncode, result.stdout


def require_ok(label: str, *args: str) -> str:
    code, output = command(*args)
    if code != 0:
        raise SystemExit(f"{label} failed:\n{output}")
    return output


def verify(model: Path, invariants: tuple[str, ...], steps: int,
           *, backend: str = "tlc", must_pass: bool = True,
           state_count: str | None = None) -> None:
    args = [QUINT, "verify", str(model), f"--backend={backend}",
            "--apalache-version=0.56.1"]
    if backend == "tlc":
        args += ["--tlc-config", str(TLC_CONFIG)]
    args += ["--invariants", *invariants, "--max-steps", str(steps)]
    code, output = command(*args)
    if must_pass:
        good = code == 0 and "[ok] No violation found" in output
        if state_count is not None:
            good = good and re.search(r"(?<!\d)" + re.escape(state_count), output) is not None
    else:
        good = code != 0 and "[violation] Found an issue" in output
    if not good:
        raise SystemExit(f"{model.name}: {backend} {invariants} gave an unexpected result:\n{output}")


def mutated(path: Path, old: str, new: str, target: Path) -> Path:
    source = path.read_text(encoding="utf-8")
    if source.count(old) != 1:
        raise SystemExit(f"{path.name}: mutation site occurred {source.count(old)} times")
    target.write_text(source.replace(old, new), encoding="utf-8")
    require_ok("compiling model mutation", QUINT, "typecheck", str(target))
    return target


def main() -> None:
    version = require_ok("Quint version", QUINT, "--version").strip()
    if version != "0.32.0":
        raise SystemExit(f"expected Quint 0.32.0, got {version}")
    issuance = ROOT / "issuance.qnt"
    outcomes = ROOT / "outcomes.qnt"
    for model in (issuance, outcomes):
        require_ok("model typecheck", QUINT, "typecheck", str(model))

    verify(issuance, ("grantRequiresCurrentFacts", "noWriteOnDenial",
                      "oneWriteOnGrant", "noIssueAfterExpiry"), 10,
           state_count="256 distinct states found")
    for control in ("neverIssues", "neverRefusesExpired"):
        verify(issuance, (control,), 10, must_pass=False)

    positive = ("checkedSecretHasDurableRow", "checkedDenialHasNoDurableRow",
                "checkedCommitFailureHasNoSecret", "checkedNestedHasNoSecret",
                "noEarlySecret")
    verify(outcomes, positive, 7, state_count="75 distinct states found")
    verify(outcomes, positive, 7, backend="apalache")
    for control in ("noLegacySilentPhantom", "noLegacyDeniedRow",
                    "noUncheckedCommitPhantom", "noUncheckedNestedPhantom",
                    "noCheckedSuccess"):
        verify(outcomes, (control,), 7, must_pass=False)

    with tempfile.TemporaryDirectory(prefix="seuil-grant-model-") as temporary:
        directory = Path(temporary)
        stale = mutated(issuance, "s.eligibleNow and s.notExcluded",
                        "true and s.notExcluded", directory / "stale.qnt")
        verify(stale, ("noIssueAfterExpiry",), 10, must_pass=False)
        hidden_commit = mutated(
            outcomes,
            "s.fault == 0\n        else s.fault == 0 or s.fault == 1 or s.fault == 3 or s.fault == 4",
            "s.fault == 0 or s.fault == 3\n        else s.fault == 0 or s.fault == 1 or s.fault == 3 or s.fault == 4",
            directory / "hidden_commit.qnt")
        verify(hidden_commit, ("checkedCommitFailureHasNoSecret",), 7,
               must_pass=False)
        retained = mutated(outcomes, "else s.fault == 0,\n      txReportedOk",
                           "else s.fault == 0 or s.fault == 2,\n      txReportedOk",
                           directory / "retained.qnt")
        verify(retained, ("checkedDenialHasNoDurableRow",), 7, must_pass=False)

    print("grant models PASS: 331 finite states, 9 predicates, 7 reachability controls, 3 compiling mutations")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="seuil-grant-check-") as temporary:
        RUN_DIRECTORY = Path(temporary)
        main()
