#!/usr/bin/env python3
"""Check the finite clock and callback models with compiling removals."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / "node_modules/.bin/quint"
QUINT = str(LOCAL if LOCAL.is_file() else shutil.which("quint") or "quint")
CONFIG = ROOT / "tlc-runtime.json"


def command(*args: str) -> tuple[int, str]:
    result = subprocess.run(args, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False, timeout=300)
    return result.returncode, result.stdout


def check(label: str, *args: str) -> str:
    code, output = command(*args)
    if code:
        raise SystemExit(f"{label} failed:\n{output[-4000:]}")
    return output


def verify(model: Path, predicates: tuple[str, ...], steps: int, *,
           passes: bool, states: int | None = None) -> None:
    code, output = command(
        QUINT, "verify", str(model), "--backend=tlc", "--tlc-config",
        str(CONFIG), "--invariants", *predicates, "--max-steps", str(steps),
    )
    marker = "[ok] No violation found" if passes else "[violation] Found an issue"
    if (code == 0) != passes or marker not in output:
        raise SystemExit(f"{model.name} {predicates} unexpected:\n{output[-4000:]}")
    if states is not None and not re.search(
        rf"(?<!\d){states} distinct states found", output
    ):
        raise SystemExit(f"{model.name}: expected {states} states:\n{output[-4000:]}")


def mutation(source: Path, old: str, new: str, target: Path) -> Path:
    text = source.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit(f"{source.name}: expected one mutation site")
    target.write_text(text.replace(old, new), encoding="utf-8")
    check("compiling model mutation", QUINT, "typecheck", str(target))
    return target


def main() -> None:
    version = check("Quint version", QUINT, "--version").strip()
    if version != "0.32.0":
        raise SystemExit(f"expected Quint 0.32.0; got {version}")
    clock = ROOT / "clock_sample.qnt"
    callbacks = ROOT / "callback_guard.qnt"
    for model in (clock, callbacks):
        check("model typecheck", QUINT, "typecheck", str(model))
    verify(clock, ("candidateAcceptanceRequiresLiveAtSample",
                   "candidateAcceptanceRequiresLiveAtLock",
                   "acceptanceOnlyAfterUpdate"), 8, passes=True, states=30)
    for control in ("publicNeverAcceptsExpiredAtLock",
                    "candidateNeverAcceptsExpiredAtUpdate"):
        verify(clock, (control,), 8, passes=False)
    verify(callbacks, ("guardedAcceptanceNeedsLiveBeforeClock",
                       "guardedAcceptanceNeedsLiveAtSample",
                       "guardedChallengeAttemptRefused",
                       "guardedDeadlineAttemptRefused",
                       "guardedObserverAttemptRefused"),
           10, passes=True, states=104)
    for control in ("challengeUnguardedAcceptanceNeedsLiveBeforeClock",
                    "observerUnguardedAcceptanceNeedsLiveAtSample",
                    "deadlineUnguardedAcceptanceNeedsLiveAtSample",
                    "neverGuardedSuccess"):
        verify(callbacks, (control,), 10, passes=False)
    with tempfile.TemporaryDirectory(prefix="seuil-challenge-model-") as temp:
        directory = Path(temp)
        stale = mutation(clock, "stage: 3, decisionLive: s.live,",
                         "stage: 3, decisionLive: s.liveAtLock,",
                         directory / "stale_clock.qnt")
        verify(stale, ("candidateAcceptanceRequiresLiveAtSample",),
               8, passes=False)
        source = callbacks.read_text(encoding="utf-8")
        start = source.index("  action challengeClockAttemptsWrite")
        end = source.index("  action sample", start)
        action = source[start:end]
        old = "rowLive: if (s.guarded) s.rowLive else true"
        if action.count(old) != 1:
            raise SystemExit("callback mutation site is not unique")
        target = directory / "challenge_reentry.qnt"
        target.write_text(source[:start] + action.replace(old, "rowLive: true") +
                          source[end:], encoding="utf-8")
        check("compiling callback mutation", QUINT, "typecheck", str(target))
        verify(target, ("guardedAcceptanceNeedsLiveBeforeClock",),
               10, passes=False)
    print("challenge models PASS: 134 finite states, 8 predicates, "
          "6 reachability controls, 2 compiling mutations")


if __name__ == "__main__":
    main()
