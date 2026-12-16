#!/usr/bin/env python3
"""Check the finite Guard role model and compiling negative controls."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODEL = ROOT / "role_matrix.qnt"
CONFIG = ROOT / "tlc-runtime.json"
SERVER_ENDPOINT = f"localhost:{20000 + os.getpid() % 30000}"
INVARIANTS = (
    "inputsFrozen",
    "ineligibleDenied",
    "exclusionDenied",
    "unclassifiedDenied",
    "grantedRoleSufficient",
    "decisionExact",
    "reasonExact",
    "effectiveIsMaxSource",
    "eligibilityFirst",
    "exclusionSecond",
    "roleStageOnlyAfterGates",
    "noRoleBeforeStage",
    "noDecisionBeforeTerminal",
    "containerNeverLowered",
    "adminNeverLowered",
)
NEGATIVE = (
    ("valid-grant-reachable", (), "noGrant"),
    ("container-only-grant-reachable", (), "noContainerOnlyGrant"),
    ("resource-only-grant-reachable", (), "noResourceOnlyGrant"),
    ("administrator-only-grant-reachable", (), "noAdminOnlyGrant"),
    ("tie-grant-reachable", (), "noTieGrant"),
    ("insufficient-role-denial-reachable", (), "noInsufficientDenial"),
    ("eligibility-bypass", (
        ("phase: (if (s.eligible) 1 else 3)", "phase: 1", 1),
        ("reason: (if (s.eligible) -1 else 1)", "reason: -1", 1),
    ), ("eligibilityFirst", "ineligibleDenied")),
    ("exclusion-bypass", (
        ("phase: (if (s.excluded) 3 else 2)", "phase: 2", 1),
        ("reason: (if (s.excluded) 2 else -1)", "reason: -1", 1),
    ), ("exclusionSecond", "exclusionDenied")),
    ("unclassified-authorized",
     (("granted: s.required != -1 and resolvedRole != -1 and\n"
       "                    rank(resolvedRole) >= rank(s.required)",
       "granted: resolvedRole != -1 and\n"
       "                    (s.required == -1 or rank(resolvedRole) >= rank(s.required))", 1),),
     ("unclassifiedDenied", "grantedRoleSufficient")),
    ("resource-lowers-container",
     (("val resolvedRole = higher(effectiveContainer, s.resource)",
       "val resolvedRole = if (s.resource != -1) s.resource else effectiveContainer", 1),),
     "containerNeverLowered"),
    ("fabricated-top-role",
     (("val resolvedRole = higher(effectiveContainer, s.resource)",
       "val resolvedRole = if (s.rank0 >= s.rank1 and s.rank0 >= s.rank2) 0 "
       "else if (s.rank1 >= s.rank2) 1 else 2", 1),),
     "effectiveIsMaxSource"),
    ("administrator-raise-dropped",
     (("val effectiveContainer = if (s.admin) higher(s.container, 2) else s.container",
       "val effectiveContainer = s.container", 1),),
     "adminNeverLowered"),
    ("resource-raise-dropped",
     (("val resolvedRole = higher(effectiveContainer, s.resource)",
       "val resolvedRole = effectiveContainer", 1),),
     "decisionExact"),
    ("strict-required-role",
     (("rank(resolvedRole) >= rank(s.required)",
       "rank(resolvedRole) > rank(s.required)", 2),),
     "decisionExact"),
    ("gate-order-swapped", ((
        "action checkEligibility = all {\n"
        "    s.phase == 0,\n"
        "    s' = { ...s, phase: (if (s.eligible) 1 else 3),\n"
        "           reason: (if (s.eligible) -1 else 1) }\n"
        "  }\n"
        "  action checkExclusion = all {\n"
        "    s.phase == 1,\n"
        "    s' = { ...s, phase: (if (s.excluded) 3 else 2),\n"
        "           reason: (if (s.excluded) 2 else -1) }\n"
        "  }",
        "action checkEligibility = all {\n"
        "    s.phase == 0,\n"
        "    s' = { ...s, phase: (if (s.excluded) 3 else 1),\n"
        "           reason: (if (s.excluded) 2 else -1) }\n"
        "  }\n"
        "  action checkExclusion = all {\n"
        "    s.phase == 1,\n"
        "    s' = { ...s, phase: (if (s.eligible) 2 else 3),\n"
        "           reason: (if (s.eligible) -1 else 1) }\n"
        "  }", 1),), ("eligibilityFirst", "reasonExact")),
    ("rank-collapse", (("else if (role == 1) s.rank1",
                         "else if (role == 1) s.rank2", 1),),
     "decisionExact"),
    ("early-role-resolution", (("reason: (if (s.eligible) -1 else 1) }",
                                "reason: (if (s.eligible) -1 else 1), effective: resolvedRole }", 1),),
     "noRoleBeforeStage"),
    ("premature-decision", (("reason: -1 }", "reason: 4 }", 1),),
     "noDecisionBeforeTerminal"),
    ("role-stage-flag-dropped", (("effective: resolvedRole, roleChecked: true",
                                  "effective: resolvedRole, roleChecked: false", 1),),
     "roleStageOnlyAfterGates"),
    ("admin-input-flipped", (("reason: (if (s.eligible) -1 else 1) }",
                              "reason: (if (s.eligible) -1 else 1), admin: not(s.admin) }", 1),),
     "inputsFrozen"),
)


def command(quint: str, *args: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run((quint, *args), cwd=ROOT, capture_output=True,
                              text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Quint command failed: {args}: {error}") from error


def require_typecheck(quint: str, model: Path, label: str) -> None:
    result = command(quint, "typecheck", str(model))
    if result.returncode:
        raise SystemExit(f"{label} did not typecheck:\n" +
                         (result.stdout + result.stderr)[-3000:])


def verify(quint: str, model: Path, config: Path, label: str,
           invariant: tuple[str, ...], backend: str, *, must_hold: bool,
           log_dir: Path, allow_initial_violation: bool = False) -> str:
    argv = ["verify", str(model), "--backend=" + backend,
            "--server-endpoint", SERVER_ENDPOINT]
    if backend == "tlc":
        argv += ["--tlc-config", str(config)]
    argv += ["--invariants", *invariant, "--max-steps", "4"]
    result = command(quint, *argv)
    output = result.stdout + result.stderr
    if must_hold:
        if result.returncode or "[ok] No violation found" not in output:
            raise SystemExit(f"{label} did not hold:\n" + output[-3000:])
    elif backend == "tlc" and (result.returncode == 0 or
          "Error: Invariant q_inv is violated" not in output or
          "[violation] Found an issue" not in output or
          "error: found a counterexample" not in output or
          "deadlock" in output.casefold() or
          "runtime error" in output.casefold()):
        raise SystemExit(f"{label} did not produce a counterexample:\n" +
                         output[-3000:])
    elif backend == "apalache" and (result.returncode == 0 or
                                    "[violation] Found an issue" not in output):
        raise SystemExit(f"{label} did not produce an Apalache counterexample:\n" +
                         output[-3000:])
    if backend == "tlc" and "Finished computing initial states: 13824 distinct states" not in output:
        if not (allow_initial_violation and
                "Error: Invariant q_inv is violated by the initial state" in output):
            raise SystemExit(f"{label}: initial-state scope changed")
    (log_dir / f"guard-role-matrix-{label}.log").write_text(output,
                                                         encoding="utf-8")
    return output


def main() -> None:
    quint = str(ROOT / "node_modules/.bin/quint")
    version = command(quint, "--version")
    if version.returncode or version.stdout.strip() != "0.32.0":
        raise SystemExit("Guard model requires Quint 0.32.0")
    source_bytes = MODEL.read_bytes()
    config_bytes = CONFIG.read_bytes()
    checker_bytes = Path(__file__).read_bytes()
    source = source_bytes.decode("utf-8")
    with tempfile.TemporaryDirectory(prefix="guard-role-model-") as temporary:
        log_dir = Path(temporary)
        base = Path(temporary) / "guard-role-matrix.qnt"
        base.write_bytes(source_bytes)
        config = Path(temporary) / "tlc-runtime.json"
        config.write_bytes(config_bytes)
        require_typecheck(quint, base, "Guard role model")
        tlc = verify(quint, base, config, "tlc", INVARIANTS, "tlc",
                     must_hold=True, log_dir=log_dir)
        for marker in ("TLC2 Version 2.19",):
            if marker not in tlc:
                raise SystemExit(f"Guard role model scope or tool changed: missing {marker}")
        if not re.search(r"(?m)^\d+ states generated, 38016 distinct states found, 0 states left on queue\.$", tlc):
            raise SystemExit("Guard role model reachable-state count changed")
        apalache = verify(quint, base, config, "apalache", INVARIANTS,
                          "apalache", must_hold=True, log_dir=log_dir)
        if "APALACHE version: 0.56.1" not in apalache:
            raise SystemExit("Guard role model Apalache version changed")
        for label, replacements, invariant in NEGATIVE:
            candidate = source
            for old, new, count in replacements:
                if candidate.count(old) != count:
                    raise SystemExit(f"{label}: mutation target count changed")
                candidate = candidate.replace(old, new)
            path = Path(temporary) / f"{label}.qnt"
            path.write_text(candidate, encoding="utf-8")
            require_typecheck(quint, path, label)
            names = (invariant,) if isinstance(invariant, str) else invariant
            for name in names:
                check_label = label if len(names) == 1 else label + "-" + name
                verify(quint, path, config, check_label, (name,), "tlc",
                       must_hold=False, log_dir=log_dir,
                       allow_initial_violation=label == "premature-decision")
            if label == "rank-collapse":
                verify(quint, path, config, label + "-all-invariants", INVARIANTS,
                       "tlc", must_hold=False, log_dir=log_dir)
                verify(quint, path, config, label + "-apalache", ("decisionExact",),
                       "apalache", must_hold=False, log_dir=log_dir)
    witnesses = sum(not replacements for _, replacements, _ in NEGATIVE)
    mutants = len(NEGATIVE) - witnesses
    print(f"GUARD_ROLE_MATRIX_PASS: 13824 inputs, 38016 states, "
          f"{len(INVARIANTS)} invariants, {witnesses} reachability controls, "
          f"{mutants} compiling mutant checks, TLC + Apalache")
    print(f"model SHA-256: {hashlib.sha256(source_bytes).hexdigest()}")
    print(f"TLC config SHA-256: {hashlib.sha256(config_bytes).hexdigest()}")
    print(f"checker SHA-256: {hashlib.sha256(checker_bytes).hexdigest()}")


if __name__ == "__main__":
    main()
