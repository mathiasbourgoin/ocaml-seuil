#!/usr/bin/env python3
"""Check a finite Guard description model and regenerate its four ITF paths."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
MODEL = ROOT / "description_replay.qnt"
CONFIG = ROOT / "tlc-runtime.json"
LOCAL = ROOT / "node_modules/.bin/quint"
QUINT = str(LOCAL if LOCAL.is_file() else shutil.which("quint") or "quint")
NAMES = {
    "identity": ("initIdentity", "callbackMutates", "publishDecision", 0),
    "required": ("initRequired", "callbackMutates", "publishDecision", 1),
    "administrator": ("initAdministrator", "callbackMutates", "publishDecision", 2),
    "container": ("initContainer", "callbackMutates", "publishDecision", 3),
}
INT_FIELDS = ("scenario", "phase", "snapSubject", "snapResource",
              "snapContainer", "snapRequired", "liveSubject", "liveResource",
              "liveContainer", "liveRequired", "held", "witnessSubject",
              "witnessResource")
BOOL_FIELDS = ("snapAdministrator", "liveAdministrator", "accepted")
INVARIANTS = ("decisionExact", "roleExact", "witnessMatchesSnapshot",
              "denialHasNoWitness", "snapshotFrozen", "mutationReached")
MUTATIONS = (
    ("late-required-role",
     "val grantFromSnapshot = effectiveFromSnapshot >= s.snapRequired and\n"
     "                          s.snapRequired != -1",
     "val grantFromSnapshot = effectiveFromSnapshot >= s.liveRequired and\n"
     "                          s.liveRequired != -1", "decisionExact"),
    ("late-administrator",
     "if (s.snapAdministrator) 2 else roleFromSnapshot",
     "if (s.liveAdministrator) 2 else roleFromSnapshot", "decisionExact"),
    ("late-container", "s.snapContainer == 1",
     "s.liveContainer == 1", "roleExact"),
    ("late-witness-subject",
     "witnessSubject: (if (grantFromSnapshot) s.snapSubject else -1),",
     "witnessSubject: (if (grantFromSnapshot) s.liveSubject else -1),",
     "witnessMatchesSnapshot"),
    ("late-witness-resource",
     "witnessResource: (if (grantFromSnapshot) s.snapResource else -1) }",
     "witnessResource: (if (grantFromSnapshot) s.liveResource else -1) }",
     "witnessMatchesSnapshot"),
    ("missing-identity-mutation",
     "liveSubject: (if (s.scenario == 0) 1 else s.liveSubject),",
     "liveSubject: s.liveSubject,", "mutationReached"),
    ("missing-resource-mutation",
     "liveResource: (if (s.scenario == 0) 1 else s.liveResource),",
     "liveResource: s.liveResource,", "mutationReached"),
    ("missing-required-mutation",
     "liveRequired: (if (s.scenario == 1) 0 else s.liveRequired),",
     "liveRequired: s.liveRequired,", "mutationReached"),
    ("missing-administrator-mutation",
     "liveAdministrator: (if (s.scenario == 2) true else s.liveAdministrator) }",
     "liveAdministrator: s.liveAdministrator }", "mutationReached"),
    ("missing-container-mutation",
     "liveContainer: (if (s.scenario == 3) 1 else s.liveContainer),",
     "liveContainer: s.liveContainer,", "mutationReached"),
    ("witness-on-denial",
     "witnessResource: (if (grantFromSnapshot) s.snapResource else -1) }",
     "witnessResource: 0 }", "denialHasNoWitness"),
    ("subject-witness-on-denial",
     "witnessSubject: (if (grantFromSnapshot) s.snapSubject else -1),",
     "witnessSubject: 0,", "denialHasNoWitness"),
    ("false-denial", "accepted: grantFromSnapshot,",
     "accepted: false,", "decisionExact"),
    ("snapshot-changed",
     "liveRequired: (if (s.scenario == 1) 0 else s.liveRequired),",
     "snapRequired: 0,\n      liveRequired: (if (s.scenario == 1) 0 else s.liveRequired),",
     "snapshotFrozen"),
)


def command(*args: str, timeout: int = 120) -> str:
    result = subprocess.run(args, cwd=PROJECT, text=True, capture_output=True,
                            check=False, timeout=timeout)
    output = result.stdout + result.stderr
    if result.returncode:
        raise ValueError(f"command failed {args}:\n{output[-3000:]}")
    return output


def verify(model: Path, predicates: tuple[str, ...], *, holds: bool,
           state_count: int | None = None) -> None:
    result = subprocess.run(
        (QUINT, "verify", str(model), "--backend=tlc", "--tlc-config",
         str(CONFIG), "--invariants", *predicates, "--max-steps", "3"),
        cwd=PROJECT, text=True, capture_output=True, check=False, timeout=120)
    output = result.stdout + result.stderr
    marker = "[ok] No violation found" if holds else "[violation] Found an issue"
    if (result.returncode == 0) != holds or marker not in output:
        raise ValueError(f"model verdict differs for {predicates}:\n{output[-3000:]}")
    if state_count is not None and not re.search(
            rf"(?<!\d){state_count} distinct states found", output):
        raise ValueError(f"expected {state_count} reachable states")


def scalar(name: str, value: object) -> int | bool:
    if name in BOOL_FIELDS:
        if type(value) is not bool:
            raise ValueError(f"{name} must be Boolean")
        return value
    if not isinstance(value, dict) or set(value) != {"#bigint"}:
        raise ValueError(f"{name} must be an ITF bigint")
    encoded = value["#bigint"]
    if not isinstance(encoded, str) or not re.fullmatch(
            r"0|[1-9][0-9]*|-[1-9][0-9]*", encoded):
        raise ValueError(f"{name} has malformed ITF bigint")
    return int(encoded)


def loads_unique(source: str) -> dict:
    def object_pairs(pairs: list[tuple[str, object]]) -> dict:
        value = {}
        for name, field in pairs:
            if name in value:
                raise ValueError(f"duplicate ITF key: {name}")
            value[name] = field
        return value

    result = json.loads(source, object_pairs_hook=object_pairs)
    if not isinstance(result, dict):
        raise ValueError("trace is not an object")
    return result


def canonical(trace: dict) -> tuple:
    if not isinstance(trace, dict):
        raise ValueError("trace is not an object")
    if set(trace) != {"#meta", "vars", "states"}:
        raise ValueError("top-level ITF fields differ")
    meta = trace.get("#meta")
    if (not isinstance(meta, dict) or
            set(meta) != {"format", "format-description", "source",
                          "status", "description", "timestamp"} or
            meta.get("format") != "ITF" or
            meta.get("source") != "verification/guard/description_replay.qnt" or
            meta.get("status") != "ok"):
        raise ValueError("trace format, source or status differs")
    if trace.get("vars") != ["s", "mbt::actionTaken", "mbt::nondetPicks"]:
        raise ValueError("trace variable inventory differs")
    states = trace.get("states")
    if not isinstance(states, list) or len(states) != 3:
        raise ValueError("trace must contain initial, callback and result states")
    fields = set(INT_FIELDS) | set(BOOL_FIELDS)
    result = []
    for index, state in enumerate(states):
        if (not isinstance(state, dict) or
                set(state) != {"#meta", "mbt::actionTaken", "mbt::nondetPicks", "s"} or
                state["#meta"] != {"index": index} or
                state["mbt::nondetPicks"] != {} or
                not isinstance(state["mbt::actionTaken"], str)):
            raise ValueError("trace step metadata differs")
        row = state["s"]
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError("trace projection differs")
        result.append((state["mbt::actionTaken"],
                       tuple(scalar(name, row[name]) for name in
                             (*INT_FIELDS, *BOOL_FIELDS))))
    return tuple(result)


def main() -> None:
    if command(QUINT, "--version").strip() != "0.32.0":
        raise ValueError("Guard replay requires Quint 0.32.0")
    command(QUINT, "typecheck", str(MODEL))
    verify(MODEL, INVARIANTS, holds=True, state_count=12)
    for control in ("noIdentity", "noRequired", "noAdministrator", "noContainer"):
        verify(MODEL, (control,), holds=False)
    source = MODEL.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="seuil-guard-description-") as temp:
        directory = Path(temp)
        for label, old, new, invariant in MUTATIONS:
            if source.count(old) != 1:
                raise ValueError(f"{label}: mutation anchor differs")
            mutant = directory / f"{label}.qnt"
            mutant.write_text(source.replace(old, new), encoding="utf-8")
            command(QUINT, "typecheck", str(mutant))
            verify(mutant, (invariant,), holds=False)
        command(QUINT, "run", str(MODEL.relative_to(PROJECT)),
                "--backend=typescript", "--seed", "41", "--mbt",
                "--max-steps", "2", "--max-samples", "1000",
                "--n-traces", "1000", "--out-itf",
                str(directory / "trace_{seq}.itf.json"))
        generated_files = list(directory.glob("trace_*.itf.json"))
        if len(generated_files) != 1000:
            raise ValueError("Quint generated fewer than 1000 traces")
        generated = {canonical(loads_unique(path.read_text(encoding="utf-8")))
                     for path in generated_files}
        expected_paths = {value[:3] for value in NAMES.values()}
        if {tuple(row[0] for row in trace) for trace in generated} != expected_paths:
            raise ValueError("Quint action path inventory differs")
        committed_files = {path.name.removesuffix(".itf.json")
                           for path in (ROOT / "traces").glob("*.itf.json")}
        if committed_files != set(NAMES):
            raise ValueError("committed Guard trace inventory differs")
        committed = {name: loads_unique((ROOT / "traces" / f"{name}.itf.json").read_text(encoding="utf-8"))
                     for name in NAMES}
        for name, trace in committed.items():
            rows = canonical(trace)
            action0, action1, action2, scenario = NAMES[name]
            if (tuple(row[0] for row in rows) != (action0, action1, action2) or
                    rows[0][1][0] != scenario or rows not in generated):
                raise ValueError(f"{name}: committed trace was not regenerated")
        corrupt = copy.deepcopy(committed["identity"])
        corrupt["states"][2]["s"]["witnessSubject"] = {"#bigint": "1"}
        duplicate_index = copy.deepcopy(committed["required"])
        duplicate_index["states"][2]["#meta"]["index"] = 1
        false_status = copy.deepcopy(committed["container"])
        false_status["#meta"]["status"] = "error"
        extra_meta = copy.deepcopy(committed["identity"])
        extra_meta["#meta"]["unchecked"] = True
        noncanonical = copy.deepcopy(committed["identity"])
        noncanonical["states"][2]["s"]["witnessSubject"] = {"#bigint": "00"}
        duplicated = (ROOT / "traces" / "identity.itf.json").read_text(encoding="utf-8")
        duplicated = duplicated.replace('"vars":', '"vars":[],"vars":', 1)
        try:
            loads_unique(duplicated)
        except ValueError:
            pass
        else:
            raise ValueError("duplicate ITF key was accepted")
        for name, trace in (("identity", corrupt), ("required", duplicate_index),
                            ("identity", committed["required"]),
                            ("container", false_status),
                            ("identity", extra_meta),
                            ("identity", noncanonical)):
            try:
                rows = canonical(trace)
                action0, action1, action2, scenario = NAMES[name]
                if (tuple(row[0] for row in rows) != (action0, action1, action2) or
                        rows[0][1][0] != scenario or rows not in generated):
                    raise ValueError("trace differs")
            except ValueError:
                pass
            else:
                raise ValueError("deliberately defective trace was accepted")
    print("Guard description replay PASS: 12 states, 6 invariants, "
          "4 reachability controls, 14 compiling model mutations, "
          "4 generated paths, 7 corruptions refused")


if __name__ == "__main__":
    main()
