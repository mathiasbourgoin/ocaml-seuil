#!/usr/bin/env python3
"""Build Guard description removals and require the focused test to kill each."""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TARGET = "test/guard_description_snapshot.exe"


@dataclass(frozen=True)
class Mutation:
    name: str
    old: str
    new: str
    case: int
    marker: str


MUTATIONS = (
    Mutation("witness-subject-reread",
             "granted_to = description.subject_id; granted_on = description.resource_id",
             "granted_to = S.id request.subject; granted_on = description.resource_id",
             0, "witness subject"),
    Mutation("witness-resource-reread",
             "granted_to = description.subject_id; granted_on = description.resource_id",
             "granted_to = description.subject_id; granted_on = R.id request.resource",
             0, "witness resource"),
    Mutation("required-role-reread",
             "match (description.required_role, effective) with",
             "match (R.required_role request.resource, effective) with",
             1, "initial classification cannot be downgraded"),
    Mutation("administrator-reread",
             "if description.global_administrator then",
             "if S.is_global_administrator request.subject then",
             2, "later administrator flag cannot raise this decision"),
    Mutation("container-reread",
             "request.roles description.subject_id description.container_id",
             "request.roles description.subject_id (R.container request.resource)",
             3, "later container cannot supply a role"),
    Mutation("container-lookup-subject-reread",
             "request.roles description.subject_id description.container_id",
             "request.roles (S.id request.subject) description.container_id",
             0, "lookup keys"),
    Mutation("eligibility-subject-reread",
             "request.eligible description.subject_id description.resource_id",
             "request.eligible (S.id request.subject) description.resource_id",
             5, "eligible keys"),
    Mutation("eligibility-resource-reread",
             "request.eligible description.subject_id description.resource_id",
             "request.eligible description.subject_id (R.id request.resource)",
             5, "eligible keys"),
    Mutation("exclusion-subject-reread",
             "request.excluded description.subject_id description.resource_id",
             "request.excluded (S.id request.subject) description.resource_id",
             0, "lookup keys"),
    Mutation("exclusion-resource-reread",
             "request.excluded description.subject_id description.resource_id",
             "request.excluded description.subject_id (R.id request.resource)",
             0, "lookup keys"),
    Mutation("resource-role-subject-reread",
             "request.resource_role description.subject_id description.resource_id",
             "request.resource_role (S.id request.subject) description.resource_id",
             0, "lookup keys"),
    Mutation("resource-role-resource-reread",
             "request.resource_role description.subject_id description.resource_id",
             "request.resource_role description.subject_id (R.id request.resource)",
             0, "lookup keys"),
    Mutation("issuance-redescribes",
             "match (try decide_described ~now request description with _ -> Error Denied) with",
             "match decide ~now request with",
             4, "grant uses the prechecked classification"),
    Mutation("grant-required-role-reread",
             "requires_administrative_role description\n            &&",
             "requires_administrative_role { description with required_role = R.required_role request.resource }\n            &&",
             6, "precheck required classification"),
    Mutation("grant-name-id-reread",
             "&& names_grant_of ~resource_name ~subject description\n",
             "&& names_grant_of ~resource_name ~subject { description with resource_id = R.id request.resource }\n",
             6, "precheck resource name"),
    Mutation("grant-proof-subject-reread",
             "&& holds_proof proof description\n",
             "&& holds_proof proof { description with subject_id = S.id request.subject }\n",
             6, "precheck proof subject"),
    Mutation("grant-description-barrier-removed",
             "match (try Some (describe request) with _ -> None) with",
             "match Some (describe request) with",
             7, "[exception] Stdlib.Exit"),
    Mutation("grant-precheck-barrier-removed",
             "with _ -> false) then Error Denied",
             "with _ -> raise Exit) then Error Denied",
             7, "[exception] Stdlib.Exit"),
    Mutation("grant-decision-barrier-removed",
             "match (try decide_described ~now request description with _ -> Error Denied) with",
             "match decide_described ~now request description with",
             7, "[exception] Stdlib.Exit"),
)


def run(cwd: Path, *argv: str) -> tuple[int, str]:
    result = subprocess.run(argv, cwd=cwd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=180, check=False,
                            env={**os.environ, "ALCOTEST_COLOR": "never"})
    return result.returncode, result.stdout


def build_and_run(tree: Path, case: int | None = None) -> tuple[int, str]:
    built, output = run(tree, "dune", "build", "--root", str(tree), TARGET)
    if built:
        raise SystemExit(f"NOT_COMPILED case {case}:\n{output[-6000:]}")
    argv = ["dune", "exec", "--root", str(tree), TARGET]
    if case is not None:
        argv.extend(["--", "test", "per-decision fields", str(case)])
    return run(tree, *argv)


def main() -> None:
    code, status = run(SOURCE, "git", "status", "--porcelain")
    if code or status.strip():
        raise SystemExit("source checkout must be clean; this check archives HEAD")
    with tempfile.TemporaryDirectory(prefix="seuil-guard-mutations-",
                                     dir=Path.home()) as temporary:
        base = Path(temporary)
        tree = base / "source"
        tree.mkdir(mode=0o700)
        archive = base / "source.tar"
        code, output = run(SOURCE, "git", "archive", "--format=tar", "--output",
                           str(archive), "HEAD")
        if code:
            raise SystemExit(f"could not archive source:\n{output[-6000:]}")
        code, output = run(SOURCE, "tar", "-xf", str(archive), "-C", str(tree))
        if code:
            raise SystemExit(f"could not extract source:\n{output[-6000:]}")
        archive.unlink()
        code, output = build_and_run(tree)
        if code:
            raise SystemExit(f"baseline failed:\n{output[-6000:]}")
        path = tree / "lib/seuil.ml"
        original = path.read_text(encoding="utf-8")
        for mutation in MUTATIONS:
            if original.count(mutation.old) != 1:
                raise SystemExit(f"{mutation.name}: expected exactly one site")
            path.write_text(original.replace(mutation.old, mutation.new),
                            encoding="utf-8")
            try:
                code, output = build_and_run(tree, mutation.case)
                marker = (mutation.marker if mutation.marker.startswith("[exception] ")
                          else f"FAIL {mutation.marker}")
                if (code == 0 or "[FAIL]" not in output
                        or marker not in output.splitlines()):
                    raise SystemExit(f"SURVIVED {mutation.name}:\n{output[-6000:]}")
            finally:
                path.write_text(original, encoding="utf-8")
            print(f"KILLED {mutation.name}", flush=True)
    print(f"Guard description mutations PASS: {len(MUTATIONS)} compiled and killed",
          flush=True)


if __name__ == "__main__":
    main()
