#!/usr/bin/env python3
"""Require compiling removals of grant safeguards to fail public tests."""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TEST_TARGETS = {
    "grant_issuance_atomicity": "test/grant_issuance_atomicity.exe",
    "grant_issuance_matrix": "test/grant_issuance_matrix.exe",
    "grant_issuance_commit_failure": "test/grant_issuance_commit_failure.exe",
    "grant_shared_connection": "id_store/test/grant_shared_connection.exe",
    "grant_sql_prearm": "id_store/test/grant_sql_prearm.exe",
    "observer_ownership": "test/observer_ownership.exe",
}


@dataclass(frozen=True)
class Mutation:
    name: str
    file: str
    old: str
    new: str
    test: str
    marker: str
    case_group: str
    case_index: int


MUTATIONS = (
    Mutation("issuance-admin-classification-removed", "lib/seuil.ml",
             "  let requires_administrative_role description =\n    match description.required_role with\n    | Some role -> R.compare_role role R.administrative_role = 0",
             "  let requires_administrative_role description =\n    match description.required_role with\n    | Some _ -> true",
             "grant_issuance_matrix", "prefix:FAIL issuance mask ",
             "old proof and current policy", 0),
    Mutation("issuance-name-check-removed", "lib/seuil.ml",
             "&& names_grant_of ~resource_name ~subject description",
             "&& true",
             "grant_issuance_matrix", "prefix:FAIL issuance mask ",
             "old proof and current policy", 0),
    Mutation("issuance-proof-holder-check-removed", "lib/seuil.ml",
             "&& holds_proof proof description",
             "&& true",
             "grant_issuance_matrix", "prefix:FAIL issuance mask ",
             "old proof and current policy", 0),
    Mutation("issuance-fresh-decision-removed", "lib/seuil.ml",
             "match (try decide_described ~now request description with _ -> Error Denied) with",
             "match Ok { granted_to = description.subject_id; granted_on = description.resource_id } with",
             "grant_issuance_matrix", "prefix:FAIL issuance mask ",
             "old proof and current policy", 0),
    Mutation("insert-error-accepts", "lib/seuil.ml",
             "                    | Ok () -> Ok secret\n                    | Error Storage_unavailable -> Error Denied\n                  with _ -> Error Denied",
             "                    | Ok () -> Ok secret\n                    | Error Storage_unavailable -> Ok secret\n                  with _ -> Error Denied",
             "grant_issuance_atomicity", "insert refusal cannot return a secret",
             "store fault boundary", 1),
    Mutation("transaction-raises-out", "lib/seuil.ml",
             "                | Error Storage_unavailable -> Error Denied\n              with _ -> Error Denied)",
             "                | Error Storage_unavailable -> Error Denied\n              with _ -> raise Exit)",
             "grant_issuance_atomicity", "[exception] Stdlib.Exit",
             "store fault boundary", 2),
    Mutation("join-uncommitted-owner", "id_store/adapters.ml",
             "match Connection.immediate store.c (fun () -> f store) with",
             "match Connection.joined store.c (fun () -> f store) with",
             "grant_issuance_commit_failure", "nested issuance denied before outer COMMIT",
             "SQLite transaction", 1),
    Mutation("foreign-thread-sql", "id_store/connection.ml",
             "let with_handle ?(check_primary=true) ?(allow_quarantined=false) t f =\n  if not (same_domain t) then Error Foreign_domain\n  else if not (same_thread t) then Error Foreign_thread",
             "let with_handle ?(check_primary=true) ?(allow_quarantined=false) t f =\n  if not (same_domain t) then Error Foreign_domain\n  else if false then Error Foreign_thread",
             "grant_shared_connection", "foreign-thread read rejected",
             "two systhreads", 1),
    Mutation("reentrant-sql", "id_store/connection.ml",
             "  else if t.busy then Error Reentrant\n  else\n    (t.busy <- true;",
             "  else if false then Error Reentrant\n  else\n    (t.busy <- true;",
             "grant_shared_connection", "same-thread observer cannot return phantom secret",
             "two systhreads", 2),
    Mutation("observer-blocks-rollback", "id_store/connection.ml",
             'let rollback t = exec_statement ~notify:false t "ROLLBACK"',
             'let rollback t = exec_statement ~notify:true t "ROLLBACK"',
             "grant_shared_connection", "internal rollback bypasses observer",
             "two systhreads", 3),
    Mutation("foreign-observer-setter", "id_store/connection.ml",
             "let observe t f =\n  if not (same_domain t) then Error Foreign_domain\n  else if not (same_thread t) then Error Foreign_thread",
             "let observe t f =\n  if not (same_domain t) then Error Foreign_domain\n  else if false then Error Foreign_thread",
             "observer_ownership", "foreign setter rejected", "connection", 0),
    Mutation("reentrant-observer-setter", "id_store/connection.ml",
             "  else if t.closed then Error Closed\n  else if t.busy then Error Reentrant\n  else (t.observer <- f; Ok ())",
             "  else if t.closed then Error Closed\n  else if false then Error Reentrant\n  else (t.observer <- f; Ok ())",
             "observer_ownership", "reentrant setter rejected", "connection", 1),
    Mutation("commit-error-reported-success", "id_store/connection.ml",
             '| Ok () -> (match exec t "COMMIT" with Ok () -> Ok (Ok v) | Error e -> Result.map_error (fun error -> After_begin error) (rolled_back t e)))',
             '| Ok () -> (match exec t "COMMIT" with Ok () -> Ok (Ok v) | Error e -> ignore (rolled_back t e); Ok (Ok v)))',
             "grant_shared_connection", "real COMMIT failure returned no secret",
             "commit failure", 0),
    Mutation("commit-error-skips-rollback", "id_store/connection.ml",
             "let rolled_back t e =\n  ignore (rollback_or_quarantine t);\n  Error e",
             "let rolled_back t e =\n  Error e",
             "grant_shared_connection", "grant was rolled back",
             "commit failure", 0),
    Mutation("readback-removed", "id_store/adapters.ml",
             "confirm_inserted_grant store.c key ~subject ~method_ ~expires_at",
             "Ok ()", "grant_sql_prearm", "deleting trigger denied issuance",
             "prearm", 2),
)


def run(cwd: Path, *argv: str, timeout: int = 240) -> tuple[int, str]:
    try:
        result = subprocess.run(argv, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout, check=False,
                                env={**os.environ, "ALCOTEST_COLOR": "never"})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"command failed: {argv}: {error}") from error
    return result.returncode, result.stdout


def test(tree: Path, name: str, case: tuple[str, int] | None = None) -> tuple[int, str]:
    executable = TEST_TARGETS[name]
    built, output = run(tree, "dune", "build", "--root", str(tree), executable)
    if built:
        raise SystemExit(f"NOT_COMPILED {name}:\n{output[-6000:]}")
    argv = ["dune", "exec", "--root", str(tree), executable]
    if case is not None:
        argv.extend(["--", "test", case[0], str(case[1])])
    return run(tree, *argv)


def failure_line(marker: str) -> str:
    # Alcotest also prints "ASSERT <label>" for passing checks before a later
    # failure. Only the exact "FAIL <label>" line credits a killed check.
    return marker if marker.startswith("[exception] ") else f"FAIL {marker}"


def killed_by(marker: str, output: str) -> bool:
    if marker.startswith("prefix:"):
        return any(line.startswith(marker.removeprefix("prefix:"))
                   for line in output.splitlines())
    return failure_line(marker) in output.splitlines()


def main() -> None:
    revision, output = run(SOURCE, "git", "rev-parse", "HEAD")
    if revision:
        raise SystemExit(f"cannot identify source commit:\n{output}")
    status, output = run(SOURCE, "git", "status", "--porcelain")
    if status or output.strip():
        raise SystemExit("source checkout must be clean; this check archives HEAD")
    with tempfile.TemporaryDirectory(prefix="seuil-grant-mutations-",
                                     dir=Path.home()) as temporary:
        base = Path(temporary)
        tree = base / "source"
        tree.mkdir(mode=0o700)
        archive = base / "source.tar"
        created, output = run(SOURCE, "git", "archive", "--format=tar", "--output",
                              str(archive), "HEAD")
        if created:
            raise SystemExit(f"could not archive source:\n{output}")
        extracted, output = run(SOURCE, "tar", "-xf", str(archive), "-C", str(tree))
        if extracted:
            raise SystemExit(f"could not extract source:\n{output}")
        archive.unlink()
        for name in sorted({mutation.test for mutation in MUTATIONS}):
            code, output = test(tree, name)
            if code:
                raise SystemExit(f"baseline {name} failed:\n{output[-6000:]}")
        for mutation in MUTATIONS:
            path = tree / mutation.file
            original = path.read_text(encoding="utf-8")
            if original.count(mutation.old) != 1:
                raise SystemExit(f"{mutation.name}: expected exactly one mutation site")
            path.write_text(original.replace(mutation.old, mutation.new), encoding="utf-8")
            try:
                code, output = test(tree, mutation.test,
                                    (mutation.case_group, mutation.case_index))
                if (code == 0 or "[FAIL]" not in output
                        or not killed_by(mutation.marker, output)):
                    raise SystemExit(f"SURVIVED {mutation.name}:\n{output[-6000:]}")
            finally:
                path.write_text(original, encoding="utf-8")
            print(f"KILLED {mutation.name}", flush=True)
    print(f"grant code mutations PASS: {len(MUTATIONS)} compiled and killed", flush=True)


if __name__ == "__main__":
    main()
