#!/usr/bin/env python3
"""Compile login-boundary removals and require a real regression test to fail."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
TEST = "id_store/test/sealed_login.exe"
TRACKER_TEST = "id_store/test/failure_tracker.exe"
STORE = "id_store/sealed_challenge_store.ml"
LOGIN = "id_store/local_login.ml"
TRACKER = "id_store/failure_tracker.ml"
SCOPE = "id_store/consumed_scope.ml"
CUSTODY_C = "id_store/private_custody_stubs.c"
LOGIN_CUSTODY = "id_store/login_custody.ml"
CONSUME = """match Consumed_scope.insert_with_purge c ~scope_hash ~key_id
                ~expires_ns:scope_expiry ~now_ns:(mono_ns ()) with"""
SUCCESS = """| Ok (Ok value) ->
            (try Failure_tracker.clear t.failures ~credential_id with _ -> ());
            Ok value"""
POST_COMMIT = """| Ok (Ok value) ->
            let raw = match prelogin with
              | None -> candidate
              | Some (cookie, _) -> Result.get_ok
                  (Base64.decode ~pad:false
                     ~alphabet:Base64.uri_safe_alphabet cookie) in
            let scope_hash = Digestif.SHA256.(to_raw_string (digest_string raw)) in
            let key_id = String.sub raw 1 16 in
            let age = if Option.is_some prelogin then 300_000_000_000L
                      else 60_000_000_000L in
            let expires_ns = Int64.add (String.get_int64_be raw 17) age in
             (match Consumed_scope.insert_with_purge t.connection ~scope_hash ~key_id
                     ~expires_ns ~now_ns:(Dependencies.mono_ns ()) with
             | Ok () -> Failure_tracker.clear t.failures ~credential_id; Ok value
             | Error _ -> Error Finish_error.Context_refused)"""

CASES = (
    ("write-on-anonymous-context-start", 0, {
        LOGIN: [("| Ok context -> Ok (context, csrf)",
                 """| Ok context ->
               ignore (Connection.run t.connection
                 "INSERT INTO consumed_prelogin_scopes (scope_hash,key_id,expires_mono_ns) VALUES (?1,?2,?3)"
                 [Connection.Blob (String.make 32 'x');
                  Connection.Blob (String.make 16 'y');
                  Connection.Blob (String.make 8 'z')]);
               Ok (context, csrf)""")],
    }),
    ("write-on-anonymous-challenge-begin", 0, {
        LOGIN: [("""| Ok challenge -> Ok challenge
              | Error _ -> Error Begin_error.Challenge_refused))""",
                 """| Ok challenge ->
                ignore (Webauthn.issue t.connection
                          ~relying_party:t.relying_party ~now:instant ~ttl:60.);
                Ok challenge
              | Error _ -> Error Begin_error.Challenge_refused))""")],
    }),
    ("skip-single-use-insert", 0, {STORE: [(CONSUME, "match Ok () with")]}),
    ("consume-after-ceremony-commit", 0, {
        STORE: [(CONSUME, "match Ok () with")],
        LOGIN: [(SUCCESS, POST_COMMIT)],
    }),
    ("accept-consumed-context-at-begin", 0, {
        LOGIN: [("""match Consumed_scope.unused t.connection
                    ~scope_hash:(Sealed_prelogin.context_hash opened) with""",
                 "match Ok () with")],
    }),
    ("reintroduce-pre-ceremony-lockout", 2, {
        LOGIN: [("failure_sample := Some checked_ns;\n            let* storage =",
                 """failure_sample := Some checked_ns;
            let* () =
              if Failure_tracker.count t.failures ~credential_id ~now_ns:checked_ns >= 5
              then Error Finish_error.Credential_refused else Ok () in
            let* storage =""")],
    }),
    ("skip-consume-time-recheck", 5, {
        STORE: [("if reference <> candidate || not (valid ()) then Seuil.Not_consumed",
                 "if reference <> candidate then Seuil.Not_consumed")],
    }),
    ("open-writer-before-token-authentication", 6, {
        LOGIN: [("let preflight =\n",
                 """let preflight =
            ignore (Connection.immediate t.connection (fun () -> Ok ()));
""")],
    }),
    ("skip-preflight-challenge-authentication", 6, {
        LOGIN: [("""let* () = match Sealed_prelogin.open_challenge t.keyring
                ~now_ns:(Dependencies.mono_ns ())
                ~relying_party:t.relying_party ~context:opened_context candidate with
              | Ok () -> Ok ()
              | Error _ -> Error (Finish_error.Assertion_refused
                                   Seuil.Challenge_not_issued) in""",
                 "let* () = Ok () in")],
    }),
    ("skip-preflight-consumed-check", 6, {
        LOGIN: [("""let* () = match opened_context with
              | None -> Ok ()
              | Some opened ->
                (match Consumed_scope.unused t.connection
                         ~scope_hash:(Sealed_prelogin.context_hash opened) with
                | Ok () -> Ok ()
                | Error _ -> Error Finish_error.Context_refused) in
            let* candidate =""",
                 "let* () = Ok () in\n            let* candidate =")],
    }),
    ("delete-live-consumed-scopes", 8, {
        SCOPE: [("DELETE FROM consumed_prelogin_scopes WHERE expires_mono_ns <= ?1",
                 "DELETE FROM consumed_prelogin_scopes WHERE expires_mono_ns <= ?1 OR expires_mono_ns >= ?1")],
    }),
    ("skip-expired-consumed-scope-purge", 8, {
        SCOPE: [("match purge_expired c ~now_ns with", "match Ok () with")],
    }),
    ("skip-startup-consumed-scope-clear", 8, {
        LOGIN: [("match Consumed_scope.clear_on_start connection with",
                 "match Ok () with")],
    }),
    ("skip-timed-startup-consumed-scope-clear", 8, {
        LOGIN: [("| Ok () -> Consumed_scope.clear_on_start connection) with",
                 "| Ok () -> Ok ()) with")],
    }),
    ("ignore-startup-key-id-collision", 8, {
        SCOPE: [("WHERE key_id = ?1 LIMIT 1", "WHERE key_id = ?1 LIMIT 0")],
    }),
    ("stop-startup-clear-after-one-batch", 8, {
        SCOPE: [("| Ok (Ok _) -> batches ()", "| Ok (Ok _) -> Ok ()")],
    }),
    ("allow-expired-scope-at-purge-boundary", 9, {
        SCOPE: [("if Int64.unsigned_compare expires_ns now_ns <= 0 then Error Refused",
                 "if false then Error Refused")],
    }),
    ("ignore-exclusive-login-custody", 8, {
        CUSTODY_C: [("if (flock(fd, LOCK_EX | LOCK_NB) == 0)", "if (1)")],
    }),
    ("open-second-descriptor-in-process", 10, {
        LOGIN_CUSTODY: [("if not (reserve identity) then Error Busy",
                         "if false && not (reserve identity) then Error Busy")],
    }),
)

UNUSED_INSIDE = """let* () = match opened_context with
              | None -> Ok ()
              | Some opened ->
                (match Consumed_scope.unused t.connection
                         ~scope_hash:(Sealed_prelogin.context_hash opened) with
                | Ok () -> Ok ()
                | Error _ -> Error Finish_error.Context_refused) in"""


def run(tree: Path, args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=tree, env={**os.environ, "ALCOTEST_COLOR": "never"},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        check=False, timeout=timeout,
    )


def build(tree: Path) -> None:
    result = run(tree, ["dune", "build", "--root", str(tree), TEST, TRACKER_TEST], 180)
    if result.returncode:
        raise SystemExit(f"NOT_COMPILED:\n{result.stdout[-4000:]}")


def case(tree: Path, index: int, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default" / TEST),
                        "test", "-v", "login", str(index)], 30)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")
    marker = "Test Successful" if should_pass else "1 failure!"
    if marker not in result.stdout:
        raise SystemExit(f"{label}: expected {marker}:\n{result.stdout[-4000:]}")


def atomic_insert_contract(store: str, login: str) -> bool:
    consume = store.split("let consume_challenge reference =", 1)
    if len(consume) != 2:
        return False
    return (consume[1].count(CONSUME) == 1
            and "Consumed_scope.insert t.connection" not in login
            and "Consumed_scope.insert_with_purge t.connection" not in login)


def unused_inside_contract(login: str) -> bool:
    transaction = login.split("let performed = Connection.immediate t.connection (fun () ->", 1)
    if len(transaction) != 2:
        return False
    before_lookup = transaction[1].split("let* found =", 1)[0]
    return UNUSED_INSIDE in before_lookup


def tracker_case(tree: Path, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default" / TRACKER_TEST)], 30)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="seuil-prelogin-login-mutations-") as temp:
        tree = Path(temp) / "source"
        shutil.copytree(
            SOURCE, tree,
            ignore=shutil.ignore_patterns(
                ".git", "_build", "_opam", "node_modules", "__pycache__"
            ),
        )
        originals = {name: (tree / name).read_text(encoding="utf-8")
                     for name in (STORE, LOGIN, TRACKER, SCOPE, CUSTODY_C,
                                  LOGIN_CUSTODY)}
        build(tree)
        tracker_case(tree, True, "baseline tracker")
        if not atomic_insert_contract(originals[STORE], originals[LOGIN]):
            raise SystemExit("baseline atomic-insert source contract failed")
        if not unused_inside_contract(originals[LOGIN]):
            raise SystemExit("baseline in-transaction unused check missing")
        for index in {item[1] for item in CASES}:
            case(tree, index, True, "baseline")
        for name, index, edits in CASES:
            for path, replacements in edits.items():
                changed = originals[path]
                for old, new in replacements:
                    if changed.count(old) != 1:
                        raise SystemExit(f"{name}: expected exactly one mutation site")
                    changed = changed.replace(old, new)
                (tree / path).write_text(changed, encoding="utf-8")
            try:
                build(tree)
                if name == "consume-after-ceremony-commit":
                    case(tree, index, True, name)
                    if atomic_insert_contract(
                        (tree / STORE).read_text(encoding="utf-8"),
                        (tree / LOGIN).read_text(encoding="utf-8"),
                    ):
                        raise SystemExit(f"SURVIVED {name}: source gate accepted it")
                else:
                    case(tree, index, False, name)
            finally:
                for path in edits:
                    (tree / path).write_text(originals[path], encoding="utf-8")
            print(f"KILLED {name}")
        sweep_mutant = originals[TRACKER].replace(
            "if t.events mod 128 = 0 then", "if false then")
        if sweep_mutant == originals[TRACKER]:
            raise SystemExit("failure sweep mutation site missing")
        (tree / TRACKER).write_text(sweep_mutant, encoding="utf-8")
        try:
            build(tree)
            tracker_case(tree, False, "remove-periodic-failure-sweep")
        finally:
            (tree / TRACKER).write_text(originals[TRACKER], encoding="utf-8")
        print("KILLED remove-periodic-failure-sweep")
        prefix = "let performed = Connection.immediate t.connection (fun () ->"
        halves = originals[LOGIN].split(prefix, 1)
        if len(halves) != 2 or halves[1].count(UNUSED_INSIDE) != 1:
            raise SystemExit("move-unused-check: expected one in-transaction check")
        moved = halves[0] + prefix + halves[1].replace(
            UNUSED_INSIDE, "let* () = Ok () in", 1)
        (tree / LOGIN).write_text(moved, encoding="utf-8")
        try:
            build(tree)
            case(tree, 7, False, "move-unused-check-outside-transaction")
        finally:
            (tree / LOGIN).write_text(originals[LOGIN], encoding="utf-8")
        print("KILLED move-unused-check-outside-transaction")
    print(f"sealed-login mutation PASS: {len(CASES) + 2} compiled and killed")


if __name__ == "__main__":
    main()
