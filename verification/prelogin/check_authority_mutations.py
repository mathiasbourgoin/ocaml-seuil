#!/usr/bin/env python3
"""Compile authority-path removals and require the HTTP regression to reject each."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[2]
HTTP = "test/id_http_loopback.ml"
ROUTES = "id_store/browser_routes.ml"
ONBOARDING = "id_store/onboarding_core.ml"
ENROLMENT = "id_store/enrolment_transaction.ml"
PASSKEY = "id_store/local_passkey_add.ml"
RUNNER = "id_store/runner_issuance.ml"

ONBOARDING_WRITE = """| Ok (browser, csrf) when cookie_token browser && cookie_token csrf
             && Mtime.compare (clock ()) deadline < 0 ->
          respond 200 ~extra:"""
ONBOARDING_WRITE_MUTANT = """| Ok (browser, csrf) when cookie_token browser && cookie_token csrf
             && Mtime.compare (clock ()) deadline < 0 ->
          (match t.onboarding with
           | Some (location, _, _) ->
             (match Local_db.open_current location with
              | Ok c ->
                ignore (Connection.run c
                  "INSERT INTO consumed_prelogin_scopes (scope_hash,key_id,expires_mono_ns) VALUES (?1,?2,?3)"
                  [Connection.Blob (String.make 32 'x');
                   Connection.Blob (String.make 16 'y');
                   Connection.Blob (String.make 8 'z')]);
                ignore (Connection.close c)
              | Error _ -> ())
           | None -> ());
          respond 200 ~extra:"""

ENROLMENT_WRITE = """| Ok (context, csrf)
                  when cookie_token context && cookie_token csrf ->
                    respond 200"""
ENROLMENT_WRITE_MUTANT = """| Ok (context, csrf)
                  when cookie_token context && cookie_token csrf ->
                    (match Local_db.open_current enrolment.location with
                     | Ok c ->
                       ignore (Connection.run c
                         "INSERT INTO consumed_prelogin_scopes (scope_hash,key_id,expires_mono_ns) VALUES (?1,?2,?3)"
                         [Connection.Blob (String.make 32 'x');
                          Connection.Blob (String.make 16 'y');
                          Connection.Blob (String.make 8 'z')]);
                       ignore (Connection.close c)
                     | Error _ -> ());
                    respond 200"""

CASES = (
    ("anonymous-onboarding-page-write", {ROUTES: [
        (ONBOARDING_WRITE, ONBOARDING_WRITE_MUTANT)]}),
    ("anonymous-enrolment-page-write", {ROUTES: [
        ("""| "GET", "/enrolment" when req.body_bytes = 0 && req.fields = [] -> (
            match t.enrolment with
            | None -> refused 404
            | Some _ -> (""",
         """| "GET", "/enrolment" when req.body_bytes = 0 && req.fields = [] -> (
            match t.enrolment with
            | None -> refused 404
            | Some enrolment -> ("""),
        (ENROLMENT_WRITE, ENROLMENT_WRITE_MUTANT)]}),
    ("invalid-grant-advances-clock", {ENROLMENT: [
        ("let* _ = clock (Recovery_clock.read c) in\n    let* () = Result.map_error",
         "let* _ = clock (Recovery_clock.preflight c) in\n    let* () = Result.map_error")]}),
    ("accept-expired-enrolment-scope-under-lock", {ENROLMENT: [
        ("(Sealed_prelogin.context_expires_ns scope) < 0 then Ok ()",
         "(Sealed_prelogin.context_expires_ns scope) < 0 || true then Ok ()")]}),
    ("unknown-onboarding-status-advances-clock", {ONBOARDING: [
        ("with_owned_readonly ~deadline t (fun c now ->",
         "with_owned ~deadline t (fun c now ->")]}),
    ("accept-expired-onboarding-scope-under-lock", {ONBOARDING: [
        ("(Sealed_prelogin.context_expires_ns browser) < 0 then Ok ()",
         "(Sealed_prelogin.context_expires_ns browser) < 0 || true then Ok ()")]}),
    ("accept-other-enrolment-browser", {ENROLMENT: [
        ("stored_scope = Option.map Sealed_prelogin.context_hash browser",
         "true")]}),
    ("omit-enrolment-scope-consumption", {ENROLMENT: [
        ("""(Consumed_scope.insert c
               ~scope_hash:(Sealed_prelogin.context_hash scope)
               ~key_id:(Sealed_prelogin.context_key_id scope)
               ~expires_ns:(Sealed_prelogin.context_expires_ns scope))""",
         "(Ok ())")]}),
    ("omit-onboarding-scope-consumption", {ONBOARDING: [
        ("""(Consumed_scope.insert c ~scope_hash:(scope_hash browser)
                 ~key_id:(Sealed_prelogin.context_key_id browser)
                 ~expires_ns:(Sealed_prelogin.context_expires_ns browser))""",
         "(Ok ())")]}),
    ("remove-invitation-attempt-bound", {ONBOARDING: [
        ("if attempts >= 3 then Error Rate_limited",
         "if false then Error Rate_limited")]}),
    ("remove-session-attempt-bound", {PASSKEY: [
        ("| _, Some n, _ when n >= 20 -> Error Rate_limited",
         "| _, Some n, _ when false -> Error Rate_limited")]}),
    ("restore-shared-passkey-quota", {PASSKEY: [
        ("session_hash = ?1\"\n               [ Blob (hash session); Real now ]",
         "subject = ?1\"\n               [ Text t.subject; Real now ]")]}),
)


def run(tree: Path, args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=tree, env={**os.environ, "DUNE_SOURCEROOT": str(tree)},
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, check=False, timeout=timeout)


def build(tree: Path) -> None:
    result = run(tree, ["dune", "build", "--root", str(tree),
                        "test/id_http_loopback.exe", "id_http/seuil_id_loopback.exe",
                        "id_store/test/runner_browser_budget.exe"], 180)
    if result.returncode:
        raise SystemExit(f"NOT_COMPILED:\n{result.stdout[-4000:]}")


def test(tree: Path, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default/test/id_http_loopback.exe"),
                        str(tree / "_build/default/id_http/seuil_id_loopback.exe")], 60)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")


def runner_contract(text: str) -> bool:
    return ("| Some _ -> Runner_activation_ledger.read_preflight c" in text
            and "let* observed = clock c in" in text)


def runner_budget_contract(text: str) -> bool:
    return ("| Ok (Session.Authenticated subject) when subject = owner ->\n"
            "            browser_budget c ~session_hash:(hash session) ~observed" in text
            and "INSERT INTO runner_issuance_audit (registration_id, jti_hash, event, observed_at, browser_session_hash)" in text)


def test_runner_budget(tree: Path, should_pass: bool, label: str) -> None:
    result = run(tree, [str(tree / "_build/default/id_store/test/runner_browser_budget.exe")], 60)
    if (result.returncode == 0) != should_pass:
        status = "SURVIVED" if not should_pass else "baseline failed"
        raise SystemExit(f"{status} {label}:\n{result.stdout[-4000:]}")


def enrolment_commit_age_contract(text: str) -> bool:
    return ("Connection.immediate ~before_commit:(fun () -> scope_live ~mono_ns browser) c f"
            in text and "let* () = scope_live ~mono_ns browser in" in text)


def onboarding_commit_age_contract(text: str) -> bool:
    before_commit = text.split("let before_commit () =", 1)
    if len(before_commit) != 2:
        return False
    return "| None -> Ok () | Some browser -> scope_live t browser" in \
        before_commit[1].split("Connection.immediate", 1)[0]


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="seuil-authority-mutations-",
                                     dir=SOURCE.parent) as temp:
        tree = Path(temp) / "source"
        shutil.copytree(SOURCE, tree, ignore=shutil.ignore_patterns(
            ".git", "_build", "_opam", "node_modules", "__pycache__"))
        paths = {path for _, edits in CASES for path in edits} | {RUNNER, HTTP}
        originals = {path: (tree / path).read_text(encoding="utf-8") for path in paths}
        build(tree)
        test(tree, True, "baseline")
        test_runner_budget(tree, True, "baseline browser budget")
        if not runner_contract(originals[RUNNER]):
            raise SystemExit("baseline runner authority contract failed")
        if not runner_budget_contract(originals[RUNNER]):
            raise SystemExit("baseline runner budget contract failed")
        if not enrolment_commit_age_contract(originals[ENROLMENT]):
            raise SystemExit("baseline enrolment commit-age contract failed")
        if not onboarding_commit_age_contract(originals[ONBOARDING]):
            raise SystemExit("baseline onboarding commit-age contract failed")
        for name, edits in CASES:
            for path, replacements in edits.items():
                changed = originals[path]
                for old, new in replacements:
                    if changed.count(old) != 1:
                        raise SystemExit(f"{name}: expected exactly one mutation site")
                    changed = changed.replace(old, new)
                (tree / path).write_text(changed, encoding="utf-8")
            try:
                build(tree)
                test(tree, False, name)
            finally:
                for path in edits:
                    (tree / path).write_text(originals[path], encoding="utf-8")
            print(f"KILLED {name}")
        runner_mutant = originals[RUNNER].replace(
            "| Some _ -> Runner_activation_ledger.read_preflight c",
            "| Some _ -> preflight c")
        if runner_mutant == originals[RUNNER]:
            raise SystemExit("runner mutation site missing")
        (tree / RUNNER).write_text(runner_mutant, encoding="utf-8")
        build(tree)
        if runner_contract(runner_mutant):
            raise SystemExit("SURVIVED browser-runner-clock-preflight")
        print("KILLED browser-runner-clock-preflight (source routing contract)")
        (tree / RUNNER).write_text(originals[RUNNER], encoding="utf-8")
        budget_mutant = originals[RUNNER].replace(
            "let browser_issuance_per_minute = 60",
            "let browser_issuance_per_minute = 61")
        if budget_mutant == originals[RUNNER]:
            raise SystemExit("runner budget limit mutation site missing")
        (tree / RUNNER).write_text(budget_mutant, encoding="utf-8")
        build(tree)
        test_runner_budget(tree, False, "browser-runner-budget-limit")
        print("KILLED browser-runner-budget-limit")
        (tree / RUNNER).write_text(originals[RUNNER], encoding="utf-8")
        budget_call_mutant = originals[RUNNER].replace(
            "browser_budget c ~session_hash:(hash session) ~observed",
            "Ok ()")
        if budget_call_mutant == originals[RUNNER]:
            raise SystemExit("runner budget call mutation site missing")
        (tree / RUNNER).write_text(budget_call_mutant, encoding="utf-8")
        build(tree)
        if runner_budget_contract(budget_call_mutant):
            raise SystemExit("SURVIVED browser-runner-budget-call")
        print("KILLED browser-runner-budget-call (source routing contract)")
        (tree / RUNNER).write_text(originals[RUNNER], encoding="utf-8")
        enrolment_mutant = originals[ENROLMENT].replace(
            "Connection.immediate ~before_commit:(fun () -> scope_live ~mono_ns browser) c f",
            "Connection.immediate ~before_commit:(fun () -> Ok ()) c f")
        if enrolment_mutant == originals[ENROLMENT]:
            raise SystemExit("enrolment commit-age mutation site missing")
        (tree / ENROLMENT).write_text(enrolment_mutant, encoding="utf-8")
        build(tree)
        if enrolment_commit_age_contract(enrolment_mutant):
            raise SystemExit("SURVIVED enrolment-commit-age-check")
        print("KILLED enrolment-commit-age-check (source routing contract)")
        (tree / ENROLMENT).write_text(originals[ENROLMENT], encoding="utf-8")
        onboarding_mutant = originals[ONBOARDING].replace(
            "| None -> Ok () | Some browser -> scope_live t browser",
            "| None -> Ok () | Some _ -> Ok ()", 1)
        if onboarding_mutant == originals[ONBOARDING]:
            raise SystemExit("onboarding commit-age mutation site missing")
        (tree / ONBOARDING).write_text(onboarding_mutant, encoding="utf-8")
        build(tree)
        if onboarding_commit_age_contract(onboarding_mutant):
            raise SystemExit("SURVIVED onboarding-commit-age-check")
        print("KILLED onboarding-commit-age-check (source routing contract)")
    print(f"authority-path mutation PASS: {len(CASES) + 5} compiled and killed")


if __name__ == "__main__":
    main()
