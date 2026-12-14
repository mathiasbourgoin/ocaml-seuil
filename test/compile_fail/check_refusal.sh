#!/bin/sh
# the one place that decides whether a compile-fail fixture's
# rule passes or fails. It is invoked only from a rule attached to the
# `compile-fail` alias and carrying no `(targets ...)` of its own, so this
# script — the only place able to fail on the fixture's or the control's
# outcome — is never reached by `dune build` or `dune build @all`. The
# producing rules that ran `ocamlc` captured its exit code into a file and
# always exited 0 themselves, whatever that code was; this script is what
# reads it back and judges it.
set -eu

name="$1"

control_code=$(cat "${name}_control.exit_code")
if [ "$control_code" != "0" ]; then
  echo "${name}_control.ml must compile but ocamlc exited ${control_code}" >&2
  exit 1
fi

fixture_code=$(cat "${name}.exit_code")
if [ "$fixture_code" != "2" ]; then
  echo "${name}.ml was expected to be refused (ocamlc exit 2) but exited ${fixture_code}" >&2
  exit 1
fi

# The assertion is on content that names the fixture's own offending
# identifier and its source location — each non-blank line of the checked-in
# `.expected` must appear somewhere in the captured output — never on the
# compiler's full prose (the echoed source line and its caret underline),
# which is unstable across compiler versions.
missing=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "${name}.observed"; then
    echo "${name}.observed is missing expected line: ${line}" >&2
    missing=1
  fi
done < "${name}.expected"

if [ "$missing" != "0" ]; then
  exit 1
fi
