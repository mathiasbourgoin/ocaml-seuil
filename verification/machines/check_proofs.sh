#!/bin/sh
set -eu

cd "$(dirname "$0")"
test "$(rocq --version | sed -n 's/^The Rocq Prover, version \([0-9][0-9.]*\).*/\1/p')" = 9.1.1

opam exec -- dune build --root . MachineBridge.vo BearerMachine.vo
proof_dir=$(mktemp -d)
trap 'rm -rf "$proof_dir"' EXIT HUP INT TERM
rocq check -Q _build/default SeuilMachines \
  SeuilMachines.MachineBridge SeuilMachines.BearerMachine > "$proof_dir/kernel.log" 2>&1
grep -Fq 'Modules were successfully checked' "$proof_dir/kernel.log"
rocq repl -batch -quiet -Q _build/default SeuilMachines -l assumptions.v \
  > "$proof_dir/assumptions.log" 2>&1
test "$(grep -c 'Closed under the global context' "$proof_dir/assumptions.log")" -eq 5
printf '%s\n' 'Seuil Rocq machines PASS: 5 declarations kernel checked, 0 axioms'
