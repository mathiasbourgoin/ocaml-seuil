#!/bin/sh
set -eu

cd "$(dirname "$0")"
test "$(rocq --version | sed -n 's/^The Rocq Prover, version \([0-9][0-9.]*\).*/\1/p')" = 9.1.1

opam exec -- dune build --root . MachineBridge.vo BearerMachine.vo
proof_dir=$(mktemp -d)
cleanup() {
  result=$?
  trap - EXIT
  if [ "$result" -ne 0 ]; then
    for log in "$proof_dir/kernel.log" "$proof_dir/assumptions.log"; do
      if [ -f "$log" ]; then cat "$log" >&2; fi
    done
  fi
  rm -rf "$proof_dir"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
rocq check -Q _build/default SeuilMachines \
  SeuilMachines.MachineBridge SeuilMachines.BearerMachine > "$proof_dir/kernel.log" 2>&1
grep -Fq 'Modules were successfully checked' "$proof_dir/kernel.log"
declared=$(awk '
  FNR == 1 { module = FILENAME; sub(/\.v$/, "", module) }
  /^(Theorem|Lemma|Example|Fact|Remark|Corollary|Proposition|Property) [A-Za-z_][A-Za-z0-9_]* *:/ {
    print module "." $2
  }
' MachineBridge.v BearerMachine.v | sort)
queried=$(awk '
  /^Print Assumptions SeuilMachines\.(MachineBridge|BearerMachine)\.[A-Za-z_][A-Za-z0-9_]*\.$/ {
    name = $3
    sub(/^SeuilMachines\./, "", name)
    sub(/\.$/, "", name)
    print name
  }
' assumptions.v | sort)
test -n "$declared"
test "$declared" = "$queried"
expected=$(printf '%s\n' "$declared" | wc -l)
test "$(grep -c '^Print Assumptions ' assumptions.v)" -eq "$expected"
completed=$(awk '/^[[:space:]]*(Qed|Defined)\.$/ { count++ }
                 END { print count+0 }' MachineBridge.v BearerMachine.v)
test "$completed" -eq "$expected"
if grep -Eq '^[[:space:]]*(Axiom|Parameter|Hypothesis|Variable|Admitted)([[:space:].:]|$)' \
  MachineBridge.v BearerMachine.v; then
  echo 'unchecked axiom or admitted proof in machine source' >&2
  exit 1
fi
rocq repl -batch -quiet -Q _build/default SeuilMachines -l assumptions.v \
  > "$proof_dir/assumptions.log" 2>&1
test "$(grep -c 'Closed under the global context' "$proof_dir/assumptions.log")" -eq "$expected"
printf 'Seuil Rocq machines PASS: %s declarations kernel checked, 0 axioms\n' "$expected"
