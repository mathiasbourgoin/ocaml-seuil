#!/bin/sh
set -eu

cd "$(dirname "$0")"
test "$(rocq --version | sed -n 's/^The Rocq Prover, version \([0-9][0-9.]*\).*/\1/p')" = 9.1.1

opam exec -- dune build --root . MachineBridge.vo BearerMachine.vo \
  StatementGuard.vo ClockInterleavings.vo ExternalWriter.vo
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
  SeuilMachines.MachineBridge SeuilMachines.BearerMachine \
  SeuilMachines.StatementGuard SeuilMachines.ClockInterleavings \
  SeuilMachines.ExternalWriter > "$proof_dir/kernel.log" 2>&1
grep -Fq 'Modules were successfully checked' "$proof_dir/kernel.log"
declared=$(awk '
  FNR == 1 { module = FILENAME; sub(/\.v$/, "", module) }
  /^(Theorem|Lemma|Example|Fact|Remark|Corollary|Proposition|Property) [A-Za-z_][A-Za-z0-9_]*/ {
    name = $2
    sub(/:.*/, "", name)
    print module "." name
  }
' MachineBridge.v BearerMachine.v StatementGuard.v ClockInterleavings.v \
  ExternalWriter.v | sort)
queried=$(awk '
  /^Print Assumptions SeuilMachines\.(MachineBridge|BearerMachine|StatementGuard|ClockInterleavings|ExternalWriter)\.[A-Za-z_][A-Za-z0-9_]*\.$/ {
    name = $3
    sub(/^SeuilMachines\./, "", name)
    sub(/\.$/, "", name)
    print name
  }
' assumptions.v | sort)
test -n "$declared"
if [ "$declared" != "$queried" ]; then
  printf 'proof declarations:\n%s\nassumption queries:\n%s\n' \
    "$declared" "$queried" >&2
  exit 1
fi
expected=$(printf '%s\n' "$declared" | wc -l)
queries=$(grep -c '^Print Assumptions ' assumptions.v)
completed=$(grep -oE '(^|[^[:alnum:]_])(Qed|Defined)\.' \
  MachineBridge.v BearerMachine.v StatementGuard.v ClockInterleavings.v \
  ExternalWriter.v | wc -l)
if [ "$queries" -ne "$expected" ] || [ "$completed" -ne "$expected" ]; then
  printf 'proof source mismatch: declarations=%s queries=%s completions=%s\n' \
    "$expected" "$queries" "$completed" >&2
  exit 1
fi
if ! awk '
  NF == 0 { next }
  /^Require Import SeuilMachines\.MachineBridge SeuilMachines\.BearerMachine SeuilMachines\.StatementGuard SeuilMachines\.ClockInterleavings SeuilMachines\.ExternalWriter\.$/ { next }
  /^Print Assumptions SeuilMachines\.(MachineBridge|BearerMachine|StatementGuard|ClockInterleavings|ExternalWriter)\.[A-Za-z_][A-Za-z0-9_]*\.$/ { next }
  { exit 1 }
' assumptions.v; then
  echo 'unrecognized command in assumptions.v' >&2
  exit 1
fi
if grep -Eq '(^|[^[:alnum:]_])(Axiom|Axioms|Parameter|Parameters|Hypothesis|Hypotheses|Variable|Variables|Context|Conjecture|Admitted)([^[:alnum:]_]|$)' \
  MachineBridge.v BearerMachine.v StatementGuard.v ClockInterleavings.v \
  ExternalWriter.v; then
  echo 'unchecked assumption or admitted proof in machine source' >&2
  exit 1
fi
rocq repl -batch -quiet -Q _build/default SeuilMachines -l assumptions.v \
  > "$proof_dir/assumptions.log" 2>&1
if grep -Eq '(^|[^[:alnum:]_])Axioms:' "$proof_dir/assumptions.log"; then
  echo 'axiom reported by Rocq' >&2
  exit 1
fi
test "$(grep -c 'Closed under the global context' "$proof_dir/assumptions.log")" -eq "$expected"
printf 'Seuil Rocq machines PASS: %s declarations kernel checked, 0 axioms\n' "$expected"
