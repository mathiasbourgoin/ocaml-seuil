#!/bin/sh
set -eu

cd "$(dirname "$0")"
version=$(rocq --version | sed -n 's/^The Rocq Prover, version \([0-9][0-9.]*\).*/\1/p')
case "$version" in
  9.1.1|9.3.0) ;;
  *) echo "unsupported Rocq version: $version" >&2; exit 1 ;;
esac

proof_dir=$(mktemp -d)
cleanup() {
  result=$?
  trap - EXIT
  if [ "$result" -ne 0 ]; then
    for log in "$proof_dir/build.log" "$proof_dir/kernel.log" "$proof_dir/assumptions.log"; do
      if [ -f "$log" ]; then cat "$log" >&2; fi
    done
  fi
  rm -r "$proof_dir"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

dune build --root . GenericRoleOrder.vo NatRankOrder.vo \
  NatRankResolution.vo Contracts.vo > "$proof_dir/build.log" 2>&1
rocq check -o -Q _build/default SeuilRoles \
  SeuilRoles.GenericRoleOrder SeuilRoles.NatRankOrder \
  SeuilRoles.NatRankResolution SeuilRoles.Contracts \
  > "$proof_dir/kernel.log" 2>&1
grep -Fq 'Modules were successfully checked' "$proof_dir/kernel.log"
grep -Eq '^[[:space:]]*\* Axioms: <none>[[:space:]]*$' "$proof_dir/kernel.log"
grep -Fq '* Constants/Inductives relying on type-in-type: <none>' "$proof_dir/kernel.log"
grep -Fq '* Constants/Inductives relying on unsafe (co)fixpoints: <none>' "$proof_dir/kernel.log"
grep -Fq '* Inductives whose positivity is assumed: <none>' "$proof_dir/kernel.log"

declared=$(awk '
  FNR == 1 { module = FILENAME; sub(/\.v$/, "", module) }
  /^[[:space:]]*(Theorem|Lemma|Example|Fact|Remark|Corollary|Proposition|Property) [A-Za-z_][A-Za-z0-9_]*/ {
    name = $2; sub(/:.*/, "", name); print module "." name
  }
' GenericRoleOrder.v NatRankOrder.v NatRankResolution.v | sort)
queried=$(awk '
  /^Print Assumptions SeuilRoles\.(GenericRoleOrder|NatRankOrder|NatRankResolution)\.[A-Za-z_][A-Za-z0-9_]*\.$/ {
    name = $3; sub(/^SeuilRoles\./, "", name); sub(/\.$/, "", name); print name
  }
' assumptions.v | sort)
if [ -z "$declared" ] || [ "$declared" != "$queried" ]; then
  printf 'proof declarations:\n%s\nassumption queries:\n%s\n' \
    "$declared" "$queried" >&2
  exit 1
fi
expected=$(printf '%s\n' "$declared" | wc -l)
test "$expected" -eq 21
test "$(grep -c '^Print Assumptions ' assumptions.v)" -eq "$expected"
if grep -Eq '\(\*|\*\)' Contracts.v; then
  echo 'comments are not allowed in the machine-checked contracts' >&2
  exit 1
fi
test "$(grep -c '^Check (' Contracts.v)" -eq 14
contract_names=$(sed -n \
  -e 's/^Check (eq_refl : @\([A-Za-z0-9._]*\) =$/\1/p' \
  -e 's/^Check (\([A-Za-z0-9._]*\) :$/\1/p' Contracts.v | sort)
expected_contracts=$(printf '%s\n' \
  GenericRoleOrder.admin_raise GenericRoleOrder.choose \
  GenericRoleOrder.dominates GenericRoleOrder.effective \
  GenericRoleOrder.effective_has_source \
  GenericRoleOrder.effective_preserves_administrator \
  GenericRoleOrder.effective_preserves_container \
  GenericRoleOrder.effective_preserves_resource \
  GenericRoleOrder.raise_by_resource NatRankOrder.at_least \
  NatRankOrder.compare_positive NatRankResolution.ranked_effective \
  NatRankResolution.ranked_effective_preserves_container \
  NatRankResolution.ranked_effective_preserves_resource | sort)
if [ "$contract_names" != "$expected_contracts" ]; then
  echo 'role proof contracts differ from the fourteen pinned names' >&2
  exit 1
fi
test "$(grep -oE '(^|[^[:alnum:]_])(Qed|Defined)\.' \
  GenericRoleOrder.v NatRankOrder.v NatRankResolution.v | wc -l)" -eq "$expected"
if ! awk '
  NF == 0 { next }
  /^Require Import SeuilRoles\.GenericRoleOrder SeuilRoles\.NatRankOrder SeuilRoles\.NatRankResolution\.$/ { next }
  /^Print Assumptions SeuilRoles\.(GenericRoleOrder|NatRankOrder|NatRankResolution)\.[A-Za-z_][A-Za-z0-9_]*\.$/ { next }
  { exit 1 }
' assumptions.v; then
  echo 'unrecognized command in assumptions.v' >&2
  exit 1
fi
if grep -Eq '(^|[^[:alnum:]_])(Axiom|Axioms|Admitted|Conjecture|Parameter|Parameters)([^[:alnum:]_]|$)' \
  GenericRoleOrder.v NatRankOrder.v NatRankResolution.v Contracts.v; then
  echo 'unproved or assumed declaration in role source' >&2
  exit 1
fi
actual_hypotheses=$(sed -n 's/^[[:space:]]*Hypothesis \([a-z_]*\) .*/\1/p' GenericRoleOrder.v)
expected_hypotheses=$(printf '%s\n' at_least_refl at_least_trans \
  positive_comparison_sound nonpositive_comparison_sound)
if [ "$actual_hypotheses" != "$expected_hypotheses" ] || \
   grep -Eq '^[[:space:]]*Hypothesis ' NatRankOrder.v NatRankResolution.v; then
  echo 'comparator assumptions differ from the documented four laws' >&2
  exit 1
fi

rocq repl -q -batch -quiet -Q _build/default SeuilRoles -l assumptions.v \
  > "$proof_dir/assumptions.log" 2>&1
if grep -Eq '(^|[^[:alnum:]_])Axioms:' "$proof_dir/assumptions.log"; then
  echo 'global axiom reported by Rocq' >&2
  exit 1
fi
test "$(grep -c 'Closed under the global context' "$proof_dir/assumptions.log")" -eq "$expected"
printf 'Seuil role-order models PASS: %s kernel-checked declarations, no global axioms; four comparator laws remain explicit premises\n' "$expected"
