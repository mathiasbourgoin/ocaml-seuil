#!/usr/bin/env bash
# The credited per-change guarantee has a named source removal. Alcotest case
# 32 compiles the shipped source and the mutant and requires the positive
# control to pass and the mutant to fail. Cases 33-35 pin the complete mapping
# and reject any new generated-mutant credit not wired to this gate.
set -euo pipefail

project="${1:?project root required}"
cd -- "$project"
binary="_build/default/test/test_security_proofs.exe"
if [ ! -x "$binary" ]; then
  echo "per-change named proofs unavailable: build $binary first" >&2
  exit 1
fi

# Alcotest selects numbered cases, so pin their names before invoking them.
# A future insertion must fail instead of silently running a different set.
if ! listing="$(ALCOTEST_COLUMNS=180 "$binary" list --color=never 2>&1)"; then
  printf '%s\n' "$listing" >&2
  exit 1
fi
for expected in \
  '32   the driven removal is applied and killed.' \
  '33   the signature mutations are the ones the gate names.' \
  '34   the pin reports a miscredited mutation.' \
  '35   the structural guarantee is not claimed by the value-mutation gate.'
do
  found=0
  while IFS= read -r line; do
    case "$line" in
      "guard and interface"*"$expected") found=1 ;;
    esac
  done <<< "$listing"
  if [ "$found" -ne 1 ]; then
    echo "per-change named proof case moved or renamed: $expected" >&2
    exit 1
  fi
done

if ! output="$("$binary" test --json 'guard and interface' 32-35 2>&1)"; then
  printf '%s\n' "$output" >&2
  exit 1
fi
printf '%s\n' "$output"
case "$output" in
  *'"success": 4,'*'"failures": 0,'*) ;;
  *)
    echo "per-change named proof selection did not run all four cases" >&2
    exit 1
    ;;
esac
