#!/bin/bash
# remedy.sh <label> <pinned project> <cargo home> [<cli, for the vendored undo>]
# The policy entries `cargo vet` asks for after a pin, each on a copy of the project:
# audit-as-crates-io = false, = true, `cargo vet regenerate audit-as-crates-io`,
# and (with a cli) the policy left in place after `vendor --revert`.
set -u
L=$1; P=$(realpath "$2"); export CARGO_HOME=$(realpath "$3"); CLI=${4:-}
say() { local out rc; out=$(cd "$2" && cargo vet $3 2>&1); rc=$?; printf '  [%s] %-44s cargo vet %-8s exit %s  %s\n' "$L" "$1" "$3" "$rc" "$(printf '%s' "$out" | grep -v '^\s*$' | grep -i -E 'Vetting|×|smallvec|help|unvetted|missing' | head -5 | tr '\n' '|' | cut -c1-430)"; }
for v in false true; do
  C=$P-pol-$v; rm -rf "$C"; cp -a "$P" "$C"
  printf '\n[policy.smallvec]\naudit-as-crates-io = %s\n' $v >> "$C/supply-chain/config.toml"
  say "policy.smallvec audit-as-crates-io = $v" "$C" ""; say "policy.smallvec audit-as-crates-io = $v" "$C" "--locked"
done
C=$P-regen; rm -rf "$C"; cp -a "$P" "$C"
(cd "$C" && cargo vet regenerate audit-as-crates-io >/dev/null 2>&1; echo "  [$L] regenerate audit-as-crates-io: exit $?; wrote: $(grep -A1 '^\[policy' supply-chain/config.toml | tr '\n' ' ')")
say "after regenerate audit-as-crates-io" "$C" ""; say "after regenerate audit-as-crates-io" "$C" "--locked"
if [ -n "$CLI" ]; then
  for v in false true; do
    C=$P-pol-$v
    (cd "$C" && "$CLI" vendor --revert --cwd "$C" >/dev/null 2>&1; echo "  [$L] vendor --revert over policy = $v: exit $?; lock back: $(grep -A2 '^name = "smallvec"' Cargo.lock | grep -c 'crates.io-index')")
    say "after the undo, policy = $v left" "$C" ""; say "after the undo, policy = $v left" "$C" "--locked"
  done
fi
