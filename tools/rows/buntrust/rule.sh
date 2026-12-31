#!/bin/bash
# rule.sh <bun> <label> <work>: Bun's default trust by where a package resolves from.
# One project per source of vue-demi@0.14.10 (a default-trusted name with a postinstall),
# no trustedDependencies; prints whether `bun install` blocked its script.
BUN=$1; LABEL=$2; WORK=$3
mkdir -p "$WORK"; cd "$WORK" || exit 2
[ -f vue-demi-0.14.10.tgz ] || curl -sSfo vue-demi-0.14.10.tgz https://registry.npmjs.org/vue-demi/-/vue-demi-0.14.10.tgz
row() { # name spec [extra-json]
  local d="$WORK/$LABEL-$1"; rm -rf "$d"; mkdir -p "$d"; cp vue-demi-0.14.10.tgz "$d/"
  printf '{"name":"row","version":"1.0.0","dependencies":{"vue-demi":"%s"}%s}\n' "$2" "$3" > "$d/package.json"
  ( cd "$d" && BUN_INSTALL_CACHE_DIR="$d/.cache" "$BUN" install >install.out 2>&1; echo "exit $?" >>install.out
    "$BUN" pm untrusted >untrusted.out 2>&1 )
  local blocked; blocked=$(grep -ci "blocked" "$d/install.out")
  local listed; listed=$(grep -c "vue-demi" "$d/untrusted.out")
  printf '%-8s %-22s install %s  blocked-line %s  pm-untrusted-lists %s\n' "$LABEL" "$1" "$(tail -1 "$d/install.out")" "$blocked" "$listed"
}
row registry 0.14.10
row tarball-url https://registry.npmjs.org/vue-demi/-/vue-demi-0.14.10.tgz
row file-tarball file:./vue-demi-0.14.10.tgz
row file-tarball-bare ./vue-demi-0.14.10.tgz
row declared-url https://registry.npmjs.org/vue-demi/-/vue-demi-0.14.10.tgz ',"trustedDependencies":["vue-demi"]'
