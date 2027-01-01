# rcrows.sh: source it after rows.sh (ROWS, BIN, PNPMS, PORT set; ../hapi.py running on PORT).
# Rows for a setting in .npmrc or the environment, or in two sources that disagree (entry 01-01 11Z).
#   row A 12 'gitBranchLockfile: false\n' '' hosted pnpm_config_git_branch_lockfile=true
#   after A pnpm_config_git_branch_lockfile=true      vex in the clone, the undo, a frozen install
#   plain P 12 '' 'git-branch-lockfile=true\n' vendored     the scan without --json, a baseline first
# PNPMS holds p<major>/node_modules/.bin/pnpm (link the sandbox's pnpm 10 there).
ORIGPATH=${ORIGPATH:-$PATH}
# mkrc <dir> <yaml lines (printf %b)> <.npmrc text (printf %b)> <VAR=value>: rows.sh's mk with an
# .npmrc and one environment assignment for the install; the manifests are committed.
mkrc() { local d="$1" ws="$2" rc="$3" ev="$4"; rm -rf "$d" "$d.fresh"; mkdir -p "$d/packages/a" && cd "$d" && git init -q -b feature . && printf 'packages:\n  - "packages/*"\n%b' "$ws" > pnpm-workspace.yaml && { [ -z "$rc" ] || printf '%b' "$rc" > .npmrc; } && echo '{"name":"root","version":"1.0.0","private":true}' > package.json && echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json && printf 'node_modules/\n' > .gitignore && G add -A && G commit -qm manifests; env "$ev" pnpm install > "../$(basename "$d").inst.log" 2>&1; echo "pnpm $(pnpm --version) install exit=$?; locks: $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' ')"; }
# both: give the project the other root lock too (a copy): main's lock beside the branch's, or a
# branch lock left from before.
both() { if [ -e pnpm-lock.feature.yaml ] && [ ! -e pnpm-lock.yaml ]; then cp pnpm-lock.feature.yaml pnpm-lock.yaml; elif [ -e pnpm-lock.yaml ] && [ ! -e pnpm-lock.feature.yaml ]; then cp pnpm-lock.yaml pnpm-lock.feature.yaml; fi; echo "   locks now: $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' ')"; }
# freshenv <dir> <VAR=value>: rows.sh's fresh with the assignment set for the frozen install.
freshenv() { local d="$1" ev="$2"; rm -rf "$d.fresh"; git clone -q "$d" "$d.fresh" && (cd "$d.fresh" && env "$ev" pnpm install --frozen-lockfile > "$d.ci.log" 2>&1; echo "== fresh clone: pnpm install --frozen-lockfile exit=$?"; grep -m2 -E 'ERR_PNPM|╰─▶|Error' "$d.ci.log" | cut -c1-220 | sed 's/^/     /'); held "$d.fresh"; }
pins() { grep -n '127.0.0.1\|socket' $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*') pnpm-workspace.yaml package.json 2>/dev/null | cut -c1-170 | sed 's/^/     /' | head -8; }
# row <name> <pnpm major> <yaml> <npmrc> <mode> [VAR=value]
row() {
  local name=$1 major=$2 ws=$3 rc=$4 mode=$5 ev=${6:-ZZ_NONE=1}
  export PATH=$ORIGPATH; usepnpm $major
  echo; echo "######## $name: pnpm $major, $mode; yaml [$ws] npmrc [$rc] env [$ev]"
  mkrc $ROWS/$name "$ws" "$rc" "$ev"; both; commit locked
  echo "== scan --mode $mode --yes --json"
  ( export "$ev"; sp $ROWS/$name scan --mode $mode --yes --json 2>$ROWS/$name.err | summ; echo "   exit=${PIPESTATUS[0]}" )
  cd $ROWS/$name; changed; pins; commit patched
  freshenv $ROWS/$name "$ev"
}
# after <name> [VAR=value] [undo]: vex (plain) in the row's clone, the undo, a frozen install of a new clone.
after() {
  local name=$1 ev=${2:-ZZ_NONE=1} undo=${3:-rollback}
  echo "== vex (plain) in the clone"; ( export "$ev"; sp $ROWS/$name.fresh vex --product pkg:npm/root@1.0.0 > $ROWS/$name.vex.out 2>$ROWS/$name.vex.err; echo "   exit=$?"; head -c 200 $ROWS/$name.vex.out | tr '\n' ' '; echo
  grep -m3 -i "branch\|omitting" $ROWS/$name.vex.err | cut -c1-260 | sed 's/^/     /' )
  cd $ROWS/$name; echo "== $undo --yes --json"; ( export "$ev"; sp $ROWS/$name $undo --yes --json 2>>$ROWS/$name.err | summ ); changed; commit undone
  freshenv $ROWS/$name "$ev"
}
# plain <name> <pnpm major> <yaml> <npmrc> <mode> [VAR=value]: a frozen install of a fresh clone
# before the scan, the scan without --json, the same install after it.
plain() {
  local name=$1 major=$2 ws=$3 rc=$4 mode=$5 ev=${6:-ZZ_NONE=1}
  export PATH=$ORIGPATH; usepnpm $major
  echo; echo "######## $name: pnpm $major, $mode (plain); yaml [$ws] npmrc [$rc] env [$ev]"
  mkrc $ROWS/$name "$ws" "$rc" "$ev"; both; commit locked
  echo "-- before the scan:"; freshenv $ROWS/$name "$ev"
  cd $ROWS/$name; echo "== scan --mode $mode --yes"
  ( export "$ev"; sp $ROWS/$name scan --mode $mode --yes > $ROWS/$name.out 2> $ROWS/$name.err; echo "   exit=$?" )
  sed "s|$ROWS/$name|<project>|g" $ROWS/$name.out $ROWS/$name.err | grep -v '^\s*$' | cut -c1-260 | sed 's/^/   | /' | head -24
  changed; commit patched
  echo "-- after the scan:"; freshenv $ROWS/$name "$ev"
}
