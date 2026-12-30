#!/bin/bash
# cargoinline.sh <serve.out of `socket-patch-bench serve cargo/hosted`>: #2741's rows on the
# built binary and real cargo. The bench's hosted Cargo project with a cargo config that
# spells `registries` inline, and a pinned project whose block is respelled as an entry of
# `[registries]`. Prints one line per step.
set -u
CMD=$(sed -n 4p "$1"); PROJ=${CMD##* --cwd }; WORK=$(dirname "$PROJ")
ENVP=${CMD%% scan --json*}                      # env -i … <binary>
sp() { local d=$1; shift; $ENVP "$@" --cwd "$d" 2>&1; }
meta() { ( cd "$1" && cargo metadata --no-deps --offline --format-version 1 >/dev/null 2>"$1/../$(basename "$1").cargoerr"; echo "exit $? $(grep -m1 -E 'TOML parse error|duplicate key|cannot extend|error:' "$1/../$(basename "$1").cargoerr" | cut -c1-110)" ); }
sum() { python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print('not JSON'); sys.exit()
s=d.get('summary',{})
codes=sorted({w.get('code','?') for w in d.get('warnings',[])}|{e.get('errorCode') for e in d.get('events',[]) if e.get('errorCode')})
print('status=%s applied=%s skipped=%s rewritten=%s codes=%s'%(d.get('status'),s.get('applied'),s.get('skipped'),d.get('rewrittenFiles'),codes))"; }
mk() { local d=$WORK/$1; mkdir "$d" && cp -a "$PROJ/." "$d/" && echo "$d"; }
scan() { local d=$1; out=$(sp "$d" scan --mode hosted --yes --json); echo "exit $? $(printf '%s' "$out" | sum)"; }

d=$(mk row-control)
echo "control  cargo before: $(meta "$d")"; echo "control  scan:         $(scan "$d")"; echo "control  cargo after:  $(meta "$d")"
echo "control  scan again:   $(scan "$d")"

d=$(mk row-inline); mkdir -p "$d/.cargo"
printf 'registries = { mine = { index = "sparse+https://example.test/index/" } }\n' > "$d/.cargo/config.toml"
cp "$d/.cargo/config.toml" "$WORK/row-inline.config.before"
echo "inline   cargo before: $(meta "$d")"; echo "inline   scan:         $(scan "$d")"
cmp -s "$d/.cargo/config.toml" "$WORK/row-inline.config.before" && echo "inline   config:       unchanged" || echo "inline   config:       CHANGED"
( cd "$d" && git status --porcelain | tr '\n' ' ' | sed 's/^/inline   git status:   /'; echo )
echo "inline   cargo after:  $(meta "$d")"; echo "inline   scan again:   $(scan "$d")"

# Second shape: the control's pinned config respelled as an entry of [registries].
d=$(mk row-respelled); scan "$d" >/dev/null
reg=$(grep -o 'registries\.socket-patch-[0-9a-f-]*' "$d/.cargo/config.toml" | head -1 | cut -d. -f2)
idx=$(grep -m1 '^index' "$d/.cargo/config.toml" | sed 's/^index *= *//')
for shape in inline dotted; do
  e=$(mk row-respelled-$shape); rm -rf "$e"; cp -a "$d" "$e"
  if [ $shape = inline ]; then printf '[registries]\n%s = { index = %s }\n' "$reg" "$idx" > "$e/.cargo/config.toml"
  else printf '[registries]\n%s.index = %s\n' "$reg" "$idx" > "$e/.cargo/config.toml"; fi
  cp "$e/.cargo/config.toml" "$WORK/row-respelled-$shape.config.before"
  echo "respelled-$shape  cargo before: $(meta "$e")"; echo "respelled-$shape  scan:         $(scan "$e")"
  cmp -s "$e/.cargo/config.toml" "$WORK/row-respelled-$shape.config.before" && echo "respelled-$shape  config:       unchanged" || { echo "respelled-$shape  config:       CHANGED"; cat "$e/.cargo/config.toml" | sed 's/^/    /' | cut -c1-110; }
  echo "respelled-$shape  cargo after:  $(meta "$e")"
done
