#!/bin/bash
# pass.sh <fx dir> <rows dir> <label> [P]: hostfuzz.py over the files mkws.py wrote, every pm of
# <fx dir>/wsfiles.txt, P at once (default 3). The environment (FZ_BASE, FZ_KINDS, FZ_MAX,
# FZ_CMDS, FZ_BIN) passes through. PMS="a b" picks the pms. Output: <fx dir>/<label>.<pm>.jsonl and .log
FX=$1; ROWS=$2; LABEL=$3; P=${4:-3}
{ if [ -n "${PMS:-}" ]; then printf '%s\n' $PMS; else cut -d' ' -f1 "$FX/wsfiles.txt"; fi; } | xargs -P "$P" -I{} sh -c 'cd "$1" && python3 "$2/filefuzz/hostfuzz.py" "$1" {} "$1/$3.{}.jsonl" $(grep "^{} " wsfiles.txt | cut -d" " -f2-) > "$1/$3.{}.log" 2>&1' sh "$FX" "$ROWS" "$LABEL"
echo "PASS $LABEL DONE"
