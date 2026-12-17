#!/bin/bash
# mx.sh <variants dir> <port> [-- scan flags]: par.py over every variant of
# a project (mkvar.py makes them).
here=$(cd "$(dirname "$0")" && pwd)
dir=$1; port=$2; shift 2
for v in $(ls "$dir" | sort); do
  python3 "$here/par.py" "$(basename "$dir")/$v@$port" "$dir/$v" "$port" "$@"
done
