#!/bin/bash
# mirror_rows.sh <pm>...: the hosted state of each bench fixture, then each undo with every
# upstream-restore base variable pointing at a stand-in registry (badreg.py) through a URL that
# carries userinfo. Prints exit code and the number of output lines that hold the token.
S=${ROWS_HOME:?a work directory}; HERE=$(cd "$(dirname "$0")" && pwd)
T=s3cr3tT0kenValue123
for pm in "$@"; do
  out=$S/runs/mirror-$pm; mkdir -p $out
  fx=$S/fx/$pm/$pm-hosted/work/project
  purl=$($HERE/sp.sh $pm $fx scan --dry-run --json | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['packages'][0]['purl'])")
  H=$out/hosted; [ -d $H ] || { cp -a $fx $H; $HERE/sp.sh $pm $H scan --json > $out/hosted.out 2> $out/hosted.err; }
  n=0
  for port in 18561 18562 18563 9; do
    B="http://ci-user:$T@127.0.0.1:$port"
    export EXTRA_ENV="SOCKET_NPM_REGISTRY=$B/npm SOCKET_PYPI_JSON_API=$B/pypi SOCKET_PACKAGIST_URL=$B/packagist SOCKET_RUBYGEMS_URL=$B/gems SOCKET_CRATES_INDEX=$B/crates SOCKET_GOPROXY=$B/goproxy GOPROXY=$B/goproxy SOCKET_GOSUMDB_URL=$B/sumdb SOCKET_NUGET_URL=$B/nuget SOCKET_MAVEN_REGISTRY=$B/maven2"
    for cmd in "rollback --yes" "rollback --yes --json" "remove $purl --yes" "vendor --yes" "vendor --yes --json" "scan --mode vendored --yes" "scan --mode vendored --yes --json"; do
      n=$((n+1)); d=$out/p$n; cp -a $H $d
      $HERE/sp.sh $pm $d $cmd > $out/$n.out 2> $out/$n.err; rc=$?
      printf '%-12s %-5s %-3s rc=%s out=%s err=%s  %s\n' $pm $port $n $rc $(grep -c -F $T $out/$n.out) $(grep -c -F $T $out/$n.err) "$cmd"
    done
  done
done
