#!/bin/bash
# rows.sh <cli> <work dir> [port]: a pip-installed `six` whose file an earlier run patched without
# rewriting `RECORD`, and no before-blob in `.socket/blobs`. `apply` reports `pypi_record_stale` and
# names `rollback --preserve-state` then `apply`; the script follows it offline and online.
set -u; SP_BIN=$1; W=$2; PORT=${3:-18471}; HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf $W; mkdir -p $W && cd $W && python3 -m venv .venv >/dev/null && .venv/bin/pip install -q six==1.17.0 2>/dev/null
SITE=$(ls -d $W/.venv/lib/python3*/site-packages); REC=$SITE/six-1.17.0.dist-info/RECORD
cp $SITE/six.py $W/six.before; cp $REC $W/RECORD.orig; (cat $W/six.before; printf '\n# socket-patched\n') > $W/six.after
python3 $HERE/../stage.py $W "11111111-1111-4111-8111-111111111111=pkg:pypi/six@1.17.0=six.py=$SITE/six.py=\n# socket-patched\n"
BH=$(python3 -c "import hashlib;b=open('$W/six.before','rb').read();print(hashlib.sha256(b'blob %d\0'%len(b)+b).hexdigest())")
X="env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost $SP_BIN"
row() { grep 'six.py' $REC; python3 -c "
import hashlib,base64
b=open('$SITE/six.py','rb').read(); print('  file:', base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode(), len(b), 'patched' if b.endswith(b'socket-patched\n') else 'original')"; }
echo "--- control: apply --offline on the fresh install"; $X apply --offline --cwd $W | tail -2; row
cp $W/RECORD.orig $REC; rm -f $W/.socket/blobs/$BH
echo "--- the earlier run's state: apply --offline"; $X apply --offline --cwd $W; echo "exit=$?"; row
echo "--- the remedy, offline"; $X rollback --preserve-state --offline --yes --cwd $W; echo "exit=$?"; row
python3 $HERE/../cargovendor/cargoapi.py $PORT $W/api.log pkg:pypi/six@1.17.0 11111111-1111-4111-8111-111111111111 six.py $W/six.before $W/six.after >/dev/null 2>&1 & PID=$!; sleep 1
echo "--- the remedy, online"; $X rollback --preserve-state --yes --cwd $W --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT 2>&1 | grep -v 'does not look\|Got: tok'; row
echo "--- apply --offline"; $X apply --offline --cwd $W | tail -2; row; $W/.venv/bin/pip check; kill $PID
