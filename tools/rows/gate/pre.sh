# Sourced as extrow.sh's PRE (berry): the steps between the scan and the undo.
# A cold immutable install, a plain install, what loads, vex, a second scan.
cp yarn.lock $w/l0
(unset CI; YARN_ENABLE_GLOBAL_CACHE=false node $YBJS install --immutable > $w/cold.log 2>&1; echo "  cold immutable install: exit $?"; grep -m3 'YN00[0-9][0-9]: .*\(age\|gate\|Error\)\|YN0028\|YN0018' $w/cold.log | cut -c1-220)
(unset CI; YARN_ENABLE_GLOBAL_CACHE=false node $YBJS install > $w/plain.log 2>&1; echo "  plain install: exit $?; lock changed: $(cmp -s yarn.lock $w/l0 && echo no || echo YES)")
echo "  patched files loaded: $(for p in ${LOADS:-ms supports-color}; do node -e "const f=require.resolve('$p');console.log('$p', require('fs').readFileSync(f,'utf8').startsWith('/* socket-patched') ? 'patched' : 'UPSTREAM')" 2>&1 | tail -1; done | tr '\n' ';')"
if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/check.json 2>&1; echo "  vendor --check exit $?"; $SP vex --offline > $w/vex.json 2> $w/vex.err; else $SP vex $API > $w/vex.json 2> $w/vex.err; fi
echo "  vex exit $? $(python3 -c "import json;d=json.load(open('$w/vex.json'));print([(s.get('status'),len(s.get('products',[{}])[0].get('subcomponents',[]))) for s in d.get('statements',[])])" 2>&1 | cut -c1-200)"
cp yarn.lock $w/l1; cp package.json $w/p1
$SP scan --mode $MODE --yes --json $API > $w/s2.json 2>$w/s2.err; echo "  second scan exit $? changed: lock $(cmp -s yarn.lock $w/l1 && echo no || echo YES) package.json $(cmp -s package.json $w/p1 && echo no || echo YES)"; summ $w/s2.json
