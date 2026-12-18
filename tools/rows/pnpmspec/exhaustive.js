// Exhaustive one-word check of the new rule against five node-semver
// releases: every word up to a length over a small alphabet.
//   tag verdict (Some(false) whatever the version) => validRange must be null
//   any verdict (range_admits("*"))                => validRange must be "*"
//   any other Some(_) from the range reader        => must match intersects()
'use strict';
const { overrideApplies, overrideAppliesOld, partialVersion } = require('./port.js');
const libs = ['s738', 's754', 's763', 's772', 's786'].map(n => [require(`${n}/package.json`).version, require(n)]);
const VERSIONS = ['1.4.2', '0.0.4', '1.0.0', '0.0.0', '11.4.2', '4.1.1', '0.1.0', '10.0.0', '1.1.1'];
const esc = s => JSON.stringify(s).replace(/[^\x20-\x7e]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
let n = 0, tags = 0, anys = 0;
const cnt = {}; const push = (arr, key, v) => { cnt[key] = (cnt[key] || 0) + 1; if (arr.length < 400000) arr.push(v); };
const bad = { tagIsRange: [], anyIsNotStar: [], falseButApplies: [], trueButLeft: new Map(), changedToNone: new Map() };
function check(w) {
  n++;
  const valid = libs.map(([, s]) => s.validRange(w));
  const plain = /^[A-Za-z0-9._-]+$/.test(w), word = /^[A-Za-z0-9._+*-]+$/.test(w);
  const p = word ? partialVersion(w) : undefined;
  if (p === null && plain) { tags++; if (valid.some(v => v !== null)) bad.tagIsRange.push(`${esc(w)} ${JSON.stringify(valid)}`); }
  if (p === 'any') { anys++; if (valid.some(v => v !== '*')) bad.anyIsNotStar.push(`${esc(w)} ${JSON.stringify(valid)}`); }
  for (const version of VERSIONS) {
    const got = overrideApplies(w, version);
    if (got === null) continue;
    const truths = libs.map(([, s], i) => w === version || (valid[i] != null && s.intersects(w, version)));
    if (got === false && truths.some(Boolean)) bad.falseButApplies.push(`${esc(w)} @${version}`);
    if (got === true && !truths.every(Boolean)) {
      const old = overrideAppliesOld(w, version);
      const k = old === true ? 'same at 76441c8' : `changed (old=${old})`;
      if (!bad.trueButLeft.has(k)) bad.trueButLeft.set(k, []);
      bad.trueButLeft.get(k).push(`${esc(w)} @${version} left-in=${libs.filter((_, i) => !truths[i]).map(([v]) => v)}`);
    }
  }
}
function all(alphabet, maxLen) {
  const rec = (prefix, left) => { if (prefix) check(prefix); if (!left) return; for (const c of alphabet) rec(prefix + c, left - 1); };
  rec('', maxLen);
}
const seenW = new Set();
const once = w => { if (!seenW.has(w)) { seenW.add(w); check(w); } };
const allOnce = (alphabet, maxLen) => { const rec = (prefix, left) => { if (prefix) once(prefix); if (!left) return; for (const c of alphabet) rec(prefix + c, left - 1); }; rec('', maxLen); };
allOnce(['0', '1', '4', 'x', 'X', '*', 'v', '.', '-', '+', 'a'], 5);
const n1 = n;
allOnce(['1', 'x', 'v', '.', '-', '*', '+', 'a'], 6);
allOnce(['1', 'x', 'v', '.', '-'], 8);
allOnce(['0', '1', 'x', '.', '-', 'v'], 7);
console.log(`words: ${n1} (11 letters, length <= 5) + ${n - n1} more (8 letters <= 6, 5 letters <= 8, 6 letters <= 7); tag verdicts ${tags}, all-wildcard verdicts ${anys}`);
console.log('tag verdict on a word some node-semver release reads as a range:', bad.tagIsRange.length, bad.tagIsRange.slice(0, 20));
console.log('all-wildcard verdict on a word that is not "*" to some release:', bad.anyIsNotStar.length, bad.anyIsNotStar.slice(0, 20));
console.log('Some(false) though pnpm applies (any release):', bad.falseButApplies.length, bad.falseButApplies.slice(0, 20));
for (const [k, list] of bad.trueButLeft) {
  const only786 = list.filter(l => /left-in=7\.8\.6$/.test(l)).length;
  const zero = list.filter(l => !/left-in=7\.8\.6$/.test(l) && /(^"|[^0-9.])0[0-9]|\.0[0-9]/.test(l.split(' @')[0])).length;
  const rest = list.filter(l => !/left-in=7\.8\.6$/.test(l) && !/(^"|[^0-9.])0[0-9]|\.0[0-9]/.test(l.split(' @')[0]));
  console.log(`Some(true) though some release leaves alone, ${k}: ${list.length} (only 7.8.6: ${only786}; leading zero: ${zero}; other: ${rest.length})`, rest.slice(0, 20));
}
