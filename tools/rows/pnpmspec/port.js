// Faithful JS port of version.rs: version_bounds, comparators, range_admits,
// override_applies (new, HEAD) and override_applies_old (76441c8).
// Option<bool> is modelled as true | false | null.
'use strict';
const U64MAX = (1n << 64n) - 1n;
// Unicode White_Space, what Rust's str::trim / split_whitespace use.
const WS = '\\u0009-\\u000D\\u0020\\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000';
const TRIM_RE = new RegExp(`^[${WS}]+|[${WS}]+$`, 'g');
const SPLIT_RE = new RegExp(`[${WS}]+`);
const rtrim = s => s.replace(TRIM_RE, '');
const splitWs = s => s.split(SPLIT_RE).filter(w => w !== '');
// Rust `str::parse::<u64>()`: optional '+', one or more ASCII digits, no overflow.
function parseU64(s) {
  if (s.startsWith('+')) s = s.slice(1);
  if (!/^[0-9]+$/.test(s)) return null;
  const n = BigInt(s);
  return n > U64MAX ? null : n;
}
const cmp = (a, b) => { for (let i = 0; i < 3; i++) { if (a[i] < b[i]) return -1; if (a[i] > b[i]) return 1; } return 0; };
const wild = p => p === 'x' || p === 'X' || p === '*';

function versionBounds(spec) {
  spec = rtrim(spec);
  if (spec === '') return null;
  let op = '=', rest = spec;
  if (spec[0] === '^' || spec[0] === '~' || spec[0] === '=') { op = spec[0]; rest = spec.slice(1); }
  if (rest.startsWith('v')) rest = rest.slice(1);
  const core = rest.split(/[-+]/)[0];
  const parts = core.split('.');
  const major = parseU64(parts[0]);
  if (major === null) return null;
  let minor = null, patch = null;
  if (parts.length > 1 && !wild(parts[1])) { minor = parseU64(parts[1]); if (minor === null) return null; }
  if (parts.length > 2 && !wild(parts[2])) { patch = parseU64(parts[2]); if (patch === null) return null; }
  if (parts.length > 3) return null;
  const MAX = U64MAX;
  if (minor === null) return [[major, 0n, 0n], [major, MAX, MAX]];
  if (op === '^' && major > 0n) return [[major, minor, patch ?? 0n], [major, MAX, MAX]];
  if (op === '=' && patch !== null) return [[major, minor, patch], [major, minor, patch]];
  return [[major, minor, patch ?? 0n], [major, minor, MAX]];
}

function comparators(alternative) {
  const tokens = [];
  let operator = '';
  for (const word of splitWs(alternative)) {
    if (['>=', '>', '<=', '<', '=', '^', '~'].includes(word)) {
      if (operator !== '') return null;
      operator = word;
    } else {
      tokens.push(operator + word);
      operator = '';
    }
  }
  return operator === '' && tokens.length > 0 ? tokens : null;
}

const NONE = Symbol('none');
function rangeAdmits(spec, version) {
  const plain = t => !/[-+]/.test(t);
  const vb = versionBounds(version);
  if (vb === null || cmp(vb[0], vb[1]) !== 0 || !plain(version)) return null;
  const release = vb[0];
  let admitted = false;
  try {
    for (const alternative of spec.split('||')) {
      const tokens = comparators(alternative);
      if (tokens === null) return null;
      let thisOne;
      const q = t => { const b = versionBounds(t); if (b === null) throw NONE; return b; };
      if (tokens.length === 3 && tokens[1] === '-') {
        const [low, , high] = tokens;
        if (!plain(low) || !plain(high)) return null;
        // `a?.0 <= release && release <= b?.1`: the right side is not read
        // when the left side is false.
        thisOne = cmp(q(low)[0], release) <= 0 && cmp(release, q(high)[1]) <= 0;
      } else {
        let all = true;
        for (const token of tokens) {
          if (!plain(token)) return null;
          if (token === '*' || token === 'x' || token === 'X') continue;
          let r;
          if (token.startsWith('>=')) r = cmp(release, q(token.slice(2))[0]) >= 0;
          else if (token.startsWith('>')) r = cmp(release, q(token.slice(1))[1]) > 0;
          else if (token.startsWith('<=')) r = cmp(release, q(token.slice(2))[1]) <= 0;
          else if (token.startsWith('<')) r = cmp(release, q(token.slice(1))[0]) < 0;
          else { const [lo, hi] = q(token); r = cmp(lo, release) <= 0 && cmp(release, hi) <= 0; }
          all = all && r; // `all &= r` after r is evaluated
        }
        thisOne = all;
      }
      admitted = admitted || thisOne;
    }
  } catch (e) { if (e === NONE) return null; throw e; }
  return admitted;
}

const isAsciiAlnum = c => /^[A-Za-z0-9]$/.test(c);
function partialVersion(word) { // null | 'any' | 'other'
  const prefix = word.length - word.replace(/^v+/, '').length;
  word = word.replace(/^v+/, '');
  const at = word.search(/[-+]/);
  const core = at < 0 ? word : word.slice(0, at);
  const tail = at < 0 ? null : word.slice(at + 1);
  const number = p => p !== '' && /^[0-9]+$/.test(p);
  const parts = core.split('.');
  if (parts.length > 3 || !parts.every(p => wild(p) || number(p))) return null;
  // `vv1.4.2` is no range to npm, though `vv1.4` and `vv1.4.x` are.
  if (prefix > 1 && parts.length === 3 && parts.every(number)) return null;
  if (tail !== null && (parts.length < 3 || tail === '')) return null;
  if (tail === null && parts.every(wild)) return 'any';
  return 'other';
}

function overrideApplies(spec, version) {
  spec = rtrim(spec);
  if (spec === '') return true;
  if (spec.startsWith('catalog:')) return null;
  if (/[:/]/.test(spec)) return false;
  const wordWith = more => [...spec].every(c => isAsciiAlnum(c) || c === '.' || c === '_' || c === '-' || more.includes(c));
  if (wordWith(['+', '*'])) {
    const p = partialVersion(spec);
    if (p === 'any') return rangeAdmits('*', version);
    if (p === null && wordWith([])) return false;
  }
  return rangeAdmits(spec, version);
}

function overrideAppliesOld(spec, version) {
  spec = rtrim(spec);
  if (spec === '') return true;
  if (spec.startsWith('catalog:')) return null;
  const parts = spec.split('.');
  const leads = wild(parts[0]);
  if (leads && parts.slice(1).every(wild)) return rangeAdmits('*', version);
  const chars = [...spec];
  const first = chars[0] ?? '\0';
  const tag = /^[A-Za-z]$/.test(first) && !leads &&
    !(first === 'v' && /^[0-9]/.test(spec.slice(1))) &&
    chars.every(c => isAsciiAlnum(c) || c === '.' || c === '_' || c === '-');
  if (tag || /[:/]/.test(spec)) return false;
  return rangeAdmits(spec, version);
}

module.exports = { versionBounds, comparators, rangeAdmits, partialVersion, overrideApplies, overrideAppliesOld, U64MAX };
