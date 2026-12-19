// Addon rows on main's build: option bounds, mark kinds, unsafe tree paths, result key shapes.
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import path from 'node:path'
const require = createRequire(import.meta.url)
const repo = process.env.REPO ?? process.cwd()
const addon = require(`${repo}/crates/socket-patch-node/npm/index.js`)
const fixtureDir = `${repo}/crates/socket-patch-core/tests/fixtures/redirect/npm/package-lock-v3/basic`
const inputLock = readFileSync(path.join(fixtureDir, 'input/package-lock.json'))
const overrides = JSON.parse(readFileSync(path.join(fixtureDir, 'overrides.json'), 'utf8'))
const patches = overrides.map((o) => ({
  purl: `pkg:${o.ecosystem}/${o.namespace ? `${o.namespace}/` : ''}${o.name}@${o.version}`,
  uuid: o.patchUuid,
  reference: { status: 'granted', url: o.artifactUrl, purl: null,
    artifacts: [{ kind: 'tarball', url: o.artifactUrl, integrity: o.integrity }],
    registryOverride: o.registryOverride ?? null },
}))
function provider(over = {}) {
  return {
    async searchPatchesBatch({ components }) {
      const packages = []
      for (const { purl } of components) {
        const m = patches.filter((p) => p.purl === purl)
        if (m.length) packages.push({ purl, patches: m.map((p) => ({ uuid: p.uuid, purl, tier: 'free', cveIds: [], ghsaIds: ['GHSA-test-aaaa-bbbb'], severity: 'high', title: 'fixture' })) })
      }
      return { ok: true, value: { packages, canAccessPaidPatches: false } }
    },
    async searchPatchesByPackage({ purl }) {
      return { ok: true, value: { patches: patches.filter((p) => p.purl === purl).map((p) => ({ uuid: p.uuid, purl, publishedAt: '2024-01-01T00:00:00Z', description: 'fixture', license: 'MIT', tier: 'free', vulnerabilities: { 'GHSA-test-aaaa-bbbb': { cves: ['CVE-2024-0001'], summary: 's', severity: 'high', description: 'd' } } })), canAccessPaidPatches: false } }
    },
    async fetchRegistryReferences({ uuids }) {
      const results = {}
      for (const u of uuids) { const p = patches.find((x) => x.uuid === u); if (p) results[u] = p.reference }
      return { ok: true, value: { results } }
    },
    async downloadArtifact() { return { ok: false, error: { kind: 'not_found', message: 'none' } } },
    ...over,
  }
}
const files = { 'package-lock.json': inputLock, 'package.json': Buffer.from('{"name":"consumer","version":"1.0.0"}\n') }
function session(options, prov = provider(), extra = {}) {
  const s = new addon.HostedScanSession({ orgSlug: 'test-org', ...options }, prov)
  for (const [p, b] of Object.entries({ ...files, ...extra })) { s.pushChunk(p, b); s.endFile(p) }
  return s
}
const tryNew = (label, options) => {
  try { new addon.HostedScanSession(options, provider()); console.log(`${label}: accepted`) }
  catch (e) { console.log(`${label}: ${e.code ?? e.name} (${e.kind ?? ''}) ${String(e.message).slice(0, 110)}`) }
}
console.log('== option bounds (d.ts: batchSize 1..500; providerConcurrency, requestTimeoutMs)')
for (const [k, vs] of Object.entries({ batchSize: [0, 1, 500, 501, 1.5, '100', null], providerConcurrency: [0, 1, 64, 65, 100000], requestTimeoutMs: [0, 1, -1], maxNewPatches: [0, 'none', 'None', -1, 1.5, '0', null], maxNewPatchesCap: [0, 'none', -1], minSeverity: ['critical', 'moderate', 'none', 'HIGH', 'bogus'], ecosystems: [['npm'], ['deno'], ['NPM']], dryRun: [true, 'yes', 1, null] })) {
  for (const v of vs) tryNew(`  ${k}=${JSON.stringify(v)}`, { orgSlug: 'test-org', [k]: v })
}
tryNew('  unknown key maxNewPatchs=0', { orgSlug: 'test-org', maxNewPatchs: 0 })
tryNew('  orgSlug missing', {})
console.log('== mark kinds (d.ts: present | symlink | binary_skipped | oversize | lfs_pointer)')
for (const kind of ['present', 'symlink', 'binary_skipped', 'oversize', 'lfs_pointer', 'Present', 'binary-skipped', '']) {
  const s = new addon.HostedScanSession({ orgSlug: 'test-org' }, provider())
  try { s.markPresent('x/yarn.lock', kind); console.log(`  ${JSON.stringify(kind)}: accepted`) } catch (e) { console.log(`  ${JSON.stringify(kind)}: ${e.code}`) }
}
console.log('== default limits (d.ts: maxFileBytes 20 MiB, maxTotalBytes 64 MiB, maxFiles 2000)')
{
  const s = new addon.HostedScanSession({ orgSlug: 'test-org' }, provider())
  const mib = Buffer.alloc(1024 * 1024, 0x61)
  let n = 0
  try { for (; n < 40; n += 1) s.pushChunk('a/package-lock.json', mib) } catch (e) { console.log(`  one file: refused at MiB ${n + 1} with ${e.code}`) }
  const t = new addon.HostedScanSession({ orgSlug: 'test-org' }, provider())
  let total = 0
  try { for (let f = 0; f < 10; f += 1) for (let i = 0; i < 16; i += 1) { t.pushChunk(`r${f}/package-lock.json`, mib); total += 1 } } catch (e) { console.log(`  total: refused at MiB ${total + 1} with ${e.code}`) }
  const c = new addon.HostedScanSession({ orgSlug: 'test-org' }, provider())
  let count = 0
  try { for (; count < 2100; count += 1) c.markPresent(`d${count}/yarn.lock`, 'present') } catch (e) { console.log(`  files: refused at file ${count + 1} with ${e.code}`) }
}
console.log('== unsafe tree paths: selection vs session')
{
  const bad = ['a\\b/package-lock.json', 'x/../package-lock.json', './package-lock.json', '/abs/package-lock.json', 'c\u0001/package-lock.json', 'd//package-lock.json', 'é/package-lock.json', 'sp ace/package-lock.json']
  const tree = bad.map((p) => ({ path: p, mode: '100644', type: 'blob', size: 10 }))
  const sel = addon.selectHostedScanPaths(tree)
  console.log('  fetchText:', JSON.stringify(sel.fetchText), 'roots:', JSON.stringify(sel.roots))
  console.log('  ignored:', JSON.stringify(sel.ignoredSample))
  for (const p of bad) {
    const s = new addon.HostedScanSession({ orgSlug: 'test-org' }, provider())
    let r = 'accepted'
    try { s.pushChunk(p, Buffer.from('{}')) } catch (e) { r = e.code }
    console.log(`  pushChunk ${JSON.stringify(p)}: ${r}; selected: ${sel.fetchText.includes(p)}`)
  }
}
console.log('== result key shapes')
const keys = new Map()
function walk(v, at) {
  if (Array.isArray(v)) { if (!keys.has(at)) keys.set(at, new Set()); keys.get(at).add('array'); v.forEach((x) => walk(x, `${at}[]`)); return }
  if (Buffer.isBuffer(v)) { (keys.get(at) ?? keys.set(at, new Set()).get(at)).add('Buffer'); return }
  if (v !== null && typeof v === 'object') {
    if (/providerCalls$|phaseMs$/.test(at)) { (keys.get(at) ?? keys.set(at, new Set()).get(at)).add('record'); return }
    for (const [k, x] of Object.entries(v)) walk(x, `${at}.${k}`)
    return
  }
  (keys.get(at) ?? keys.set(at, new Set()).get(at)).add(v === null ? 'null' : typeof v)
}
const runs = {
  wet: () => session({}).finish(),
  dry: () => session({ dryRun: true }).finish(),
  capped: () => session({ maxNewPatches: 0 }).finish(),
  failed: () => session({}, provider({ searchPatchesBatch: async () => ({ ok: false, error: { kind: 'unauthorized', message: 'no' } }) })).finish(),
  policyError: () => session({ policyPaths: ['socket.yml'] }, provider(), { 'socket.yml': Buffer.from('version: [\n') }).finish(),
  policy: () => session({}, provider(), { 'socket.yml': Buffer.from('version: 2\npatches:\n  minSeverity: critical\n') }).finish(),
  refFail: () => session({}, provider({ fetchRegistryReferences: async () => ({ ok: false, error: { kind: 'network', message: 'down' } }) })).finish(),
  empty: () => new addon.HostedScanSession({ orgSlug: 'test-org' }, provider()).finish(),
}
const top = {}
for (const [name, run] of Object.entries(runs)) {
  try { const r = await run(); walk(r, 'result'); top[name] = Object.keys(r).sort().join(',') + ' | project: ' + (r.projects[0] ? Object.keys(r.projects[0]).sort().join(',') : '-') } catch (e) { top[name] = `REJECTED ${e.code}: ${e.message}` }
}
for (const [n, t] of Object.entries(top)) console.log(`  ${n}: ${t}`)
for (const [k, t] of [...keys.entries()].sort()) if (!k.includes('.redirect.') && !k.includes('.policy.') && !k.includes('.rollout.')) console.log(`    ${k}: ${[...t].join('|')}`)
const sel = addon.selectHostedScanPaths([{ path: 'package-lock.json', mode: '100644', type: 'blob', size: 3 }, { path: 'socket.yml', mode: '100644', type: 'blob', size: 3 }], { policyFiles: [{ path: 'socket.yml', text: 'version: 2\n' }] })
console.log('  selection keys:', Object.keys(sel).sort().join(','), JSON.stringify(sel))
const selErr = addon.selectHostedScanPaths([{ path: 'package-lock.json', mode: '100644', type: 'blob', size: 3 }, { path: 'socket.yml', mode: '100644', type: 'blob', size: 3 }], { policyFiles: [{ path: 'socket.yml', text: 'version: [\n' }] })
console.log('  selection (bad policy):', JSON.stringify(selErr).slice(0, 400))
