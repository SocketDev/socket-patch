// A provider failure whose text holds a URL credential: where the engine's result carries it.
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
const require = createRequire(import.meta.url)
const repo = process.env.REPO ?? process.cwd()
const addon = require(`${repo}/crates/socket-patch-node/npm/index.js`)
const dir = `${repo}/crates/socket-patch-core/tests/fixtures/redirect/npm/package-lock-v3/basic`
const lock = readFileSync(`${dir}/input/package-lock.json`)
const o = JSON.parse(readFileSync(`${dir}/overrides.json`, 'utf8'))[0]
const purl = `pkg:npm/${o.name}@${o.version}`
const TOKEN = 'S3CRETTOKEN0123456789'
const text = `GET https://bot:${TOKEN}@db.example/v0/patches?token=${TOKEN} failed: 503`
const fail = async () => ({ ok: false, error: { kind: 'network', message: text } })
const ok = {
  searchPatchesBatch: async () => ({ ok: true, value: { packages: [{ purl, patches: [{ uuid: o.patchUuid, purl, tier: 'free', cveIds: [], ghsaIds: ['GHSA-test-aaaa-bbbb'], severity: 'high', title: 't' }] }], canAccessPaidPatches: false } }),
  searchPatchesByPackage: async () => ({ ok: true, value: { patches: [{ uuid: o.patchUuid, purl, publishedAt: '2024-01-01T00:00:00Z', description: 'd', license: 'MIT', tier: 'free', vulnerabilities: {} }], canAccessPaidPatches: false } }),
  fetchRegistryReferences: async () => ({ ok: true, value: { results: { [o.patchUuid]: { status: 'granted', url: o.artifactUrl, purl: null, artifacts: [{ kind: 'tarball', url: o.artifactUrl, integrity: o.integrity }], registryOverride: o.registryOverride ?? null } } } }),
  downloadArtifact: fail,
}
function where(v, at, out) {
  if (typeof v === 'string') { if (v.includes(TOKEN)) out.push(`${at}: ${v.slice(0, 160)}`) }
  else if (Array.isArray(v)) v.forEach((x, i) => where(x, `${at}[${i}]`, out))
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) where(x, `${at}.${k}`, out)
  return out
}
for (const method of ['searchPatchesBatch', 'searchPatchesByPackage', 'fetchRegistryReferences']) {
  const s = new addon.HostedScanSession({ orgSlug: 'test-org' }, { ...ok, [method]: fail })
  s.pushChunk('package-lock.json', lock); s.endFile('package-lock.json')
  s.pushChunk('package.json', Buffer.from('{"name":"c","version":"1.0.0"}\n')); s.endFile('package.json')
  const r = await s.finish()
  const { changedFiles, ...rest } = r
  const hits = where(rest, 'result', [])
  console.log(`${method} fails: project error ${r.projects[0]?.error?.code ?? '-'}; warnings ${r.warnings.map((w) => w.code).join(',') || '-'}; token in ${hits.length} place(s)`)
  for (const h of hits) console.log(`    ${h}`)
  const red = JSON.stringify(rest).match(/<redacted>/g)?.length ?? 0
  console.log(`    "<redacted>" occurrences: ${red}`)
}
// One failed chunk of two (batchSize 1, two roots with different packages): the warning's text.
{
  let n = 0
  const s = new addon.HostedScanSession({ orgSlug: 'test-org', batchSize: 1, providerConcurrency: 1 }, { ...ok, searchPatchesBatch: async (q) => ((n += 1) === 1 ? fail() : ok.searchPatchesBatch(q)) })
  const two = JSON.parse(lock.toString('utf8'))
  two.packages['node_modules/zzz-other'] = { version: '1.0.0', resolved: 'https://registry.npmjs.org/zzz-other/-/zzz-other-1.0.0.tgz', integrity: `sha512-${'A'.repeat(86)}==` }
  s.pushChunk('package-lock.json', Buffer.from(JSON.stringify(two, null, 2))); s.endFile('package-lock.json')
  s.pushChunk('package.json', Buffer.from('{"name":"c","version":"1.0.0"}\n')); s.endFile('package.json')
  const r = await s.finish()
  const { changedFiles, ...rest } = r
  const hits = where(rest, 'result', [])
  console.log(`one failed chunk: project error ${r.projects[0]?.error?.code ?? '-'}; warnings ${r.warnings.map((w) => `${w.code}: ${w.detail.slice(0, 150)}`).join(' | ') || '-'}; token in ${hits.length} place(s)`)
  for (const h of hits) console.log(`    ${h}`)
}
