import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const addon = require(`${process.env.REPO ?? process.cwd()}/crates/socket-patch-node/npm/index.js`)
function bigLock(count) {
  const packages = { '': { name: 'big', version: '1.0.0', dependencies: {} } }
  for (let i = 0; i < count; i += 1) {
    const name = `pkg-${i}`
    packages[''].dependencies[name] = '1.0.0'
    packages[`node_modules/${name}`] = { version: '1.0.0', resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`, integrity: `sha512-${'A'.repeat(86)}==` }
  }
  return Buffer.from(JSON.stringify({ name: 'big', version: '1.0.0', lockfileVersion: 3, requires: true, packages }))
}
const lock = bigLock(60000)
const nroots = Number(process.env.ROOTS ?? 3)
const roots = Array.from({ length: nroots }, (_, i) => `r${i}`)
const provider = { searchPatchesBatch: async () => ({ ok: true, value: { packages: [], canAccessPaidPatches: false } }), searchPatchesByPackage: async () => ({ ok: true, value: { patches: [], canAccessPaidPatches: false } }), fetchRegistryReferences: async () => ({ ok: true, value: { results: {} } }), downloadArtifact: async () => ({ ok: false, error: { kind: 'not_found', message: '' } }) }
const start = () => {
  const session = new addon.HostedScanSession({ orgSlug: 'test-org', dryRun: true, projectRoots: roots, limits: { maxPurls: 2000000, maxTotalBytes: 1024 * 1024 * 1024 } }, provider)
  for (const root of roots) { session.pushChunk(`${root}/package-lock.json`, lock); session.endFile(`${root}/package-lock.json`); session.markPresent(`${root}/package.json`, 'present') }
  return session
}
const baseline = await start().finish()
const inventoryMs = baseline.stats.phaseMs.inventory
const out = []
for (let i = 0; i < Number(process.env.N ?? 5); i += 1) {
  const session = start()
  const pending = session.finish()
  await new Promise((r) => setTimeout(r, 20))
  const at = performance.now()
  session.cancel()
  await pending.catch(() => {})
  out.push(Math.round(performance.now() - at))
  await new Promise((r) => setTimeout(r, Number(process.env.PAUSE ?? 0)))
}
console.log(`${process.env.LABEL}: roots=${nroots} inventory=${inventoryMs} ms, threshold inventory/3=${Math.round(inventoryMs / 3)} ms, latency after cancel: ${out.join(', ')} ms`)
