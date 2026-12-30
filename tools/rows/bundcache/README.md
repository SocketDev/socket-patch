# bundcache: a bundler's cache after a patch

#2340 (a decision issue) is webpack's persistent cache and Next.js's. Its "Not run" line named
Rspack, Parcel and Vite's pre-bundle. These rows run them (entry 12-30 19Z; comments on
#2340 and #2339). The patch makes `left-pad` 1.3.0 return `socket-patched-1`.

- `vite_agent.sh <work> <cli> <vite version> <base port>`: the dev server before an agent-mode
  patch, after it with `node_modules/.vite` kept, with `--force`, after a rollback, and what
  `vite build` emits. The record is staged by `../stage.py` and applied offline.
  8.4.6, 7.3.8 and 5.4.21: the dev server renders `007` after the patch; the build is right.
- `vite_modes.sh <work> <cli> <hapi port> <vite version> <base port>`: `cacheDir` outside
  `node_modules`, a hosted and a vendored scan, `npm ci`, the dev server. Both render the patch.
- `rspack_agent.sh <work> <cli> [managed]`: Rspack 2.4.0 with `cache: { type: 'persistent' }`.
  The cached build prints `007` after the patch. `managed` adds `snapshot: { managedPaths: [] }`
  and prints the patch: the control for the cause.
- `rspack_modes.sh <work> <cli> <hapi port>`: the cache outside `node_modules`, hosted and
  vendored, `npm ci`: the cached build prints `007` in both.
- `parcel_agent.sh <work> <cli>`: Parcel 2.16.4, `.parcel-cache` kept: clean.
- `devrow.sh <project> <port> <label> [dev args]`: starts the dev server as
  `node node_modules/vite/bin/vite.js` (`DEV_CMD` for another), prints the text a headless
  Chromium renders (`page.cjs`, Playwright), stops the server by its process id.

The stand-in for the hosted and vendored rows, with a marker that survives the package's own
last line (`module.exports = leftPad`):

```
HAPI_MARKER="Object.defineProperty(module, 'exports', { get: function () { return function () { return 'socket-patched-1'; }; }, set: function () {} });" \
  python3 ../hapi.py <port> <log> left-pad@1.3.0 &        # stop it by its process id
```

Things that went wrong first:
- `npx vite &` leaves the server running after `kill $!` (the pid is npx's), and Vite 8
  refuses a second dev server for the project ("Found another Vite dev process"). Start
  `node node_modules/vite/bin/vite.js`.
- `curl` to `localhost` goes through the session's proxy and answers before the server is up.
  Pass `--noproxy '*'`.
- Parcel 2.16.4 does not start with `@lezer/lr` 1.4.13 or 1.4.14 ("Undefined dialect json
  specified"); the script pins 1.4.2 with an npm override.
- After a vendored scan, `npm install` over a tree that holds `node_modules/.vite` leaves
  the package unpatched (#2339). Use `npm ci` in a row that needs the patched copy.
