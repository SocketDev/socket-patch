# Two JavaScript projects on one package cache, hosted and vendored (entry 12-25 13Z)

The twin of `../pycaches/` for the npm family: what a hosted or vendored
patch does to the machine's other projects through the cache each tool
keeps by default (#3090 and #3091 are the two stores where it goes wrong).

`two.sh <label> <npm|pnpm|yarn1|berry> <hosted|vendored>`: projects A and
B lock `ms@2.1.3` and share npm's cache, pnpm's store, Yarn classic's
cache folder and Yarn berry's global folder with its default global
cache. B is never scanned. Every check is a frozen install into an empty
`node_modules`: B and A before the scan, A after it, B again, A after a
scan that finds a newer patch, B again, A after the undo, B again.
`COLD=1` deletes the shared cache after the first scan, so the patched
build is the first one the cache holds. `ROWS_HOME` holds `sp-main` and
`hapi.py`; `BERRY_JS` is the `yarn.js` of `npm i @yarnpkg/cli-dist@<v>`.
The script starts `hapi.py` itself, and again with `HAPI_SEED=1` for the
newer patch, on `PORT` (8477).

On 585a105 with npm 10.9.9, pnpm 10.28.0, Yarn 1.22.22 and Yarn 4.12.0
(`nodeLinker: node-modules`), both modes, warm and cold: A installs the
patch after the scan, the newer patch after the second scan and the
upstream build after the undo; B installs the upstream build every time;
each lock comes back byte for byte. Every store names an entry by its
content or by a URL or path that holds the patch uuid: Yarn classic by
the `#<sha1>` fragment, Yarn berry by the locator's hash
(`ms-npm-2.1.3-…`, `ms-http-…` and `ms-file-…` side by side).
