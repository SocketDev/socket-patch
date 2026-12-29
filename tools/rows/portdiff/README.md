# portdiff: core's ports of PEP 440 and RubyGems rules against the tools

Each check feeds the same lines to core and to the tool it ports, then
diffs the answers. Core is reached through two scratch unit tests:
`git apply tools/rows/portdiff/scratch_tests.patch` on `main` (never
commit it), then

```
PEP440_PAIRS=<in> PEP440_OUT=<out> cargo test -p socket-patch-core --lib -- utils::pep440::tests::scratch_pairs
GEM_PAIRS=<in>    GEM_OUT=<out>    cargo test -p socket-patch-core --lib -- patch::gem_source::tests::scratch_gem_pairs
```

Set `NO_PROXY=127.0.0.1,localhost`. Compare with
`paste <oracle> <core> | awk -F'\t' '$3!=$6'` (the gem files have a
varying number of columns: compare the last one).

## pep440/

| Script | What it does |
|---|---|
| `gen.py <dir>` | `pairs.tsv` (`clauses<TAB>version`, 274 clause sets by 51 versions) and one find-links directory per version, each with one empty wheel |
| `uvoracle.py <dir> <venv>` | asks uv to resolve each clause set against the one wheel (`uv pip install --dry-run --no-index --prerelease allow`). `UV_BIN` names another uv, `UV_OUT` the output file. 14,000 pairs take 45 s |
| `pkgoracle.py <dir>` | the same pairs through `packaging`'s `SpecifierSet` (run it with a Python that has `packaging`) |
| `gennorm.py <file>`, `normoracle.py <in> <out>` | `norm<TAB>spelling` and `eq <a><TAB><b>` lines, and `packaging`'s `str(Version)` and equality for them |
| `gendisj.py <in> <out>` | `disj <a><TAB><b>` lines for `disjoint_release_bounds`, and whether any of 768 release versions satisfies both clauses |

An older uv: `uv pip install --target <dir> uv==<release>`, then
`<dir>/bin/uv`.

2026-12-29 21Z, `main` 585a105, uv 0.11.32, `packaging` 26.4:

- `admits_version`: 13,974 pairs. uv 0.11.32 and `packaging` agree on
  every one. Core differs on 42, each with an upper bound that is a
  post-release (`<1.0.post1`): it excludes the prereleases of `1.0`
  and admits `1.0.post1.dev0`, where uv does the opposite. uv changed
  this in 0.11.29 (0.11.19, 0.11.25 and 0.11.28 answer as core does;
  0.11.29 to 0.11.32 the other way). Against uv 0.11.19 core differs
  on 2 pairs (`>1.0.post0` with `1.0.post1.dev0`), where core already
  answers as uv 0.11.32 does. The fix is
  `entries/refactor/20261229T213857Z.patch`; with it, 0 of 13,974.
- `normalize` and `versions_equal`: 6,573 spellings and 8,789 pairs.
  One difference: a local label holding U+212A (KELVIN SIGN), which
  `packaging` 26 rejects and core lowers to `k`.
- `disjoint_release_bounds`: 17,689 clause pairs. Core never calls two
  clauses disjoint when a grid version satisfies both (0 of 12,575).
  It declines 268 pairs with no common grid version; each has a common
  version off the grid (`>3` with `==3.12.4`).

## gem/

`gen.py <file>` writes `valid`, `cmp`, `req`, `pre` and `meets` lines;
`ruby oracle.rb <in> <out>` answers them with `Gem::Version` and
`Gem::Requirement`.

2026-12-29 21Z, `main` 585a105, ruby 3.3.6, RubyGems 3.5.22, 32,578
lines: the order agrees on all 7,225 pairs, `meets` on all 135, and
the requirement match on every requirement RubyGems parses. The
differences are spellings no index can hold: core takes `1-`, `1.`,
`1..2`, `1.-1`, `1a` and `1a.0` as versions and RubyGems does not; core
refuses a number above `u64` and RubyGems takes it; core skips an empty
clause (`1.0, `) where the oracle's `Gem::Requirement.new` raises.

## offline/

`rows.sh <cli> <port>` runs `list`, `apply`, `--version` and a bad flag
under each spelling of `SOCKET_OFFLINE`, `--offline` and the two
opt-outs, with the update check forced on and every endpoint pointed at
`sink.py`, and prints the requests each run made. 2026-12-29: every
spelling of the offline switch reaches nothing; each opt-out stops its
own channel only.

## Lessons

- A port's test that says "checked with <tool> <release>" is a lead once
  the tool has moved on: run the same rows on the release installed now.
- An oracle that resolves real wheels answers what the resolver does,
  which is the question the rollback asks. `packaging` is a second
  opinion and a way to tell a uv quirk from the standard.
- Set every path variable in the same command that uses it. A chain
  that failed before `S=...` ran `mkdir -p "$S/..."` with `S` empty and
  made directories at the filesystem root.
