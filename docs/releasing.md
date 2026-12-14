# Releasing socket-patch — publish runbook

> **Being replaced.** The weekly release train
> ([docs/release-train/DESIGN.md](release-train/DESIGN.md)) replaces this
> process as its PRs land; this runbook is rewritten for it at the end. The
> version-bump script and workflow are already gone — step 2 below does the
> same chores with `scripts/release.py`.

One release = one version-bump PR + one dispatch of the **Release** workflow.
The CLI publishes to three channels, all from that single dispatch. A fourth,
PyPI, is [paused](#pypi-is-paused):

| Channel | Package(s) | Auth |
|---------|------------|------|
| Standalone binary (preferred) | GitHub release archives for 14 targets + `SHA256SUMS`; installed via `install.socket.dev/patch`, updated with `--update` | workflow `GITHUB_TOKEN` |
| crates.io | `socket-patch-core`, `socket-patch-cli` | OIDC trusted publishing, no environment |
| npm | `@socketsecurity/socket-patch` + 14 platform packages | OIDC via `npm stage publish`; **manual 2FA approval** |
| PyPI (paused) | `socket-patch`: 13 platform wheels, one per release target except Android. Published only when the dispatch asks for it | OIDC trusted publishing, environment `pypi` |

The npm distribution is also required by the official Socket CLI. PyPI
publishing stopped at 4.0.0, and 5.0.0 to 5.2.0 have no wheels.
v5 does not build or publish the RubyGems CLI
package or the PyPI and RubyGems install hooks. See the
[migration instructions](migrating-to-v5.md#installation-channels).

## 1. Write the release notes

Release notes are written only at release time: PRs never touch
`CHANGELOG.md`. The release agent (the release-train routine's `release-sync`
PR, or whoever cuts the release by hand) writes the `[Unreleased]` section from
the PRs merged since the last tag (`git log --first-parent <last-tag>..origin/main`)
and from reading the code they changed. Describe user-visible behavior, not
implementation details. `release.py changelog cut` refuses to run if the
section is empty, and `release-lint.sh` blocks a release whose CHANGELOG
section is missing or empty.

## 2. Open the version-bump PR

From a developer machine, on a branch off the default branch:

```sh
python3 scripts/release.py changelog cut --version 5.0.0 --date "$(date -u +%F)"
scripts/version-sync.sh 5.0.0
git commit -am "chore(release): 5.0.0" && gh pr create --fill
```

`changelog cut` rolls `[Unreleased]` into a dated `## [5.0.0]` section;
`scripts/version-sync.sh` (the offline `release.py stamp`) stamps `5.0.0` into
every packaging site: `Cargo.toml`, `Cargo.lock`'s workspace entries, the npm
main + platform packages, the npm lockfile and
`pypi/socket-patch/pyproject.toml`. This legacy workflow publishes
stable versions only (`release-lint.sh --stable-only`).

CI's `release-readiness` job runs the full release gate on the bump PR
(`scripts/release-lint.sh`): version coherence across all packaging sites,
a non-empty CHANGELOG section for the new version, and no pre-existing tag.
On every *other* PR the same job runs the coherence check only, so a
hand-edited version in any single site fails CI immediately.

## 3. Merge, then dispatch **Release**

Actions → **Release** → Run workflow (on the default branch). Optionally run
once with `dry-run: true` — that builds all 14 targets but skips tagging and
publishing.

The real run: re-verifies the release gate → builds the matrix → creates and
pushes `v<version>` → creates the GitHub release with `SHA256SUMS` → publishes
to crates.io and npm in parallel (both use OIDC trusted publishing; no
long-lived registry secrets). The npm publish is the release run's own
`npm-publish` job. The crates.io leg is its own workflow
(`publish-cargo.yml`), dispatched at the release tag by the release run and
watched to completion, so the job graph still reflects its outcome (the
`cargo-publish` step summary links the leg run). The run's `pypi-publish` job
shows as skipped: PyPI is [paused](#pypi-is-paused). The `release.yml`
header records why npm runs inline and the crates.io and PyPI legs are
dispatched (registries match the trusted publisher on the top-level workflow
filename; npm allows one publisher per package).

The glibc Linux binaries must start on glibc 2.17, which is what a
`manylinux2014` wheel promises and what RHEL 7 ships. The x86_64, ARM64 and
i686 ones are linked with `cargo zigbuild` against glibc 2.17
(`--target <target>.2.17`; zig and cargo-zigbuild are pinned by hash in
`scripts/zigbuild-requirements.txt`), because the `cross` images for those
targets hold a newer glibc, and a binary linked there needs glibc 2.18. The
build job runs `scripts/check-glibc-floor.py` on every glibc binary, so a
binary that needs a newer glibc fails the build before anything is tagged.

## 4. Approve npm (the one manual step)

The npm leg *stages* rather than publishes. Approve with 2FA — **platform
packages first, then `@socketsecurity/socket-patch`** — so
optionalDependencies resolution never sees the main package without its
binaries. Approve from the release run's `npm-publish` job summary links, the
[org staged-packages dashboard](https://www.npmjs.com/settings/socketsecurity/staged-packages),
or the CLI (`npm stage list` / `npm stage approve <stage-id>`, npm 11.15+).

The standalone binaries and Cargo crates go live without human action.

## 5. Verify

```sh
V=5.0.0
gh release view "v$V" --repo SocketDev/socket-patch          # binaries + SHA256SUMS
cargo info socket-patch-cli | grep "$V"                      # crates.io
npm view "@socketsecurity/socket-patch@$V" version           # npm (after approval)
```

End-to-end smoke test of the installer path:

```sh
curl -fsSL https://install.socket.dev/patch | sh && socket-patch --version
```

## If a job fails mid-release

Two ways back, both safe — every job is idempotent: the tag re-push is a
no-op, the GitHub release re-uploads with `--clobber`, and each registry job
probes for an already-published (or already-staged) version and skips it. A
partial release never requires deleting tags or re-bumping.

1. **"Re-run failed jobs"** on the release run — right when the failure was
   transient (network, registry hiccup) and no workflow change is needed.
   Re-running `npm-publish` re-stages from the same run; re-running
   `cargo-publish` dispatches a fresh run of `publish-cargo.yml` *as of the
   tag* (as re-running `pypi-publish` does with `publish-pypi.yml`, when the
   PyPI leg is switched on). A re-run never picks up workflow edits.
2. **Retry just the failed registry** — right when the fix needed a change
   (registry-side config such as a trusted publisher, or a workflow edit
   landed on the default branch), or the release run is gone:
   - **npm:** Actions → **Release** → Run workflow with `npm-retry-version`
     set to the release version (`X.Y.Z`, no `v`). Every other job is
     skipped; `npm-publish` re-stages from the existing release.
   - **crates.io:** Actions → **Publish crates.io** → Run workflow, entering
     the release version and leaving `distinct-id` blank.
   - **PyPI:** Actions → **Publish PyPI** → Run workflow, entering the
     release version and leaving `distinct-id` and `sums-digest` blank. Files
     PyPI already holds are skipped, so a run that uploaded some of the
     wheels is finished by the retry. While PyPI is
     [paused](#pypi-is-paused), this also publishes the wheels of a release
     that went out without them; pin the assets as that section says.

   All three run the workflow as it exists on the dispatched branch (default:
   the default branch), so workflow fixes apply. Nothing rebuilds: each checks
   out the `v<version>` tag, and npm and PyPI take the prebuilt binaries from
   the GitHub release's assets, verified against `SHA256SUMS` — the same inputs
   the release run would have published. The PyPI wheel builder and the
   launcher package also come from the tag, so a tag older than the return of
   PyPI publishing (5.2.0 and earlier) cannot be published this way. The
   GitHub release must exist with
   all assets, so failures in `build`, `tag`, or `github-release` itself are
   still fixed via the release run.

## PyPI is paused

The release run does not publish to PyPI by default: its `pypi-publish` job
runs only when the dispatch sets the `publish-pypi` input, which is off. PyPI
keeps what it has (4.0.0 until a release publishes wheels) and a release needs
no PyPI setup. Everything behind the job
is kept, so each release tag can still produce its wheels: `publish-pypi.yml`,
`scripts/build-pypi-wheels.py` and the launcher package under
`pypi/socket-patch/`, whose version `release.py stamp` keeps writing.

To publish the wheels of one release, do the PyPI part of the
[one-time registry setup](#one-time-registry-setup) first. Then either set
`publish-pypi` when dispatching **Release**, or, for a release that is
already out, run Actions → **Publish PyPI** with the release version, as in
the retry steps above. The release must be newer than 5.2.0, whose tag has no
wheel builder.

A release run pins the assets to what it built. A later **Publish PyPI** run
with `sums-digest` blank only checks the assets against the release's own
`SHA256SUMS`, and both can be replaced on the GitHub release. So for a
release that is already out, download its `SHA256SUMS`, compare it with the
file the release run's `github-release` job printed, and pass its sha256
(`sha256sum SHA256SUMS`) as `sums-digest`.

Two things follow from publishing one release's wheels:

- Every unpinned `pip install socket-patch` moves from 4.0.0 to v5.
- A wheel install updates only through PyPI: `--update` refuses and names
  the pip, pipx or uv upgrade command. If later releases skip PyPI, those
  users stay on the published version, so keep publishing once you start.

Check the result, with `V` set as in step 5:

```sh
curl -fsS "https://pypi.org/pypi/socket-patch/$V/json" |
  python3 -c 'import json,sys; print(len(json.load(sys.stdin)["urls"]), "wheels")'  # 13
```

To make every release publish wheels again, change the `publish-pypi` input's
default to `true` in `release.yml`, and update the PyPI sentences in
`README.md`, [migrating-to-v5.md](migrating-to-v5.md#installation-channels)
and the CLI contract's self-update section. Those sentences are written to
hold whether or not a release has wheels, because a wheel's PyPI page shows
the README of its tag.

The PyPI leg compiles nothing. It downloads the release's archives, checks
them against `SHA256SUMS`, and wraps each binary in a wheel with
`scripts/build-pypi-wheels.py`, so `pip install socket-patch` runs the same
bytes as the standalone installer. A glibc wheel's `manylinux` tag is read
from the binary: the lowest glibc it will start on. Before uploading, the leg
installs the x86_64 glibc wheel with pip and checks that the binary came out
executable and reports the release's version.

## One-time registry setup

All three registries authenticate via OIDC trusted publishing, so a missing or
misconfigured trusted publisher **fails that channel's job** — configure it
before dispatching a real release. PyPI's is needed only before a run that
publishes wheels, not for a release while PyPI is paused. Only the PyPI leg
uses a deployment environment.

Each trusted publisher is registered against repo `SocketDev/socket-patch` +
the filename of the **top-level** workflow that publishes, because the
registries match the OIDC token's `workflow_ref` claim:

| Registry | Publisher workflow | Environment |
|----------|--------------------|-------------|
| crates.io (`socket-patch-core`, `socket-patch-cli`) | `publish-cargo.yml` | none |
| npm (main + 14 platform packages) | `release.yml` | none |
| PyPI (`socket-patch`) | `publish-pypi.yml` | `pypi` |

PyPI, two places:

1. pypi.org → project `socket-patch` → **Publishing** → add a GitHub
   publisher: owner `SocketDev`, repository `socket-patch`, workflow
   `publish-pypi.yml`, environment `pypi`. PyPI matches all four, and answers
   a mismatch with `invalid-publisher`. A project can hold several
   publishers, so remove the old `release.yml` one once the new one is saved.
2. GitHub → repository **Settings** → **Environments** → create `pypi`. The
   leg checks out the release tag but runs on the ref it was dispatched from:
   the tag `v<version>` from a release run, the default branch from a manual
   retry. If the environment restricts deployment refs, allow both the
   default branch and tags matching `v*`. Don't add required reviewers unless
   someone will be there to approve: the release run waits 45 minutes for the
   leg, then fails that job.

Neither can be tested ahead of a release: the first real publish is the test.
A wrong setting fails only the PyPI leg, and the retry above finishes it.

npm allows only **one** trusted publisher per package, so npm publishes from
a job of `release.yml` itself — the release run and an `npm-retry-version`
retry both run as `release.yml`. The crates.io leg always runs as a
top-level `workflow_dispatch` run of `publish-cargo.yml`, whether the release
run dispatched it or a maintainer did. crates.io allows several publishers
per crate, so an old `release.yml` registration there can stay or go.
