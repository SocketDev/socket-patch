# A hosted package over a vendored dependency on pnpm (#2263)

`rule.sh <work> <pnpm> <label>` (`FPORT`): pnpm's own rule, no
socket-patch. `is-number@6.0.0` overridden to a local tarball in
`pnpm-workspace.yaml`, under `is-odd@3.0.1` from the registry (what
vendored mode writes) or from a tarball URL on another host (the pair
neither mode creates). `pnpm install`, then a frozen install from an
empty store.

`flows.sh <cli> <work> <pnpm> <label>` (`PORT`, `TOOLS=<tools/rows>`,
`ONLY=ABC|D`): one `../hapi.py` serving both packages; after every step a
frozen install of the files in a fresh copy with an empty store.
A: vendor the dependency, then `scan --mode hosted` (the takeover).
B: pin the dependent, then `scan --mode vendored` twice (the contract's
two runs). C: pin the dependent, `get <dependency> --mode vendored` (the
refusal), then its remedy (`vendor`, the same `get` again). D: vendor the
dependency, `get <dependent> --mode hosted` (the refusal,
`redirect_pnpm_local_dependency`), then its remedy (`scan --mode hosted`).

12-31 17Z on 585a105: the URL row fails its frozen install with
`ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED` on pnpm 12.23.0, 12.31.0 and
13.0.0-alpha.1, and installs on 12.22.0, 11.28.5, 11.29.2 and 10.34.11
(pnpm 11.29.0's changelog announces the same error code; 11.29.2 still
installs the URL row). Flows A to D on 12.31.0 and 13.0.0-alpha.1, A to
C on 11.29.2: every step's frozen install exits 0, and each remedy ends
with both packages patched.
