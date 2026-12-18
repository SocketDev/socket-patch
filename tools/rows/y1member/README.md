# A Yarn 1 workspace member that keeps its own `yarn.lock` (#2974)

`y1member.sh <work> <cli> [rootlock|norootlock] [app|packages/a]` builds a
Yarn 1 workspace whose member was locked alone first, then prints what
each mode does from the member, what Yarn then installs, what `vex`,
`vendor --check` and `vendor --revert` say, and the controls from the
workspace root. It needs `hapi.py 18431 <log> left-pad@1.3.0` running
(`tools/rows/hapi.py`) and `CI=1`.

On `main` at 585a105 the vendored scan from the member exits 0 with
`applied: 1` and Yarn installs the registry's file. With the fix it exits
1, `vendor_lockfile_missing`, and writes nothing.
