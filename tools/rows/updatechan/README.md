# `--update --dry-run` from each install layout

`rows.sh <cli> <repo> <work>`: the binary in a plain directory, in an npm
project behind `npm/socket-patch/bin/socket-patch`, in a virtualenv behind
the PyPI launcher (`pypi/socket-patch/socket_patch`), and in
`CARGO_HOME/bin`. It runs `--update --dry-run` with `--json`, without, and
with `--force`, then five commands through the PyPI launcher beside the bare
binary (exit status and stdout).

On 585a105: the plain directory answers `verified` / `update_check`, exit 0.
The three managed layouts exit 1 with `managed_install`, where the contract's
row for `--update --dry-run` says "exit 0 — and always the `verified` /
`update_check` event shape". With `--force` they answer the check and add a
`managed_install_override` warning. The launcher passes every exit status
and stdout through.

It asks the release host for the latest version (`SOCKET_UPDATE_BASE_URL`
moves it: `../update/`).
