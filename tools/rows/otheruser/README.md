# A checkout another user owns (entry 12-26 19Z)

The repository lookup trusts a `.git` that belongs to the current user, to root, or
(under sudo) to `SUDO_UID`; a root process trusts every owner. Every row of this routine
ran as root, so the other branch (git's "dubious ownership") had never run.

The scratchpad is mode 700, so the rows need a directory another uid can enter:
`mkdir /mnt/sprows; mount --bind <scratch dir> /mnt/sprows` (unmount it at the end), or
set `ROWS_W`.

- `mk.sh <name>`: `$ROWS_W/<name>/mono`, a git checkout owned by uid 1000 and writable by
  everyone, with a root `socket.yml` (`patches.ignorePackages: [left-pad]`), a remote
  `origin`, and two npm projects below it (`apps/web`, `apps/api`: `left-pad` 1.3.0 and
  `ms` 2.1.3, installed).
- `row.sh <uid> <tree> <subdir> <args...>`: the CLI as that uid (`setpriv`, a clean
  environment, `HOME` in the tree) in `<tree>/mono/<subdir>`; prints exit, stdout, stderr.
  uid 1000 is the control; 1001 is the other user.
- A hosted patch service: `../hapi.py <port> <log> left-pad@1.3.0 ms@2.1.3`; an agent
  record: `../stage.py`.

12-26 on 585a105, npm 10.9.9: all as the contract's Lookup paragraph says. From
`apps/web` the other user's hosted scan patches `left-pad` too (`policy.source` is
`none`) and warns `socket_yml_repo_untrusted` in `--json` and on stderr in a human run.
From the root it reads `socket.yml` (`--cwd` is the root), finds no project below, and
warns. `apply` at the root prints no "project directory below this one holds a patch
manifest" note. `vex` names the product from `package.json` and warns that the remote was
not read.
