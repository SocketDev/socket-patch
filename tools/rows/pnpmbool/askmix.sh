#!/usr/bin/env bash
# askmix.sh <pnpm-binary> <label> <work-dir>
# Which source wins, and what a bare key means: pnpm-workspace.yaml against .npmrc against
# the environment, for gitBranchLockfile and sharedWorkspaceLockfile. One line per case:
# the locks `pnpm install --lockfile-only` wrote on a branch named feature.
set -uo pipefail
PN="$1"; LABEL="$2"; WORK="$3"
export CI=1 npm_config_update_notifier=false
unset NPM_CONFIG_USERCONFIG
i=0
row() { # row <name> <yaml extra (printf %b)> <npmrc text (printf %b)> [env assignments...]
  local name="$1" ws="$2" rc="$3"; shift 3
  i=$((i+1)); P="$WORK/$LABEL-mix-$i"; rm -rf "$P"; mkdir -p "$P/packages/a"; cd "$P"
  printf 'packages:\n  - "packages/*"\n%b' "$ws" > pnpm-workspace.yaml
  [ -n "$rc" ] && printf '%b' "$rc" > .npmrc
  echo '{"name":"root","version":"1.0.0","private":true}' > package.json
  echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json
  git init -q -b feature . && git -c user.email=a@b.c -c user.name=a commit -q --allow-empty -m init
  out=$(env "$@" "$PN" install --lockfile-only --store-dir "$WORK/store-$LABEL" 2>&1); code=$?
  wrote=$(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' ')
  printf '%-58s exit %s  wrote: %s %s\n' "$name" "$code" "${wrote:-nothing}" "$(printf '%s' "$out" | grep -m1 -E 'ERR_PNPM' | cut -c1-90)"
}
row 'control'                                           '' '' A=1
row 'npmrc: bare git-branch-lockfile'                   '' 'git-branch-lockfile\n' A=1
row 'npmrc: git-branch-lockfile = true (spaces)'        '' 'git-branch-lockfile = true\n' A=1
row 'npmrc: git-branch-lockfile=true ; comment'         '' 'git-branch-lockfile=true ; on\n' A=1
row 'npmrc: git-branch-lockfile=true # comment'         '' 'git-branch-lockfile=true # on\n' A=1
row 'npmrc: GIT-BRANCH-LOCKFILE=true'                   '' 'GIT-BRANCH-LOCKFILE=true\n' A=1
row 'npmrc: gitBranchLockfile=true (camel)'             '' 'gitBranchLockfile=true\n' A=1
row 'npmrc: git_branch_lockfile=true (underscores)'     '' 'git_branch_lockfile=true\n' A=1
row 'npmrc: twice, true then false'                     '' 'git-branch-lockfile=true\ngit-branch-lockfile=false\n' A=1
row 'npmrc: twice, false then true'                     '' 'git-branch-lockfile=false\ngit-branch-lockfile=true\n' A=1
row 'npmrc: under a [section]'                          '' '[x]\ngit-branch-lockfile=true\n' A=1
row 'yaml true, npmrc false'                            'gitBranchLockfile: true\n' 'git-branch-lockfile=false\n' A=1
row 'yaml false, npmrc true'                            'gitBranchLockfile: false\n' 'git-branch-lockfile=true\n' A=1
row 'yaml true alone'                                   'gitBranchLockfile: true\n' '' A=1
row 'env npm_config true'                               '' '' npm_config_git_branch_lockfile=true
row 'env npm_config True'                               '' '' npm_config_git_branch_lockfile=True
row 'env npm_config 1'                                  '' '' npm_config_git_branch_lockfile=1
row 'env npm_config empty'                              '' '' npm_config_git_branch_lockfile=
row 'env NPM_CONFIG upper true'                         '' '' NPM_CONFIG_GIT_BRANCH_LOCKFILE=true
row 'env pnpm_config true'                              '' '' pnpm_config_git_branch_lockfile=true
row 'env npm_config true, npmrc false'                  '' 'git-branch-lockfile=false\n' npm_config_git_branch_lockfile=true
row 'env npm_config false, npmrc true'                  '' 'git-branch-lockfile=true\n' npm_config_git_branch_lockfile=false
row 'env npm_config true, yaml false'                   'gitBranchLockfile: false\n' '' npm_config_git_branch_lockfile=true
row 'env pnpm_config true, yaml false'                  'gitBranchLockfile: false\n' '' pnpm_config_git_branch_lockfile=true
row 'shared: yaml false, npmrc true'                    'sharedWorkspaceLockfile: false\n' 'shared-workspace-lockfile=true\n' A=1
row 'shared: yaml true, npmrc false'                    'sharedWorkspaceLockfile: true\n' 'shared-workspace-lockfile=false\n' A=1
row 'shared: npmrc bare key'                            '' 'shared-workspace-lockfile\n' A=1
row 'shared: npmrc false ; comment'                     '' 'shared-workspace-lockfile=false ; off\n' A=1
row 'shared: npmrc = false (spaces)'                    '' 'shared-workspace-lockfile = false\n' A=1
row 'shared: env npm_config false'                      '' '' npm_config_shared_workspace_lockfile=false
row 'shared: env npm_config 0'                          '' '' npm_config_shared_workspace_lockfile=0
row 'shared: env pnpm_config false'                     '' '' pnpm_config_shared_workspace_lockfile=false
