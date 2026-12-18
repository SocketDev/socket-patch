#!/bin/bash
# sp.sh <pm> <project-dir> <args...>: run socket-patch with the bench mock's env on <project-dir>.
# BIN overrides the binary. Prints nothing itself.
S=${ROWS_HOME:?a work directory}; HERE=$(cd "$(dirname "$0")" && pwd)
pm=$1; proj=$2; shift 2
BIN=${BIN:-$S/sp-main}
line=$(tail -1 $S/fx/$pm.serve.log)
envpart=$(printf '%s' "$line" | sed -E 's# [^ ]*/socket-patch scan .*$##')
eval "$envpart $EXTRA_ENV \"\$BIN\" \"\$@\" --cwd \"\$proj\""
