#!/bin/bash
# usage: [PV=2027.0.0] agent.sh <work dir> <cli> <tools/rows>
# Agent mode and where Pipenv keeps the virtualenv (its default: $HOME/.local/share/virtualenvs/<dir>-<hash of
# the manifest's path>; no PIPENV_VENV_IN_PROJECT). Rows: `pipfile` (the control), `pyproject` (`pipenv new
# --app`, Pipenv 2027.0.0), `migrated` (a Pipfile project installed, then `pipenv migrate` and `pipenv sync`).
# Each with a HOME of its own and an offline record for six 1.16.0 (../stage.py): `apply --offline`,
# what `pipenv run python` imports, `apply --check`, `vex`.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; TOOLS=$3; PV=${PV:-2027.0.0}
export PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1; unset PIPENV_VENV_IN_PROJECT VIRTUAL_ENV WORKON_HOME
[ -n "${INPROJECT:-}" ] && export PIPENV_VENV_IN_PROJECT=1   # the control: ./.venv, a directory
UVX=$(command -v uvx); UVCACHE=$(uv cache dir 2>/dev/null)
row() { # label
  local label=$1 h=$W/home-$1 d=$W/$1/app; rm -rf "$h" "$W/$1"; mkdir -p "$h" "$d"
  pe() { (cd "$d" && env HOME="$h" UV_CACHE_DIR="$UVCACHE" UV_TOOL_DIR="$W/uvtools" "$UVX" -q --python 3.12 pipenv==$PV "$@"); }
  sp() { (cd "$d" && env HOME="$h" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@" 2>&1); }
  case $label in
    pipfile|migrated) printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > "$d/Pipfile"; pe install > "$W/$label.make.log" 2>&1
      [ $label = migrated ] && { pe migrate >> "$W/$label.make.log" 2>&1; pe sync >> "$W/$label.make.log" 2>&1; };;
    pyproject) printf '[dependency-groups]\napp = []\n' > "$d/pyproject.toml"; pe install six==1.16.0 > "$W/$label.make.log" 2>&1;;
  esac
  local venv=$(pe --venv 2>/dev/null | tail -1); local site=$(ls -d "$venv"/lib/python*/site-packages 2>/dev/null | head -1)
  echo "== $label: files $(ls -A "$d" | tr '\n' ' ')"
  echo "  pipenv --venv: ${venv#$W/}; virtualenvs under HOME: $(ls "$h/.local/share/virtualenvs" 2>/dev/null | tr '\n' ' ')"
  [ -f "$site/six.py" ] || { echo "  six is not installed in that venv"; tail -3 "$W/$label.make.log"; return; }
  python3 "$TOOLS/stage.py" "$d" "a0000000-1111-4111-8111-000000000000=pkg:pypi/six@1.16.0=six.py=$site/six.py=\n# socket-patched\n" > /dev/null
  out=$(sp apply --offline); echo "  apply --offline: exit $? | $(printf '%s' "$out" | grep -v '^$' | sed "s#$W/##g" | head -3 | cut -c1-260 | tr '\n' ' ')"
  echo "    what pipenv run python imports: $(pe run python -c 'import six,sys; print("patched" if open(six.__file__).read().rstrip().endswith("# socket-patched") else "unpatched")' 2>/dev/null | tail -1)"
  out=$(sp apply --check --offline); echo "    apply --check --offline: exit $? | $(printf '%s' "$out" | grep -v '^$' | head -2 | cut -c1-220 | tr '\n' ' ')"
  out=$(sp vex --offline --product pkg:generic/app@1 --output "$W/$label.vex.json"); echo "    vex --offline: exit $? | $(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print([s['status'] for s in d['statements']])" "$W/$label.vex.json" 2>/dev/null) $(printf '%s' "$out" | grep -v '^$' | head -2 | cut -c1-220 | tr '\n' ' ')"
  out=$(sp scan --mode agent --offline --dry-run 2>&1); echo "    scan --mode agent --offline --dry-run: exit $? | $(printf '%s' "$out" | grep -v '^$' | head -3 | cut -c1-200 | tr '\n' ' ')"
}
for r in ${ROWS:-pipfile pyproject migrated}; do row $r; done
