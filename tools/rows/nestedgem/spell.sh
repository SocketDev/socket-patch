#!/bin/bash
# spell.sh <pre-scan mono>: each spelling of the nested load, what Bundler
# reads through it, and what the nested hosted dry run plans. "skipped
# redirect_unconfirmed" with redirect_gem_loaded_project_owns_gem: left to
# the root. "verified": the nested project would get a pin of its own.
: "${SP:?the socket-patch binary}"
d=$1.spell; rm -rf "$d"; cp -a "$1" "$d"; cd "$d" || exit 1
i=0
while IFS= read -r line; do
  i=$((i+1)); printf '%s\n' "$line" > services/api/Gemfile
  reads=$(cd services/api && ruby -e 'require "bundler"; d=Bundler::Dsl.new; d.eval_gemfile("Gemfile"); puts d.dependencies.map(&:name).sort.join(",")' 2>&1 | tail -1)
  plan=$(cd services/api && "$SP" scan --mode hosted --yes --dry-run --json $SVC 2>/dev/null | python3 -c 'import json,sys
e=json.load(sys.stdin)
print("events", [(x.get("action"), x.get("errorCode")) for x in e.get("events", [])], "warnings", sorted({w.get("code") for w in e.get("warnings", [])}))')
  echo "$i. $line"; echo "     Bundler reads: $reads"; echo "     nested scan --dry-run: $plan"
done <<'SPELLINGS'
eval_gemfile "../../Gemfile"
eval_gemfile File.expand_path("../../Gemfile", __dir__)
eval_gemfile File.join(__dir__, "../../Gemfile")
eval_gemfile "#{__dir__}/../../Gemfile"
eval_gemfile File.expand_path("../../../Gemfile", __FILE__)
eval_gemfile File.join(File.dirname(__FILE__), "..", "..", "Gemfile")
eval_gemfile(File.expand_path("../../Gemfile", __dir__))
SPELLINGS
