#!/bin/bash
# mkindex.sh <dir> <port>: `credgem` 1.0.0 (a ruby gem) and `credwrap` 1.0.0,
# which depends on it, on a local compact index that logs each request with
# its Authorization header (<dir>/index.log). Prints the server's pid.
set -eu
G=$(mkdir -p "$1" && cd "$1" && pwd); PORT=$2; HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$G/repo/gems" "$G/toolhome"
mk() { # name [dependency]
  d="$G/build-$1"; mkdir -p "$d/lib"; cd "$d"
  printf 'module %s\n  def self.answer\n    42\n  end\nend\n' "$(echo "$1" | sed 's/^./\U&/')" > "lib/$1.rb"
  cat > "$1.gemspec" <<SPEC
Gem::Specification.new do |s|
  s.name = "$1"; s.version = "1.0.0"; s.summary = "row gem"; s.authors = ["row"]; s.license = "MIT"
  s.files = ["lib/$1.rb"]
  $( [ -z "${2:-}" ] || echo "s.add_dependency \"$2\", \"1.0.0\"" )
end
SPEC
  gem build -q "$1.gemspec" >/dev/null 2>&1; cp ./*.gem "$G/repo/gems/"; cd "$G"
}
mk credgem; mk credwrap credgem
GEM_HOME="$G/toolhome" gem install -q --no-document rubygems-generate_index >/dev/null
GEM_HOME="$G/toolhome" GEM_PATH="$G/toolhome" gem generate_index -d "$G/repo" >/dev/null
( cd "$G/repo" && exec python3 "$HERE/authlog.py" "$PORT" "$G/index.log" > "$G/http.log" 2>&1 < /dev/null ) &
echo $!
