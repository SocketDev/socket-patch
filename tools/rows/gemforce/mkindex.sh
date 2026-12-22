#!/bin/bash
# mkindex.sh <dir> <port>: build `demoplat` 1.0.0 as a ruby gem and as an
# x86_64-linux build (the same lib/demoplat.rb in both) and `wrapper` 1.0.0,
# which depends on it; index them (`gem generate_index`, from the
# rubygems-generate_index gem, installed into <dir>/toolhome) and serve the
# compact index on 127.0.0.1:<port> until killed. Prints the server's pid.
set -eu
G=$(mkdir -p "$1" && cd "$1" && pwd); PORT=$2
mkdir -p "$G/repo/gems" "$G/toolhome"
mk() { # name platform [dependency]
  d="$G/build-$1-$2"; mkdir -p "$d/lib"; cd "$d"
  printf 'module %s\n  def self.answer\n    42\n  end\nend\n' "$(echo "$1" | sed 's/^./\U&/')" > "lib/$1.rb"
  cat > "$1.gemspec" <<SPEC
Gem::Specification.new do |s|
  s.name = "$1"; s.version = "1.0.0"; s.summary = "row gem"; s.authors = ["row"]; s.license = "MIT"
  s.files = ["lib/$1.rb"]
  $( [ "$2" = ruby ] || echo "s.platform = Gem::Platform.new(\"$2\")" )
  $( [ -z "${3:-}" ] || echo "s.add_dependency \"$3\", \"1.0.0\"" )
end
SPEC
  gem build -q "$1.gemspec" >/dev/null 2>&1; cp ./*.gem "$G/repo/gems/"; cd "$G"
}
mk demoplat ruby; mk demoplat x86_64-linux; mk wrapper ruby demoplat
GEM_HOME="$G/toolhome" gem install -q --no-document rubygems-generate_index >/dev/null
GEM_HOME="$G/toolhome" GEM_PATH="$G/toolhome" gem generate_index -d "$G/repo" >/dev/null
# exec, with every stream redirected: the pid printed is the server's, and a
# pipe that reads this script's output is not held open by it.
( cd "$G/repo" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 > "$G/http.log" 2>&1 < /dev/null ) &
echo $!
