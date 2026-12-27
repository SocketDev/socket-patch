#!/bin/bash
# run.sh <repo> <new work dir>: core's `go_semver_cmp` (vendor/go_sum_edit.rs, the bytes of the checkout) against
# Go's own golang.org/x/mod/semver (copied from GOROOT's vendored copy, so nothing is fetched), over every pair of
# the versions gen.py prints. Prints the differences by kind of input.
REPO=$1; D=$2; HERE=$(cd "$(dirname "$0")" && pwd)
[ -e "$D" ] && { echo "work dir exists"; exit 1; }
mkdir -p "$D/go/semver" "$D/go/cmd/valid" "$D/rs/src" && cd "$D" || exit 1
cp "$(go env GOROOT)/src/cmd/vendor/golang.org/x/mod/semver/semver.go" go/semver/
printf 'module scratch\ngo 1.21\n' > go/go.mod
cp "$HERE/cmp_main.go" go/main.go; cp "$HERE/valid_main.go" go/cmd/valid/main.go
awk '/^pub\(crate\) fn go_semver_cmp/{p=1} p{print} p&&/^}/{exit}' "$REPO/crates/socket-patch-core/src/vendor/go_sum_edit.rs" \
  | sed 's/^pub(crate) fn/pub fn/' > rs/src/cmp.rs
cp "$HERE/rs_main.rs" rs/src/main.rs
V=$(grep -A1 '^name = "semver"' "$REPO/Cargo.lock" | sed -n 's/^version = "\(.*\)"/\1/p')
printf '[package]\nname = "gosemver"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nsemver = "=%s"\n[workspace]\n' "$V" > rs/Cargo.toml
python3 "$HERE/gen.py" > inputs.txt
(cd go && go build -o ../gocmp . && go build -o ../govalid ./cmd/valid) || exit 1
(cd rs && cargo build -q) || exit 1
./gocmp < inputs.txt > go.out; ./govalid < inputs.txt > valid.out; rs/target/debug/gosemver < inputs.txt > rs.out
python3 "$HERE/compare.py"
