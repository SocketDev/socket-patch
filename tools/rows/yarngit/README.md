# Yarn 1's git ranges: the port against Yarn's own matchers

`formats/yarn/source.rs` ports Yarn 1's `GitResolver.isVersion`. Both run
over `inputs.txt` (86 ranges and `resolved` values):

```
# the port, verbatim from the checkout
{ echo 'fn main() { use std::io::BufRead; for l in std::io::stdin().lock().lines() { let l = l.unwrap(); println!("{}\t{}", yarn_classic_range_is_git(&l), l); } }'
  awk '/^pub\(crate\) fn yarn_classic_range_is_git/{p=1} p{print} p&&/^}/{exit}' crates/socket-patch-core/src/formats/yarn/source.rs | sed 's/^pub(crate) fn/fn/'; } > port.rs
rustc -O -o port port.rs && ./port < inputs.txt > port.out
# Yarn's matchers and hosts, read out of the installed build, over node's url.parse
node yarn.js "$(dirname "$(readlink -f "$(which yarn)")")/../lib/cli.js" inputs.txt > yarn.out
paste port.out yarn.out | awk -F'\t' '$1!=$3'
```

12-21 11Z on 585a105, Yarn 1.22.22: 76 agree, among them every git, hosted
and tarball shape Yarn's documentation names. The port alone says git for
ten: a query or an empty fragment after `.git`, an upper-case scheme,
`ftp:` and `s3:`, a Windows absolute path, and `file:` and `link:` paths
ending in `.git`. `classic_copy_source` (the only caller) sorts `file:`
and `link:` out before the git test, and it treats a git copy and a
remote tarball alike in every mode. Yarn alone says git for none.
