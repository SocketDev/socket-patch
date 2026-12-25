# What a dependency bump changed for a user's files and proxies (entry 12-25 21Z)

For a merge that moves a library across a major version (#2885: the YAML reader
1.3.0 to 3.1.0, the HTTP client 0.12.28 to 0.13.5), read the library's own
`CHANGELOG.md` in `~/.cargo/registry/src/*/<crate>-<version>/` first, then run the old
and the new release side by side in one small program: cargo takes two major
versions of one crate under two names (`package = "..."`).

- `yamldiff/`: `python3 gen_yaml.py <dir>` writes 468 YAML files (101 scalar spellings,
  each as a catalog range and as a setting no reader looks at; 56 key spellings, each
  in a catalog, in `packageExtensions` and at the top level; 98 structure cases and
  whole files). `cargo run --release -- <dir>`
  deserializes each with both releases into the five shapes production uses (an untyped
  value, the berry catalogs, the berry extensions, the pnpm `packages:` list, the pnpm
  `.modules.yaml` record) and prints the rows that differ; `--all` prints every row.
- `proxydiff/`: `python3 drive.py <binary>` starts a proxy and a target on loopback and
  asks which one answers a GET under each release, over 41 `NO_PROXY` values (under both
  cases of the name) and the variable unset, nine hosts, and 13 ways of naming the proxy.

12-25 on 585a105: YAML, 13 results over nine files flip between accept and refuse (an integer of 20 or
more digits into an untyped value, a quoted number in a typed field, a document that is
only `---`, an under-indented quoted continuation); none is a file a tool writes or a
person would. No input both accept reads differently. Proxy selection: 864 rows, none
differs. In both releases `NO_PROXY=*` leaves an IP-literal host on the proxy and
`*.example.com` matches nothing.

## More of #2885 (entry 12-25 23Z)

- `walkdiff/`: the directory walker, 2.5.1 against 3.1.1. `python3 shapes.py <dir>` makes 34 trees
  (a 30-level tree with siblings, links to files and directories, dangling links, three kinds of
  loop, a root that is a link, a file, missing or spelled with a trailing slash, `.` or `..`, a FIFO
  and a socket, names that are not UTF-8, 3,300 entries in one directory, a path past `PATH_MAX`, a
  pnpm-shaped tree). `cargo run --release -- <dir> --prod` walks each under the seven option sets
  production uses (`utils::fs::walk_dir` plus what each caller adds) and prints the rows that
  differ; without `--prod` it runs 192 option sets. `unpriv_shapes.sh <dir>` makes five trees with
  unreadable directories: make and walk them as another user
  (`setpriv --reuid=65534 --regid=65534 --clear-groups`), since root reads everything.
- `b64diff/`: base64 0.22.1 against 0.23.1, the four engines production names, 256,160 generated
  inputs (valid encodings of 0 to 200 bytes, each with a changed byte, changed trailing bits,
  padding added, dropped and doubled, a line break).
- `zipcorpus/`: real archives through the production ZIP readers. `python3 fetch.py whl <dir>/whl
  < pypi.txt` (and `nupkg`, `gozip`, `jar` with their lists) downloads the newest wheels of 243
  projects, three releases each of 156 NuGet ids and 157 Maven artifacts (the first, the middle,
  the newest) and two of 60 Go modules, at most 30 MB each. `census.py <dir>...` counts the ZIP
  features the corpus holds. `scratch_tests.rs` is the test to append to core `vendor/verify.rs`:
  every archive through `zip_entry::package_archive`, both `read_zip_bytes_to_map` readers and
  `jar_members::Digests::of_bytes`; its second test sends a GET through
  `utils::http::client_builder` with the environment's proxy and trust.
- `prpair/`: one merge, before and after, through the CLI. Build the CLI at the merge and at its
  parent in two worktrees. `setup.sh <work>` installs seven small projects; `run.sh <label>
  <binary> <work> <port> <stage.py>` (with `../../hapi.py <port> <log> left-pad@1.3.0` running) and
  `run2.sh <label> <binary> <work> <stage.py>` run 11 flows in fresh copies: staged agent records
  for npm, pnpm, PyPI, Cargo, a gem, a Go module and a Composer package (dry run, apply, list, vex,
  apply again, rollback, the tool's own load of the package), npm hosted and vendored through the
  stand-in service with `npm ci`, every `--help` and 17 misuses. Each step's stdout, stderr and
  exit code and a digest of the tree are kept; `cmp.py <work> <a> <b>` normalizes paths, times and
  ids and prints what differs. Run one binary twice first to learn the noise.

12-25 on 585a105: the walker differs under no option set production uses but for a path past
`PATH_MAX` (the new one keeps walking where the old one returned an error); with
`follow_links(true)` or `contents_first(true)`, which production never sets, 544 more runs differ
(a loop's link, a root that is a link, a root's trailing slash).
base64: 1,025,844 rows, none differs. 1,314 archives (361 wheels, 457 nupkgs, 116 Go zips, 380
jars): no reader refuses one; the corpus holds no ZIP64 end record, no Unicode Path field, no
bytes after the end record and no non-ASCII name. The client reaches five registries through a
TLS-inspecting proxy whose CA is in `SSL_CERT_FILE`. Before and after #2885: 330 files, 326 the
same; the other four hold a timestamp and differ between two runs of one binary.
