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
