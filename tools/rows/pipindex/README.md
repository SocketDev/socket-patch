# A hashed requirements pin beside another index, in each spelling

`vendor/lock_inventory/pypi.rs` calls a `requirements.txt` tree "public"
unless a line starts with `-i`, `--index-url`, `--extra-index-url`, `-f` or
`--find-links`. pip reads more spellings: the option after another one on
its line (`--trusted-host h --index-url …`, `--no-index --find-links …`),
`--pypi-url`, and any unique prefix (`--index`). pip 26.3.1's own list
(`SUPPORTED_OPTIONS`) also holds `--no-require-hashes`, `--all-releases`
and `--only-final`, which `vendor/pypi_requirements.rs` does not know.

- `rows.sh <cli> <work> <api-port> [vendored|hosted]`: eleven projects,
  one per spelling, each with `six==1.16.0 --hash=sha256:…`, scanned
  against `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py`.
  `summ.py` prints the status, the counts and the event codes.

On 585a105 every row vendors the wheel, the control and the own-line
`--index-url` included, so no spelling changes what a scan does (entry
12-27 05Z). The flag sets an entry's verifier; the one reader found for
"has a verifier" is the gate for npm's lock-text refusals. Whether a pin beside another index should be replaced at all
is #2475.
