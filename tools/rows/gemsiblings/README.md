# gemsiblings: `get <uuid>` and the `vendor` eject of a gem locked as platform builds, when the patch API fails

Rows for #3167 (entry 01-02 05Z). A gem the Bundler lock names as platform
builds has one patch per platform gem. `get <uuid> --mode hosted|vendored`
and the `vendor` eject of a hosted pin ask the patch API for the other
patches of the fix (`gem_fixes::fix_siblings_in`: a search, then a
reference request). On 585a105 a request that fails is read as "no other
patch".

`probe.diff` (`git apply` on 585a105) adds two scratch tests to the CLI's
`hosted_memory_parity` suite and three environment switches to its harness:

    cargo test -p socket-patch-cli --test hosted_memory_parity --no-run
    <test binary> zz_probe_get_uuid --nocapture --test-threads=1        (ZZ_MODE=vendored for that mode)
    <test binary> zz_probe_vendor --nocapture --test-threads=1

Each row has a wiremock patch API of its own over the repository's
`gem/bundler/platform-builds` fixture (nokogiri 1.18.10 locked for
arm64-darwin and x86_64-linux-gnu; one fix of three patches).

01-02 05Z on 585a105, hosted mode:

    the API                      get <uuid of a platform patch>           get <uuid of the source patch>   get <purl>                  scan
    healthy                      exit 0, Gemfile and lock rewritten       the same                         the same                    the same
    the search answers 500       exit 0, nothing; "no patch is available  exit 0, nothing; the same for    exit 1, "API request        exit 1
                                 for `nokogiri (1.18.10-x86_64-linux-     both builds                      failed with status 500"
                                 gnu)`" (redirect_gem_platform_unsupported)
    the search answers 429       the same, after three retries            the same                         exit 1, "Rate limit …"      exit 1
    the first reference          the same                                 the same                         exit 0, gem_fix_unsettled   exit 0, gem_fix_unsettled
    request answers 500

Vendored mode, the same failures: `get <uuid>` exits 0 and skips the gem
with "`x86_64-linux-gnu`: no patch on offer". The healthy control cannot
vendor against this mock (its patches serve no stub gemspec).

The `vendor` eject over the pin a hosted scan wrote: exit 1 and nothing
changed in every row; with the search, the reference request or the record
of the linux patch failing, the refusal is `vendor_prebuilt_required`, "no
patch of this fix is available for every platform gem … (`x86_64-linux-gnu`:
no patch on offer …)".

The red tests and the fix are the `.patch` beside the entry.
