# pnpmgates: the two "a hosted parent depends on the target" refusals, side by side

Rows for L1766 and L1769 (entry 01-02 05Z). Vendored mode refuses a package
that a hosted patch's package depends on (#2263: pnpm 12.23 and newer refuse
such a lock). The YAML lock and the JSON lock (lockfileVersion 13.0) each
have their own copy of the rule: `check_hosted_dependents` behind
`check_rewritable_refs_with` in core `vendor/pnpm_lock.rs`, and
`v13::preflight` in `vendor/pnpm_lock/v13.rs`.

`zz_gate_probe.rs` goes into `crates/socket-patch-core/src/vendor/pnpm_lock/tests/`
with `mod zz_gate_probe;` after `mod v13_tests;` in `vendor/pnpm_lock.rs`:

    cargo test -p socket-patch-core --lib --no-run
    <test binary> zz_probe --nocapture --test-threads=1

- `zz_probe_hosted_parent_gates`: six parents (the default registry, a hosted
  pin in place, a hosted pin by named registry, the registry with its tarball
  recorded, a tarball on another host, a vendored file) by four edges
  (`dependencies`, `optionalDependencies`, another release of the target, a
  bound peer), the same shape written as a 9.0 lock and as a 13.0 lock.
- `zz_probe_v13_preflight_guards`: eleven shapes for the refusals of
  `v13::preflight` no unit test runs.

01-02 05Z on 585a105: 24 of 24 rows agree (refused for the two hosted
parents on the three edges that name the release, passed elsewhere). The
guards: a control and a range that admits the release pass; no entry, two
possible targets, no registry integrity, a revision pin, an alias, a
dist-tag, a catalog nobody consumes and a deduplicated optional peer are
each refused in the words of the code.

The locks are hand-written. The rule itself, on real pnpm 12.31.0 and
13.0.0-alpha.1, is in the 12-31 17Z entry (`../pnpmpair/`).
