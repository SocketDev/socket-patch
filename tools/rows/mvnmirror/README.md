# mvnmirror: a vendored Maven run while the maven2 registry cannot be reached

Rows for #1069 and #3107. A scratch test for the end of
`crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs` (never
committed): real Maven warms the fixture (`commons-text` 1.10.0), the
suite's stand-in serves the patch, and `ROW_REGISTRY` says what the
maven2 registry does for the first four steps:

```
cat scratch_registry_unreachable.rs >> <repo>/crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs
SOCKET_PATCH_MAVEN_E2E_REQUIRED=1 ROW_REGISTRY=standin|closed|offline \
  cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact zz_scratch_registry_unreachable
```

- `standin`: the suite's registry answers (the control).
- `closed`: `SOCKET_MAVEN_REGISTRY` at a closed port, a network that sees
  Central only through a mirror.
- `offline`: `SOCKET_OFFLINE=1`.

Steps: `vendor`, `vendor --check`, `vendor` again, `vendor --check`, then
`vendor` and the check with the registry answering, then `mvn
dependency:copy-dependencies`. Each step runs under `--json` (exit,
summary, warnings, events, the ledger's upstream record) and then plain.
The plain run of step 1 comes second, so it reads "already vendored".

12-27 11Z, `main` 585a105, Maven 3.9.11: `closed` vendors (exit 0) and
records `local_unverified` with no warning; `vendor --check --json` warns
"accepted offline; run vendor online", the plain check prints only
"committed artifact and wiring verified"; `vendor` again changes nothing;
with the registry answering the entry becomes `registry_verified`.
`offline` refuses a first vendoring (`vendor_service_offline_conflict`).
