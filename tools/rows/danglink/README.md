# A manifest that is a link whose target is missing

`row.sh <work-dir> <cli>`: a repository that keeps the manifest in one
place and a project that links to it (`.socket -> ../../.socket`, or
`.socket/manifest.json -> ../../../shared/manifest.json`), built on
`../linked/mk.py`. `apply --offline`, `apply --check` and `list` in the
project inside the repository, then in a copy of the project alone (`cp
-a`, what a Docker `COPY apps/web /app` or a sparse checkout leaves),
where the link dangles.

Entry 12-20 11Z (#3008): in the repository the package is patched; in the
copy `apply` and `apply --check` print "No patch manifest found; nothing
to apply." and exit 0. The same in a real Docker 29.9.3 build (`FROM
ubuntu:24.04`, the debug binary needs glibc 2.39) and after `git
sparse-checkout set --no-cone '/apps/'`. A clone with
`core.symlinks=false` holds the target's path as text and fails to parse,
exit 1.

The red tests are in `entries/refactor/20261220T111915Z.patch` (the
entry's own timestamp): three twins of #998's tests in
`tests/manifest_load_error_matrix.rs`.
