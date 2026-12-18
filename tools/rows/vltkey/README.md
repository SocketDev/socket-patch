# vlt lock keys and store paths that hold a URL's credential

`stage.py <dir>` writes a vlt project by hand: a `lockfileVersion` 1 lock with
a registry node and a git node of `left-pad@1.3.0` (the git node's key holds a
made-up token), the importer copy, the store copy under
`node_modules/.vlt/<key>/`, and an agent-mode record with its blobs.

`rows.sh <binary> <scratch dir>` runs 11 commands over a fresh copy, unpatched
and patched, and counts the output lines that hold the token (#2949, entry
12-18 02:55Z). The vendored rows of #2678 are tests now:
`e2e_vex_lockfile::vlt::a_vlt_lock_key_is_named_without_the_credential_of_its_url`.
