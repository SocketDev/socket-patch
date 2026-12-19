# The Node addon (`crates/socket-patch-node`)

Rows for the addon that embeds the in-memory hosted engine. Build it once
(`cargo build --locked -p socket-patch-node`, about a minute after a CLI
build) and keep a copy of `target/debug/libsocket_patch_node.so`: the
loader takes `SOCKET_PATCH_NODE_ADDON_PATH`, so `main`'s build and a mutant
run side by side. Every script takes `REPO` (default: the working
directory).

- `bounds.mjs`: the option bounds, the five `markPresent` kinds, the three
  default limits, unsafe tree paths through selection and the session, and
  the keys of the result over eight runs, to set beside `npm/index.d.ts`.
- `provtext.mjs`: a provider failure whose text holds a URL credential, as
  each of the three lookups and as one failed chunk of two; prints where
  the result carries the token.
- `cancel.mjs`: the latency of `finish()` after `cancel()`.
  `ROOTS` (3), `N` (5), `PAUSE` in ms between cancels (0), `LABEL`. Leave a
  pause: a cancelled run's parse holds a worker until its next checkpoint,
  and back-to-back cancels then wait for a free worker.
- `cred_sweep.rs`: a scratch CLI test (copy to
  `crates/socket-patch-cli/tests/scratch_cred_sweep.rs`, never commit).
  Every golden redirect fixture with a credential in each `https://` URL of
  its input, through the engine and the disk hosted scan; prints where a
  result holds the token outside the files it rewrites, and a control line
  (how many URLs the redactor rewrote). `SWEEP_ONLY=<substring>`,
  `SWEEP_HOSTS=private`, `SWEEP_DISK=0`.
  `cargo test -p socket-patch-cli --test scratch_cred_sweep sweep -- --nocapture --test-threads 1`.
