# The two concurrency variables on a real scan (L1672; entry 12-31 15Z)

`SOCKET_API_CONCURRENCY` (core `utils/concurrent.rs`) and
`SOCKET_WALK_THREADS` (core `crawlers/walk_pool.rs`) are read, unit-tested
for their parse, and in no document. The 10:00Z entry left them "not run on
a run that reaches the API or a wide walk".

    socket-patch-bench serve npm/hosted --bin <cli> --scale 0.1 --work-dir <dir> > serve.log &
    rows.sh serve.log <out dir> [extra scan args]

`rows.sh` runs the printed scan as a dry run under 13 values of the first
variable and 10 of the second (0, 1, 2, the cap and past it, a 21-digit
number, a negative, text, empty, padded, a fraction, hex, a sign) and
compares stdout and the exit with a run that sets neither.

On 585a105 (Linux, 4 CPUs, a debug build; 300 packages, 6 patched): hosted
mode 23 of 23 equal to the control, `--mode agent` 23 of 23; every exit 0,
nothing on stderr, no run at its 120 s limit. The two controls differ from
each other, so the mode flag took effect.

A dry run asks the API what a wet one asks (the batch and the detail
requests) and writes nothing; a wet run was not made.
