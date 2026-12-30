# redtests: the red tests of open issues, run again on `main`

An issue filed weeks ago can be fixed by a merge that never names it. `insert_red.py` puts
the test each issue carries into the module the issue names, each in a module of its own
(`zzred<issue>`), so one core build and one CLI build answer for all of them.

```
gh api 'repos/<owner>/<repo>/issues?state=open&labels=arch-audit&per_page=100&page=<n>'   # four pages; one <number>.md per body
python3 insert_red.py <bodies> core && cargo test -p socket-patch-core --lib --no-run && <test binary> zzred
python3 insert_red.py <bodies> cli  && cargo test -p socket-patch-cli --test global_scope_project_state --test in_process_scan --no-run
git checkout -- crates/
```

12-30 19Z, on 585a105: 20 tests of 16 issues, all still red, each with the message its issue
quotes: #2466, #2468, #2474 (both), #2477, #2504, #2525, #2670, #2671, #2675, #2677, #2752
(both), #2762 (both), #2770 (both), #2772, #2790, #2864.

How the 16 were picked: 44 open issues cite production lines that changed between their
commit and `main` (the permalinks' line ranges against `git diff -U0 <sha> origin/main --
<file>`); 31 of them carry a test, 14 were placed by this script, and #2772 and #2790 were
added beside the screen. The 17 not run: #2472, #2480, #2489, #2526, #2538, #2557, #2559,
#2561, #2618, #2643, #2669, #2769, #2774, #2779, #2822, #2884, #2926. 119 open issues carry
a test in all. 13 issues have a core test, three a CLI test. Commits since
11-24 name twelve open issues: nine the register already holds, and #595, #882 and #1114.

What the stored bodies needed before they compiled: `vec[` back to `vec![` (27 open issues
hold it) and the runs of backticks around a URL inside a code block taken out (198 open
issues hold such a run somewhere; see the entry). A block is cut at a line of three
backticks alone, because #2677's block holds a longer run inside.

Add an issue: one row in `PLANS`, with the function its test goes beside.
