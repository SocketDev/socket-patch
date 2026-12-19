#!/usr/bin/env python3
"""Which #[ignore]d CLI tests does no CI invocation select?

Rows: every matrix entry of ci.yml that names a `suite` (default filter
`--ignored`), plus the invocations of the other workflows and scripts,
listed by hand in EXTRA (file:line beside each). A libtest filter is a
substring; several are OR'd; `--skip` excludes; `--exact` compares whole names.
usage: ci_selection.py <repo> <ignored_cli.tsv>
"""
import sys, yaml, collections, shlex

repo, tsv = sys.argv[1], sys.argv[2]
tests = collections.defaultdict(list)
for line in open(tsv):
    suite, name = line.rstrip('\n').split('\t')
    tests[suite].append(name)

rows = []  # (suite, filter string, where)
ci = yaml.safe_load(open(f'{repo}/.github/workflows/ci.yml'))
for job, body in ci['jobs'].items():
    inc = (((body.get('strategy') or {}).get('matrix') or {}).get('include')) or []
    for e in inc:
        if isinstance(e, dict) and 'suite' in e:
            for s in str(e['suite']).split():
                for f in str(e.get('test_filter') or '--ignored').split(';'):
                    rows.append((s, f.strip(), f'ci.yml job {job}'))

EXTRA = [
    # ci.yml cargo-vex-matrix legs (line 2719) and the suites every such leg runs
    ('e2e_safety_cargo_build', '--ignored', 'ci.yml cargo-vex-matrix'),
    # ci.yml hosted-e2e job (lines 3166, 3192, 3226)
    ('e2e_hosted_production', '--ignored --skip maven_', 'ci.yml hosted-e2e'),
    ('e2e_vendored_production', '--include-ignored vlt_pinned_matrix', 'ci.yml hosted-e2e'),
    ('e2e_hosted_production', '--ignored maven_', 'ci.yml hosted-e2e'),
    ('e2e_vendored_production', '--ignored maven_', 'ci.yml hosted-e2e'),
    # composer-compatibility.yml:196
    ('e2e_vendor_composer_build', '--ignored', 'composer-compatibility.yml'),
    ('e2e_redirect_composer_build', '--ignored', 'composer-compatibility.yml'),
    # gradle-compatibility.yml:384
    ('e2e_gradle_discovery_build', '--ignored gradle_agent_', 'gradle-compatibility.yml'),
    ('e2e_gradle_agent_build', '--ignored gradle_agent_', 'gradle-compatibility.yml'),
    ('e2e_redirect_gradle_build', '--ignored gradle_hosted_', 'gradle-compatibility.yml'),
    ('e2e_vendor_gradle_build', '--ignored gradle_vendor_ gradle_multi_project', 'gradle-compatibility.yml'),
    ('e2e_vendor_jvm_build', '--ignored gradle_vendor_ gradle_multi_project', 'gradle-compatibility.yml'),
    # npm-compatibility.yml:152
    ('e2e_redirect_npm_build', '--include-ignored', 'npm-compatibility.yml'),
    ('e2e_vendor_npm_build', '--include-ignored', 'npm-compatibility.yml'),
    # pdm-compatibility.yml:256
    ('e2e_vex_build', 'pdm:: --ignored', 'pdm-compatibility.yml'),
    # pnpm-compatibility.yml:170
    ('e2e_redirect_pnpm_build', 'pnpm_pinned_matrix --ignored', 'pnpm-compatibility.yml'),
    ('e2e_vendor_pnpm_build', 'pnpm_pinned_matrix --ignored', 'pnpm-compatibility.yml'),
    # sbt-compatibility.yml:358
    ('e2e_sbt_build', '--ignored', 'sbt-compatibility.yml'),
    ('e2e_sbt_vendor_build', '--ignored', 'sbt-compatibility.yml'),
    # vlt-compatibility.yml:340, 596
    *[(s, 'vlt_pinned_matrix --ignored', 'vlt-compatibility.yml') for s in
      'e2e_redirect_vlt_build e2e_vendor_vlt_build mode_migration_vlt e2e_safety_vlt e2e_vlt'.split()],
    # scripts/uv-vex-matrix.sh:79-85, scripts/yarn-classic-vex-matrix.sh:33
    ('e2e_redirect_uv_build', 'hosted_ --ignored', 'uv-vex-matrix.sh'),
    ('e2e_vendor_pypi_build', 'uv_ vendored_ --include-ignored', 'uv-vex-matrix.sh'),
    ('e2e_hosted_production', 'pypi_uv_lock --ignored', 'uv-vex-matrix.sh'),
    ('e2e_vendored_production', 'pypi_uv_lock --ignored', 'uv-vex-matrix.sh'),
    ('e2e_hosted_production', 'yarn_classic --ignored', 'yarn-classic-vex-matrix.sh'),
    ('e2e_vendored_production', 'yarn_classic --ignored', 'yarn-classic-vex-matrix.sh'),
]
rows += EXTRA
# bazel-compatibility.yml:180: the module's name as a prefix, per `eco` input
import glob, re
for wf in glob.glob(f'{repo}/.github/workflows/bazel-*.yml'):
    for m in re.finditer(r'^\s*eco:\s*([a-z_]+)\s*$', open(wf).read(), re.M):
        rows.append(('e2e_bazel_build', f'PREFIX:{m.group(1)}::', wf.rsplit('/', 1)[1]))

def selects(filt, name):
    if filt.startswith('PREFIX:'):
        return name.startswith(filt[7:])
    args = shlex.split(filt)
    pos, skips, exact, i = [], [], False, 0
    while i < len(args):
        a = args[i]
        if a == '--skip':
            skips.append(args[i + 1]); i += 2; continue
        if a.startswith('--skip='):
            skips.append(a[7:])
        elif a == '--exact':
            exact = True
        elif a == '--test-threads':
            i += 2; continue
        elif a.startswith('--'):
            pass
        else:
            pos.append(a)
        i += 1
    hit = (not pos) or any((name == p) if exact else (p in name) for p in pos)
    return hit and not any(s in name for s in skips)

by_suite = collections.defaultdict(list)
for s, f, w in rows:
    by_suite[s].append((f, w))
for suite in sorted(tests):
    lost = [n for n in tests[suite] if not any(selects(f, n) for f, _ in by_suite.get(suite, []))]
    state = 'NO ROW' if suite not in by_suite else f'{len(by_suite[suite])} rows'
    print(f'{suite}: {len(tests[suite])} ignored, {len(lost)} selected by nothing ({state})')
    if lost and suite in by_suite:
        for n in lost:
            print(f'    {n}')
        print('    filters: ' + ' | '.join(sorted({f for f, _ in by_suite[suite]})))
