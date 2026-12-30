#!/usr/bin/env python3
"""Put the red tests of open issues into the modules they name, each in a
module of its own (`zzred<issue>`), so one build runs them all on `main`.
usage: insert_red.py <dir of issue bodies, <number>.md> core|cli [<issue> ...]
  run from the repository root; then
    cargo test -p socket-patch-core --lib --no-run   and   <test binary> zzred
    cargo test -p socket-patch-cli --test global_scope_project_state --test in_process_scan --no-run
  and `git checkout -- crates/` afterwards.
The bodies come from `gh api 'repos/<owner>/<repo>/issues?state=open&labels=arch-audit&per_page=100&page=<n>'`,
one file per issue. A stored body can differ from its draft: `vec[` for
`vec![`, and a run of backticks around a URL inside a code block; `clean`
undoes both. A Rust block ends at a line that is three backticks alone (a
body can hold three backticks inside the block)."""
import re,sys
S=sys.argv[1]; WHICH=sys.argv[2]
BASE={'core':'crates/socket-patch-core/src/','cli':'crates/socket-patch-cli/tests/'}[WHICH]
def body(n): return open(f'{S}/{n}.md').read()
def clean(code):
    code=re.sub(r'`{2,} ?','',code)
    code=re.sub(r' ?`{2,}','',code)
    code=code.replace('vec[','vec![')
    return code
def rust_blocks(n):
    return [clean(x) for x in re.findall(r'^```rust\n(.*?)\n```[ \t]*$',body(n),re.S|re.M) if '#[test]' in x or '#[tokio::test' in x]
def diff_added(n):
    b=body(n); ms=[x for x in re.findall(r'^```diff\n(.*?)\n```[ \t]*$',b,re.S|re.M) if '::test' in x]
    lines=[l[1:] for l in ms[0].split('\n') if l.startswith('+') and not l.startswith('+++')]
    return clean('\n'.join(lines)+'\n')
def block_with(n,fn):
    for x in rust_blocks(n):
        if fn in x: return x
    raise SystemExit(f'{n}: no block with {fn}')
# (issue, file under the base, where: beside a function or at the top of `mod tests`, the block)
PLANS={'core':[
 (2752,'patch/redirect/mod.rs',('beside','composer_rerun_over_an_escaped_slash_redirect_is_a_noop'),lambda:block_with(2752,'scratch_composer_')),
 (2670,'vendor/lock_inventory/tests.rs',('beside','sorted_pairs'),lambda:diff_added(2670)),
 (2864,'vendor/pnpm_lock_legacy.rs',('beside','rerun_is_already_patched_and_byte_stable'),lambda:block_with(2864,'rerun_over_a_reflowed')),
 (2671,'vex/discover/npm.rs',('beside','issue_935_same_lock_file_copy_contests_the_pnpm_ref'),lambda:block_with(2671,'apostrophe')),
 (2675,'vex/discover/npm.rs',('beside','pnpm_second_copy_from_git_url_or_directory_withholds_the_wiring'),lambda:block_with(2675,'digit_after')),
 (2474,'utils/python_lock.rs',('beside','user_direct_url_entries_are_refused'),lambda:block_with(2474,'user_path_entries_are_refused')),
 (24741,'patch/redirect/mod.rs',('beside','composer_source_only_target_never_touches_the_next_package'),lambda:block_with(2474,'composer_path_repository')),
 (2762,'patch/redirect/pdm.rs',('modtests',None),lambda:block_with(2762,'rescan_after_pdm')),
 (27621,'utils/python_lock.rs',('beside','user_direct_url_entries_are_refused'),lambda:block_with(2762,'rescan_after_uv')),
 (2790,'crawlers/python_crawler.rs',('beside','hatch_out_of_tree_envs_are_project_envs'),lambda:block_with(2790,'an_in_project_hatch_env')),
 (2770,'vendor/jvm/gradle.rs',('beside','unplan_preserves_a_modified_shared_script'),lambda:block_with(2770,'unplan_leaves_no_apply_line')),
 (2772,'vendor/nuget_feed.rs',('beside','wiring_edits_mixed_case_nuget_config_in_place'),lambda:block_with(2772,'revert_after_config_rename')),
 (2677,'vendor/lock_inventory/tests.rs',('beside','requirements_wildcard_pins_are_not_exact_versions'),lambda:block_with(2677,'a_git_dependency_is_in_every')),
 (2525,'vendor/npm_lock.rs',('beside','issue_1965_a_registry_edge_overridden_to_a_url_is_refused'),lambda:block_with(2525,'a_dist_tag_edge')),
 (2504,'vendor/lock_inventory/tests.rs',('beside','requirements_wildcard_pins_are_not_exact_versions'),lambda:block_with(2504,'probe_bare_requirement')),
],
'cli':[
 (2466,'global_scope_project_state.rs',('beside','global_rollback_keeps_a_record_patched_in_the_project'),lambda:block_with(2466,'global_remove_keeps_a_record')),
 (2468,'global_scope_project_state.rs',('beside','project_rollback_keeps_a_record_patched_globally'),lambda:block_with(2468,'project_prune_keeps_a_record')),
 (2477,'in_process_scan.rs',('beside','scan_global_prune_keeps_the_projects_entries'),lambda:block_with(2477,'scan_prune_keeps_entries_a_lock')),
]}
only=set(int(a) for a in sys.argv[3:])
for n,rel,(how,fn),get in PLANS[WHICH]:
    if only and n not in only: continue
    path=BASE+rel
    lines=open(path).read().split('\n')
    code=get()
    if how=='beside':
        idx=[i for i,l in enumerate(lines) if re.search(r'\bfn '+re.escape(fn)+r'\s*[(<]',l)]
        if not idx: print('MISSING anchor',n,rel,fn); continue
        i=idx[0]
        while i>0 and (lines[i-1].strip().startswith('#[') or lines[i-1].strip().startswith('///')): i-=1
    else:
        idx=[i for i,l in enumerate(lines) if re.match(r'\s*mod tests\s*\{',l)]
        if not idx: print('MISSING mod tests',n,rel); continue
        i=idx[0]+1
    # the block's lines are not indented: a raw string in it keeps its text
    ins=[f'mod zzred{n} {{','    #[allow(unused_imports)]','    use super::*;']+code.split('\n')+['}','']
    lines[i:i]=ins
    open(path,'w').write('\n'.join(lines))
    print('inserted',n,rel,'at line',i+1,'(',len(ins),'lines )')
