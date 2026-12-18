#!/usr/bin/env python3
"""usage: variants.py <pristine requirements.txt> <name> <outdir>
Writes one directory of files per shape of the `<name>==<version>` entry of a
pip-compile file with hashes (the bench's pip/hosted project): its files
overlay the project. `plain_*` shapes drop every hash from the file."""
import os, sys
src, name, out = sys.argv[1:4]
lines = open(src).read().split('\n')
i = [k for k, l in enumerate(lines) if l.startswith(name + '==')][0]
ver = lines[i].split('==')[1].split()[0]
n = 1
while lines[i + n].strip().startswith('--hash='): n += 1
hashes = [l.rstrip(' \\') for l in lines[i + 1:i + n]]
via = lines[i + n] if lines[i + n].strip().startswith('# via') else None
head, tail = lines[:i], lines[i + n + (1 if via else 0):]
VIA = [via] if via else []
def hashed(first): return [first + ' \\'] + [h + ' \\' for h in hashes[:-1]] + [hashes[-1]] + VIA
def nohash(ls): return [l[:-2] if l.endswith(' \\') else l for l in ls if not l.strip().startswith('--hash=')]
def full(block): return '\n'.join(head + block + tail)
def plain(block): return '\n'.join(nohash(head) + block + nohash(tail))
p = f'{name}=={ver}'
maj = ver.split('.')
V = {
 'base': {'requirements.txt': full(hashed(p))},
 'one_line_hashes': {'requirements.txt': full([p + ' ' + ' '.join(h.strip() for h in hashes)] + VIA)},
 'extras': {'requirements.txt': full(hashed(f'{name}[fast,extra2]=={ver}'))},
 'marker': {'requirements.txt': full(hashed(p + ' ; python_version >= "3.8"'))},
 'marker_nospace': {'requirements.txt': full(hashed(p + '; sys_platform != "win32"'))},
 'marker_false': {'requirements.txt': full(hashed(p + ' ; python_version < "3.0"'))},
 'extras_marker': {'requirements.txt': full(hashed(f'{name}[fast]=={ver} ; python_version >= "3.8" and sys_platform == "linux"'))},
 'upper_name': {'requirements.txt': full(hashed(name.replace('-', '_').title() + f'=={ver}'))},
 'dot_name': {'requirements.txt': full(hashed(name.replace('-', '.') + f'=={ver}'))},
 'spaces': {'requirements.txt': full(hashed(f'{name} == {ver}'))},
 'require_hashes_opt': {'requirements.txt': '--require-hashes\n' + full(hashed(p))},
 'crlf': {'requirements.txt': full(hashed(p)).replace('\n', '\r\n')},
 'hash_sha512': {'requirements.txt': full([p + ' \\', '    --hash=sha512:' + 'a' * 128] + VIA)},
 'inline_hash_comment': {'requirements.txt': full(hashed(p)[:-1 - len(VIA)] + [hashes[-1] + '  # wheel'] + VIA)},
 'trailing_comment': {'requirements.txt': plain([p + '  # pinned for SEC-1'])},
 'plain_nohash': {'requirements.txt': plain([p])},
 'plain_range': {'requirements.txt': plain([f'{name}>={maj[0]}.{maj[1]},<{int(maj[0]) + 1}'])},
 'plain_compat': {'requirements.txt': plain([f'{name}~={ver}'])},
 'plain_bare': {'requirements.txt': plain([name])},
 'plain_triple_eq': {'requirements.txt': plain([f'{name}==={ver}'])},
 'plain_wildcard': {'requirements.txt': plain([f'{name}=={maj[0]}.{maj[1]}.*'])},
 'plain_zero_pad': {'requirements.txt': plain([f'{name}=={maj[0]}.{maj[1]}.0{maj[2]}'])},
 'plain_v_prefix': {'requirements.txt': plain([f'{name}==v{ver}'])},
 'plain_marker_dup': {'requirements.txt': plain([p + ' ; python_version >= "3.9"', f'{name}=={maj[0]}.0.0 ; python_version < "3.9"'])},
 'plain_include': {'requirements.txt': plain(['-r base.txt']), 'base.txt': p + '\n'},
 'plain_include_sub': {'requirements.txt': plain(['-r requirements/base.txt']), 'requirements/base.txt': p + '\n'},
 'plain_constraint': {'requirements.txt': plain(['-c constraints.txt', name]), 'constraints.txt': p + '\n'},
 'plain_index_url': {'requirements.txt': '--index-url https://pypi.example.com/simple\n--extra-index-url https://pypi.org/simple\n' + plain([p])},
 'bom': {'requirements.txt': '\ufeff' + plain([p])},
 'last_line_no_newline': {'requirements.txt': '\n'.join([l for l in nohash(head) + nohash(tail) if l] + [p])},
 'continuation_plain': {'requirements.txt': plain([name + ' \\', f'    =={ver}'])},
 'tabs': {'requirements.txt': plain([p + '\t# tab comment'])},
 'direct_url': {'requirements.txt': plain([f'{name} @ https://files.pythonhosted.org/packages/aa/bb/{name.replace("-", "_")}-{ver}-py3-none-any.whl'])},
 'editable_other': {'requirements.txt': plain(['-e ./libs/mylib', p])},
 'no_binary': {'requirements.txt': f'--no-binary {name}\n' + plain([p])},
 'only_binary': {'requirements.txt': '--only-binary :all:\n' + plain([p])},
 'quoted_marker_single': {'requirements.txt': plain([p + " ; python_version >= '3.8' and extra == 'x'"])},
 'env_var': {'requirements.txt': plain([name + '==${PINNED_VERSION}'])},
 'paren_spec': {'requirements.txt': plain([f'{name} (=={ver})'])},
 'two_specs': {'requirements.txt': plain([f'{p},!={maj[0]}.{maj[1]}.999'])},
 'utf16': {'requirements.txt': ('\ufeff' + plain([p])).encode('utf-16-le')},
}
for shape, files in V.items():
    for rel, text in files.items():
        path = os.path.join(out, shape, rel); os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(text, bytes): open(path, 'wb').write(text)
        else: open(path, 'w', newline='').write(text)
print(len(V), 'variants in', out)
