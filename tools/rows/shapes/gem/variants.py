#!/usr/bin/env python3
"""usage: variants.py <pristine Gemfile> <gem> <outdir>
Writes one Gemfile per shape of the `gem "<gem>", "<constraint>"` line of the
pristine Gemfile (the bench's bundler/hosted project declares each gem on a
line of its own): options in each spelling, a call over several lines, a
call in parentheses, modifiers, blocks, loops, two declarations."""
import os, re, sys
src, gem, out = sys.argv[1:4]
lines = open(src).read().split('\n')
i = [k for k, l in enumerate(lines) if re.match(r'gem "%s", ' % re.escape(gem), l)][0]
c = re.search(r', ("[^"]+")', lines[i]).group(1)
H, T = '\n'.join(lines[:i]) + '\n', '\n'.join(lines[i + 1:])
g = f'gem "{gem}"'
V = {
 'base': f'{g}, {c}\n',
 'opts': f"gem '{gem}', {c.replace(chr(34), chr(39))}, require: false\n",
 'multiline3': f'{g},\n    {c},\n    require: false\n',
 'multiline2': f'{g}, {c},\n  require: false, group: :test\n',
 'multiline_name': f'{g},\n  {c}\n',
 'group_block': f'group :development, :test do\n  {g}, {c}\nend\n',
 'parens': f'gem("{gem}", {c})\n',
 'parens_opts': f'gem("{gem}", {c}, require: false)\n',
 'if_mod': f'{g}, {c} if RUBY_VERSION >= "3.0"\n',
 'unless_mod': f'{g}, {c} unless ENV["SKIP_IT"]\n',
 'if_else': f'if ENV["EDGE"]\n  {g}, github: "x/{gem}"\nelse\n  {g}, {c}\nend\n',
 'source_block': f'source "https://rubygems.org" do\n  {g}, {c}\nend\n',
 'hashrocket': f'{g}, {c}, :require => false, :group => :test\n',
 'splat': f'{g}, *[{c}]\n',
 'loop': f'%w[{gem}].each {{ |g| gem g }}\n',
 'loop_do': f'%w[{gem}].each do |name|\n  gem name, {c}\nend\n',
 'backslash': f'{g}, \\\n  {c}\n',
 'two_stmts': f'{g}, {c}; gem "rake"\n',
 'comment': f'{g}, {c} # pinned, see SEC-123\n',
 'platforms': f'{g}, {c}, platforms: [:ruby, :windows]\n',
 'platforms_w': f'{g}, {c}, platforms: %i[ruby windows]\n',
 'install_if': f'{g}, {c}, install_if: -> {{ RUBY_PLATFORM =~ /linux/ }}\n',
 'platforms_block': f'platforms :ruby do\n  {g}, {c}\nend\n',
 'install_if_block': f'install_if -> {{ RUBY_PLATFORM =~ /linux/ }} do\n  {g}, {c}\nend\n',
 'two_constraints': f'{g}, ">= 0", "< 99"\n',
 'bare': f"gem '{gem}'\n",
 'multiline_array': f'{g}, {c}, require: ["{gem}/a",\n                 "{gem}/b"]\n',
 'brace_block': f'group(:test) {{ {g}, {c} }}\n',
 'spacing': f'gem   "{gem}" ,  {c}\n',
 'explicit_src': f'{g}, {c}, source: "https://rubygems.org"\n',
 'var_version': f'PINNED = {c}\n{g}, PINNED\n',
 'ternary': f'{g}, RUBY_VERSION < "3" ? "~> 0.1" : {c}\n',
 'group_opt_arr': f'{g}, {c}, groups: [:development, :test], require: false\n',
 'env_block': f'env "HOME" do\n  {g}, {c}\nend\n',
 'nested_blocks': f'group :test do\n  platforms :ruby do\n    {g}, {c}\n  end\nend\n',
 'trailing_comma_comment': f'{g}, {c}, # why\n  require: false\n',
 'tabs': f'gem\t"{gem}",\t{c}\n',
 'twice': f'{g}, {c}\n{g}, {c}\n',
 'case_when': f'case RUBY_ENGINE\nwhen "ruby"\n  {g}, {c}\nwhen "jruby"\n  {g}, {c}, platforms: :jruby\nend\n',
 'dot_call': f'{g}, {c}.freeze\n',
 'sym_quoted_key': f'{g}, {c}, :"require" => false\n',
 'semicolon_end': f'{g}, {c};\n',
 'not_declared': '',
}
os.makedirs(out, exist_ok=True)
for name, text in V.items():
    open(os.path.join(out, name), 'w').write(H + text + T)
open(os.path.join(out, 'crlf'), 'w', newline='').write((H + f'{g}, {c}, require: false\n' + T).replace('\n', '\r\n'))
open(os.path.join(out, 'no_final_newline'), 'w').write((H + T).rstrip('\n') + f'\n{g}, {c}')
print(len(V) + 2, 'variants in', out)
