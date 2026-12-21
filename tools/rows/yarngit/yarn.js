const fs = require('fs'), url = require('url');
const src = fs.readFileSync(process.argv[2], 'utf8');
const hosts = eval(src.match(/var GIT_HOSTS = (\[[^\]]*\]);/)[1]);
const matchers = eval(src.match(/var GIT_PATTERN_MATCHERS = (\[.*?\]);\n/)[1]);
function isVersion(pattern) {
  for (const m of matchers) if (m.test(pattern)) return true;
  const { hostname, path } = url.parse(pattern);
  if (hostname && path && hosts.indexOf(hostname) >= 0) return path.split('/').filter(p => !!p).length === 2;
  return false;
}
for (const l of fs.readFileSync(process.argv[3], 'utf8').split('\n').filter(Boolean)) console.log(`${isVersion(l)}\t${l}`);
