#!/bin/bash
# mk.sh <name>: a monorepo checkout owned by uid 1000, world-writable, two npm projects below it.
set -eu
W=${ROWS_W:-/mnt/sprows}; d=$W/$1; rm -rf "$d"; mkdir -p "$d/mono/apps/web" "$d/mono/apps/api" "$d/home"
cd "$d/mono"; git init -q
printf 'version: 2\npatches:\n  ignorePackages:\n    - left-pad\n' > socket.yml
printf 'node_modules\n' > .gitignore
for a in web api; do
  (cd apps/$a; printf '{"name":"%s","version":"1.0.0","dependencies":{"left-pad":"1.3.0","ms":"2.1.3"}}\n' $a > package.json
   npm install --silent --no-audit --no-fund >/dev/null 2>&1)
done
git remote add origin https://github.com/example-org/mono.git
git add -A . >/dev/null 2>&1; git -c user.name=a -c user.email=a@b.example commit -qm init
chown -R 1000:1000 "$d"; chmod -R a+rwX "$d"
