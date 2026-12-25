#!/bin/bash
# setup.sh <work>: the projects every row copies, under <work>/orig. Needs npm, pnpm, python3, cargo,
# ruby with bundler, go, composer with php, and the registries.
set -e
W=$1; mkdir -p $W/orig && cd $W/orig; q() { "$@" > /dev/null 2>&1; }
mkdir npm && (cd npm && printf '{"name":"pair-npm","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","ms":"2.1.3"}}\n' > package.json && q npm install --silent --no-audit --no-fund)
mkdir pypi && (cd pypi && python3 -m venv .venv && q .venv/bin/pip install -q --disable-pip-version-check six==1.17.0 itsdangerous==2.2.0 && printf 'six==1.17.0\nitsdangerous==2.2.0\n' > requirements.txt)
mkdir -p cargo/app/src cargo/home && (cd cargo/app && printf '[package]\nname = "pair-cargo"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > Cargo.toml && printf 'fn main() { println!("{}", hex::encode("ok")); }\n' > src/main.rs && CARGO_HOME=$W/orig/cargo/home cargo build -q)
mkdir gem && (cd gem && printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile && q bundle config set --local path vendor/bundle; q bundle install)
mkdir -p go/app && (cd go/app && printf 'module example.com/pairgo\n\ngo 1.21\n\nrequire rsc.io/quote v1.5.2\n' > go.mod && printf 'package main\n\nimport (\n\t"fmt"\n\n\t"rsc.io/quote"\n)\n\nfunc main() { fmt.Println(quote.Hello()) }\n' > main.go && export GOMODCACHE=$W/orig/go/modcache GOFLAGS=-mod=mod && q go mod tidy; q go build -o /dev/null .)
mkdir composer && (cd composer && printf '{"name":"pair/composer","require":{"psr/log":"3.0.2"}}\n' > composer.json && q composer install --no-interaction --quiet)
mkdir pnpm && (cd pnpm && printf '{"name":"pair-pnpm","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}\n' > package.json && CI=1 pnpm install --silent > /dev/null 2>&1)
ls $W/orig
