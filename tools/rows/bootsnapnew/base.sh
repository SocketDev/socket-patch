#!/bin/bash
# base.sh <work> <bootsnap version>: a base project with multi_json 1.15.0 and that bootsnap in vendor/bundle.
set -u
W=$1; V=$2; B=$W/base-$V
rm -rf "$B"; mkdir -p "$B/config" && cd "$B" || exit 1
cat > Gemfile <<G
source "https://rubygems.org"
gem "multi_json", "1.15.0"
gem "bootsnap", "$V", require: false
G
cat > config/boot.rb <<'R'
ENV["BUNDLE_GEMFILE"] ||= File.expand_path("../Gemfile", __dir__)
require "bundler/setup"
require "bootsnap/setup"
R
cat > app.rb <<'R'
require_relative "config/boot"
require "multi_json"
puts "boot ok bootsnap=#{Bootsnap::VERSION} guard=#{defined?(MultiJson::SOCKET_GUARD) ? MultiJson::SOCKET_GUARD : 'absent'} changed=#{defined?(MultiJson::SOCKET_CHANGED) ? MultiJson::SOCKET_CHANGED : 'absent'}"
R
bundle config set --local path vendor/bundle >/dev/null
bundle install 2>&1 | tail -2
grep -n "bootsnap (" Gemfile.lock
