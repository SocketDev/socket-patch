# What RubyGems answers for each `build locked` line: Gem::Platform.new(build) === Gem::Platform.new(locked)
require "rubygems"
File.readlines(ARGV[0], chomp: true).each do |line|
  b, l = line.split
  next unless b && l
  r = begin
    (Gem::Platform.new(b) === Gem::Platform.new(l)).to_s
  rescue => e
    "error:#{e.class}"
  end
  puts "#{b} #{l} #{r}"
end
