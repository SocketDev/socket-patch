# Answer each line with RubyGems' own Gem::Version / Gem::Requirement.
require "rubygems"
def ver(s) = Gem::Version.correct?(s) ? Gem::Version.new(s) : nil
def req(s)
  Gem::Requirement.new(*s.split(","))
rescue Gem::Requirement::BadRequirementError, ArgumentError
  nil
end
File.open(ARGV[1], "w") do |out|
  File.foreach(ARGV[0], chomp: true) do |line|
    kind, a, b = line.split("\t", -1)
    a ||= ""
    got =
      case kind
      when "valid" then (!!Gem::Version.correct?(a) && a != "").to_s
      when "cmp"
        x, y = ver(a), ver(b)
        x && y ? { -1 => "Less", 0 => "Equal", 1 => "Greater" }[x <=> y] : "invalid"
      when "req"
        r, v = req(a), ver(b)
        r && v ? r.satisfied_by?(v).to_s : "invalid"
      when "pre"
        r = req(a)
        r ? r.prerelease?.to_s : "invalid"
      when "meets"
        rs = a.split("&").map { |c| req(c) }
        v = ver(b)
        (rs.all? && v ? rs.all? { |r| r.satisfied_by?(v) } : true).to_s
      end
    out.puts "#{line}\t#{got}"
  end
end
