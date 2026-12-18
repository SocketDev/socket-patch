# Print what Bundler's own DSL reads from a Gemfile: one line per dependency.
require "bundler"
begin
  d = Bundler::Dsl.new
  d.eval_gemfile(ARGV[0])
  d.dependencies.sort_by(&:name).each do |x|
    src = x.source ? ((x.source.respond_to?(:remotes) ? x.source.remotes.map(&:to_s).join(",") : x.source.to_s) + "(" + x.source.class.name.split("::").last + ")").gsub(%r{http://127\.0\.0\.1:\d+/patch-registry/gem/[0-9a-f-]+/[0-9a-f-]+/}, "PATCH/") : "-"
    puts [x.name, x.requirement.to_s, "groups=#{x.groups.inspect}", "platforms=#{x.platforms.inspect}", "require=#{x.autorequire.inspect}", "src=#{src}", "include=#{x.should_include?}"].join(" | ")
  end
rescue Exception => e
  puts "DSL ERROR: #{e.class}: #{e.message.lines.first(3).join(' ').strip}"
end
