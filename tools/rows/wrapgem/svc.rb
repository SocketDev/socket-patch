# svc.rb <repo>/tests/nokogiri/patch_service.rb <name> <version> <uuid> <work-dir> <mark-text>
# The repository's gem patch-service stand-in for one pure-Ruby gem that
# has a lib/<name>.rb: prints its URL and serves until killed. The CLI
# takes `--api-url <url> --org nokogiri-e2e --api-token fake
# --patch-server-url <url>`. Start it again on a new uuid and mark for a
# newer patch (the port changes: pass the new URL). SVC_VULNS=<json object>
# is the record's `vulnerabilities` map (default: one made-up advisory).
require ARGV[0]
name, version, uuid, work, mark = ARGV[1..5]
if ENV["SVC_VULNS"]
  require "json"
  class PatchService
    def vulnerabilities = JSON.parse(ENV["SVC_VULNS"])
  end
end
svc = PatchService.new(name, version, [], uuid, "GHSA-aaaa-bbbb-cccc", work, "\n# #{mark}\n")
puts svc.url
$stdout.flush
sleep
