# svc_port.rb <repo>/tests/nokogiri/patch_service.rb <name> <version> <uuid> <work-dir> <mark-text>
# ../wrapgem/svc.rb on a fixed port (SVC_PORT), so a second start with another uuid and mark is a newer
# patch on the same host, as on the real patch registry. Prints its URL and serves until killed.
require "socket"
if ENV["SVC_PORT"]
  class << TCPServer
    alias_method :orig_new, :new
    def new(host, port = nil, *rest) = orig_new(host, port == 0 ? ENV["SVC_PORT"].to_i : port, *rest)
  end
end
require ARGV[0]
name, version, uuid, work, mark = ARGV[1..5]
svc = PatchService.new(name, version, [], uuid, "GHSA-aaaa-bbbb-cccc", work, "\n# #{mark}\n")
puts svc.url
$stdout.flush
sleep
