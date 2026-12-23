#!/bin/bash
# The sbt suites scrub JAVA_TOOL_OPTIONS, and in the sandbox that variable carries the proxy
# and the trust store. This wrapper is what SOCKET_PATCH_SBT_E2E_SBT names: it hands both to
# the real launcher script as -D flags. Edit the two values.
SBT=/path/to/sbt/bin/sbt          # from sbt's release archive (github.com/sbt/sbt/releases)
PORT=0                            # the -Dhttps.proxyPort of the session's JAVA_TOOL_OPTIONS
exec "$SBT" \
  -Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts -Djavax.net.ssl.trustStoreType=JKS \
  -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=$PORT "$@"
