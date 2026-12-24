#!/usr/bin/env python3
"""mvnheal.py <cli> <work-dir> <api-url> [trusted|filter]

The project of `scan_hosted_with_nothing_to_redirect_heals_the_maven_config`
(crates/socket-patch-cli/tests/in_process_scan.rs): one crawled npm package
with no patch on offer, a pom.xml, and the `.mvn/maven.config` releases up
to 5.1.0 wrote. `scan --mode hosted --yes` with each output flag, each from
a fresh copy: the exit code and whether the config was respelled.
"""
import os, shutil, subprocess, sys
cli, work, api = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
kind = sys.argv[4] if len(sys.argv) > 4 else "trusted"
EARLIER = {
 "trusted": "\n".join([
  "-Daether.artifactResolver.postProcessor.trustedChecksums=true",
  "-Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256",
  "-Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false",
  "-Daether.trustedChecksumsSource.summaryFile=true",
  "-Daether.trustedChecksumsSource.summaryFile.basedir=${session.rootDirectory}/.mvn/checksums",
  "-Daether.trustedChecksumsSource.summaryFile.originAware=false", ""]),
 "filter": "-B\n-Daether.remoteRepositoryFilter.prefixes=true\n-Daether.remoteRepositoryFilter.prefixes.basedir=${session.rootDirectory}/.mvn/socket-patch\n",
}[kind]
def project(root):
    shutil.rmtree(root, ignore_errors=True); os.makedirs(os.path.join(root, "node_modules/in-proc-scan")); os.makedirs(os.path.join(root, ".mvn"))
    open(os.path.join(root, "package.json"), "w").write('{ "name": "in-proc-scan-test", "version": "0.0.0" }')
    open(os.path.join(root, "node_modules/in-proc-scan/package.json"), "w").write('{ "name": "in-proc-scan", "version": "1.0.0" }')
    open(os.path.join(root, "pom.xml"), "w").write('<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>t</groupId>\n  <artifactId>app</artifactId>\n  <version>1</version>\n</project>\n')
    open(os.path.join(root, ".mvn/maven.config"), "w").write(EARLIER)
home = os.path.join(work, "home"); os.makedirs(os.path.join(home, "m2"), exist_ok=True)
env = {k: v for k, v in os.environ.items() if not k.startswith(("SOCKET_", "MAVEN_", "GRADLE_", "npm_config_"))}
env.update(HOME=home, MAVEN_REPO_LOCAL=os.path.join(home, "m2"), GRADLE_USER_HOME=os.path.join(home, "gradle"),
           SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1")
for flags in (["--json"], [], ["--silent"], ["--dry-run", "--json"], ["--dry-run"]):
    root = os.path.join(work, "proj"); project(root)
    p = subprocess.run([cli, "scan", "--mode", "hosted", "--yes", "--cwd", root, "--api-url", api, "--org", "test-org", "--api-token", "fake"] + flags,
                       env=env, capture_output=True, text=True)
    now = open(os.path.join(root, ".mvn/maven.config")).read()
    state = "respelled to ${maven.multiModuleProjectDirectory}" if "${maven.multiModuleProjectDirectory}" in now and "${session.rootDirectory}" not in now else ("unchanged (${session.rootDirectory})" if now == EARLIER else "other: " + repr(now))
    print(f"scan --mode hosted --yes {' '.join(flags)}: exit={p.returncode}; .mvn/maven.config {state}; .socket/ {'exists' if os.path.exists(os.path.join(root, '.socket')) else 'absent'}")
    if "--json" not in flags:
        for l in p.stdout.splitlines(): print("    stdout|", l[:220])
        for l in p.stderr.splitlines():
            if "api-token" in l or "Got: fake" in l: continue
            print("    stderr|", l[:220])
