# `--cwd` through a symlink to the project (#2975, after #2967)

- `both.sh <work> <mode> [sub]`: one scan per spelling of `--cwd` (the
  real path, a symlink to the project) over copies of `<work>/repo`, with
  `SP=<cli>` and `API="--api-url … --api-token … --org … --patch-server-url …"`.
  For the npm family use `tools/rows/hapi.py` (berry: start it with
  `HAPI_BERRY=<yarn.js>` and give the repository's `.yarnrc.yml`
  `unsafeHttpWhitelist: ["127.0.0.1"]`).
- NuGet: the bench's `nuget/hosted` project (`tools/rows/bench/README.md`)
  copied to `<work>/repo/app` without its `.git`, a `nuget.config` in
  `<work>/repo`, and the scan run with the environment `serve` printed.
  Diff the two `app/nuget.config` files.
- `dotnet.sh <work> <real nuget.config> <link nuget.config>`: what real
  NuGet (.NET SDK 8.0 in Docker) restores under each written file for a
  package only the repository's feed serves, from the real directory,
  from inside the link, and with the project named through the link.

What each tool reads for a project reached through a link (entry
12-18 21:19Z): NuGet and Gradle 8.14.3 read the files above the real
directory. Yarn berry 4.19.0 does when started inside the link, and reads
the link's parents with `--cwd link` (`yarn config get nodeLinker`).
`cd link && mvn` reads the link's parents, `mvn -f link/pom.xml` the
target's (a bad flag in `.mvn/maven.config` shows which, offline).
