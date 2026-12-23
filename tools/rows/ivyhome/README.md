# ivyhome: an Ivy home whose name does not hold "ivy"

`JvmCacheLayout::classify` takes `<dir>/cache` for an Ivy cache only when `<dir>`'s name
holds `ivy`, and `push_classified` drops a root whose path spells another layout
(a unit test pins that). `row.sh <work> <cli> <port> <home-name>` shows what agent mode
then scans, with `../emptyapi.py <port> <log>` as the patch service: `ivy-home` gives
`scannedPackages: 1` and a batch query that names the package; `sbt-cache` gives
`scannedPackages: 0`, no query, exit 0, and one `SOCKET_DEBUG` line. Entry 12-23 23Z, L1229.
