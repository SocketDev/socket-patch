# Installer rows: `scripts/install.sh` with a real `wget` (#2939's "Not tested")

`row.sh <label> <gnu|busybox|curl> <scenario-json> [ENV=VAL ...]` runs the installer once against
`origin.py`, a loopback release origin built on the `Origin` class of `scripts/tests/test_install_sh.py`.
`ROWS_HOME` is a work directory and `REPO` the checkout. The scenario keys are that class's fields
(`failures`, `cut_short`, `detours`, `serves_latest_redirect`, `redirect_location`, `wrong_checksum`,
`latest_after_archive`) plus `protocol` (`HTTP/1.1`) and `no_content_length`.

- `gnu`: curl hidden, so the script takes its `wget` branch with this machine's GNU wget.
- `busybox`: the script inside `alpine:3.20` (BusyBox 1.36.1 `wget`, no curl) over the host network.
  Start `dockerd` and `docker pull alpine:3.20` first.

The rows of the 12-18 17Z entry, all as the script's header says:

| Row | Scenario |
|---|---|
| `plain` | `{}` |
| `t503`, `s429` | `{"failures":{".tar.gz":[503]}}`; `[429,408,421,425,618]` with `SOCKET_PATCH_DOWNLOAD_ATTEMPTS=7` |
| `v404`, `s403` | `SOCKET_PATCH_VERSION=9.9.9`; `{"failures":{".tar.gz":[403]}}` |
| `cut`, `cutall` | `{"cut_short":{".tar.gz":2,"SHA256SUMS":1}}`; `{"cut_short":{".tar.gz":50}}` |
| `deadredir` | `{"detours":{".tar.gz":["http://127.0.0.1:9/gone"]}}` |
| `sum`, `mid` | `{"wrong_checksum":true}`; `{"latest_after_archive":"1.2.4"}` |
| `look503`, `look404`, `lookalways`, `nontag` (GNU only: BusyBox cannot read the redirect) | failures or a 404 on `/releases/latest`; `{"redirect_location":"/login?return_to=/releases/latest"}` |

The suite itself (`python3 -B -m unittest scripts/tests/test_install_sh.py`) runs its real-`wget` class
here: GNU wget 1.21.4, `sh` is dash.
