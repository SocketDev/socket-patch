# longname: a patched file whose name is near NAME_MAX

A stage is `.socket-stage-<name>-<uuid>` beside its destination (core `utils/fs.rs`,
`stage_path`): 51 bytes more than the name. `rows.sh <cli> <work>` runs agent `apply --offline`
over a file named with 204, 205 and 240 bytes.

12-31 on 585a105: 204 applies; 205 and 240 exit 1 with one `failed` event (`apply_failed`,
"File name too long (os error 36)"), the file as it was and no stage left. The longest file name
of any package on this machine is under 80 bytes. An honest refusal: not filed.

Not run: a file system with a shorter limit (eCryptfs, 143 bytes: 92 for the name); vendored
and hosted writers (lock names are short).
