#!/bin/bash
# mount.sh <work dir> [sshfs options]: a small "remote disk" (a 6 MB tmpfs at
# <work>/remote) seen through sshfs at <work>/mnt, by a loopback sshd with
# throwaway keys. sshfs writes behind by default: write(2) succeeds, and a
# write the server refused (a full disk) is reported by the fsync or the close
# of that descriptor, once. `mount.sh <work> disable_hardlink` refuses link(2).
# Needs root, /dev/fuse, and `apt-get install sshfs openssh-server`.
# Undo: fusermount3 -u <work>/mnt; kill $(cat <work>/run/sshd.pid); umount <work>/remote
set -euo pipefail
W=$(mkdir -p "$1" && cd "$1" && pwd); OPTS=${2:+$2,}
mkdir -p "$W"/{remote,mnt,keys,run} /run/sshd
[ -f "$W/keys/host" ] || ssh-keygen -q -t ed25519 -N '' -f "$W/keys/host"
[ -f "$W/keys/id" ] || ssh-keygen -q -t ed25519 -N '' -f "$W/keys/id"
cp "$W/keys/id.pub" "$W/keys/authorized_keys"; chmod 600 "$W/keys/authorized_keys"
cat > "$W/sshd_config" <<CFG
Port ${SSHD_PORT:-22422}
ListenAddress 127.0.0.1
HostKey $W/keys/host
PidFile $W/run/sshd.pid
AuthorizedKeysFile $W/keys/authorized_keys
PermitRootLogin yes
StrictModes no
PasswordAuthentication no
UsePAM no
Subsystem sftp /usr/lib/openssh/sftp-server
CFG
[ -f "$W/run/sshd.pid" ] && kill -0 "$(cat "$W/run/sshd.pid")" 2>/dev/null || /usr/sbin/sshd -f "$W/sshd_config" -E "$W/run/sshd.log"
sleep 1
mountpoint -q "$W/remote" || mount -t tmpfs -o size=6m tmpfs "$W/remote"
sshfs -p "${SSHD_PORT:-22422}" -o "${OPTS}IdentityFile=$W/keys/id,StrictHostKeyChecking=no,UserKnownHostsFile=/dev/null" "root@127.0.0.1:$W/remote" "$W/mnt"
mount | grep -c "$W/mnt" >/dev/null && echo "mounted: $W/mnt (remote: $W/remote)"
