# A project on a shared folder or an NTFS volume (entry 12-26 17Z, #3100)

Mounts where `chmod` succeeds and changes nothing, where every file reads as group- or
world-writable, or where hard links and symlinks are refused: NTFS under ntfs-3g, WSL's
`/mnt/c` without `metadata`, a Docker Desktop bind mount of a Windows directory, a
VirtualBox shared folder, SMB shares. The kernel here has no vfat, cifs or 9p, but it has
FUSE (and `fuseblk`), so three of them can be made:

    apt-get install -y --no-install-recommends libfuse2t64 fuse ntfs-3g bindfs
    pip3 install refuse                      (fusepy does not build on Python 3.13)

- **Real NTFS**, no loop device needed (ntfs-3g opens the image itself):
  `truncate -s 3G ntfs.img; mkntfs -F -q -f ntfs.img; ntfs-3g ntfs.img <mnt>`. Default
  options: every file `0777`, `chmod` and `chown` return 0 and change nothing, hard links
  and symlinks work. `-o windows_names` also refuses the names Windows refuses (`a:b`,
  `a?b`, a trailing dot or space, `aux`, `con.txt`) with EINVAL. `fusermount -u <mnt>`.
- **bindfs**: `bindfs --chmod-ignore -p a+rwX <back> <mnt>` (files read `0666`).
- **`sharefs.py <back> <mnt>`** (foreground): a passthrough with knobs, each an environment
  variable: `NOLINK=<errno>`, `NOSYMLINK=<errno>`, `NOCHMOD=<octal>` (chmod ignored, every
  file reads as that mode), `CHMODERR=<errno>` (chmod refused), `NOCHOWN=<errno>|ignore`,
  `NOUTIME=1`, `LOG=<file>` (one line per refused or ignored call). With no knob it is a
  plain passthrough: run that first as the control. It is slow (Python): the sweep takes
  40 s on it and 6 s on a plain directory. exfat-fuse did not mount here (it wants fuse3).
- `withshare.sh <back> <mnt> KNOB=value... -- command...`: mounts `sharefs.py`, runs the
  command, unmounts; stops when the mount fails.
- `prim.py <dir>`: what a directory does with chmod, chown, link, symlink, a directory
  rename, flock and utime. Run it on a new mount before anything else.
- `sweep.sh <label> KNOB=value...`: `../overlay/scratch_overlay.rs` (built as a scratch
  test, never committed) with `TMPDIR` on the mount, three modes, each diffed against
  `out/plain.<mode>.txt`. For NTFS and bindfs set `TMPDIR` by hand.
- `mkmode.py <root> content|perms|nomode [mode]`: a hand-made npm project with one staged
  agent record whose file entry carries a `mode` (`perms`: `beforeHash` equal to
  `afterHash`; `nomode`: the control). `moderow.sh <dir> <cli> <kind> [chmod first]`: the
  agent steps over it, one line per step with the file's mode and content.
- Hosted mode: `../casefold/cifold.py <work> <mnt>/<dir> <bench> <cli> <21 tools>`.

12-26 on 585a105: the sweep is the same as on a plain directory on NTFS, on NTFS with
`windows_names`, and on `sharefs.py` with links and symlinks refused, chmod ignored and
chown refused at once (110 refused or ignored calls); hosted mode for 21 tools is the same
on NTFS with and without `windows_names`; agent `apply` and `rollback` with real
before-blobs work where hard links are refused (EPERM, EOPNOTSUPP, EMLINK). What differs
is a record with a file `mode` where chmod is ignored and files read with a group- or
other-write bit (#3100): `apply` says applied on every run, `apply --check` exits 1 on
every run, `vex` omits the package. Where chmod is refused, `apply` fails and says so.
