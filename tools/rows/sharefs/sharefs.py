#!/usr/bin/env python3
"""A passthrough FUSE mount with the limits of a shared folder.

    sharefs.py <back> <mnt>          (foreground; fusermount -u <mnt> when done)

Knobs, all environment variables, each off unless set:

    NOLINK=<errno>      link(2) fails with it        (vboxsf, exFAT: EPERM; SMB: EOPNOTSUPP)
    NOSYMLINK=<errno>   symlink(2) fails with it     (vboxsf, exFAT, SMB without mfsymlinks: EPERM)
    NOCHMOD=<mode>      chmod(2) succeeds and changes nothing; every file reads as <mode>
                        (octal, e.g. 777), every directory too (vboxsf, drvfs, SMB noperm)
    CHMODERR=<errno>    chmod(2) fails with it (vfat without `quiet`: EPERM); set NOCHMOD too
                        for the mode every file reads as
    NOCHOWN=<errno>     chown(2) fails with it (EPERM); with NOCHOWN=ignore it succeeds and
                        changes nothing
    NOUTIME=1           utimens succeeds and changes nothing
    LOG=<file>          one line per refused or ignored call
"""
import errno
import os
import sys
import threading

from refuse.high import FUSE, FuseOSError, Operations


def _errno(name):
    return getattr(errno, name)


class Share(Operations):
    def __init__(self, back):
        self.back = os.path.realpath(back)
        self.nolink = os.environ.get("NOLINK")
        self.nosymlink = os.environ.get("NOSYMLINK")
        self.nochmod = os.environ.get("NOCHMOD")
        self.nochown = os.environ.get("NOCHOWN")
        self.noutime = os.environ.get("NOUTIME")
        self.log = os.environ.get("LOG")
        self._mu = threading.Lock()

    def _p(self, path):
        return self.back + path

    def _note(self, what):
        if self.log:
            with self._mu, open(self.log, "a") as f:
                f.write(what + "\n")

    # --- attributes
    def getattr(self, path, fh=None):
        try:
            st = os.lstat(self._p(path))
        except OSError as e:
            raise FuseOSError(e.errno)
        out = {
            k: getattr(st, k)
            for k in (
                "st_atime", "st_ctime", "st_gid", "st_mode", "st_mtime",
                "st_nlink", "st_size", "st_uid", "st_ino", "st_blocks",
            )
        }
        if self.nochmod and not (st.st_mode & 0o170000) == 0o120000:
            out["st_mode"] = (st.st_mode & 0o170000) | int(self.nochmod, 8)
        return out

    def access(self, path, amode):
        if not os.access(self._p(path), amode, follow_symlinks=False):
            raise FuseOSError(errno.EACCES)

    def chmod(self, path, mode):
        if os.environ.get("CHMODERR"):
            self._note(f"chmod {oct(mode)} {path}: {os.environ['CHMODERR']}")
            raise FuseOSError(_errno(os.environ["CHMODERR"]))
        if self.nochmod:
            self._note(f"chmod {oct(mode)} {path}: ignored")
            return 0
        try:
            os.chmod(self._p(path), mode)
        except OSError as e:
            raise FuseOSError(e.errno)

    def chown(self, path, uid, gid):
        if self.nochown:
            self._note(f"chown {uid}:{gid} {path}: {self.nochown}")
            if self.nochown == "ignore":
                return 0
            raise FuseOSError(_errno(self.nochown))
        try:
            os.lchown(self._p(path), uid, gid)
        except OSError as e:
            raise FuseOSError(e.errno)

    def utimens(self, path, times=None):
        if self.noutime:
            self._note(f"utimens {path}: ignored")
            return 0
        try:
            os.utime(self._p(path), times, follow_symlinks=False)
        except OSError as e:
            raise FuseOSError(e.errno)

    def statfs(self, path):
        st = os.statvfs(self._p(path))
        return {
            k: getattr(st, k)
            for k in (
                "f_bavail", "f_bfree", "f_blocks", "f_bsize", "f_favail",
                "f_ffree", "f_files", "f_flag", "f_frsize", "f_namemax",
            )
        }

    def getxattr(self, path, name, position=0):
        raise FuseOSError(errno.ENOTSUP)

    def listxattr(self, path):
        return []

    # --- names
    def readdir(self, path, fh):
        try:
            return [".", ".."] + os.listdir(self._p(path))
        except OSError as e:
            raise FuseOSError(e.errno)

    def readlink(self, path):
        try:
            return os.readlink(self._p(path))
        except OSError as e:
            raise FuseOSError(e.errno)

    def mkdir(self, path, mode):
        try:
            os.mkdir(self._p(path), 0o755 if self.nochmod else mode)
        except OSError as e:
            raise FuseOSError(e.errno)

    def rmdir(self, path):
        try:
            os.rmdir(self._p(path))
        except OSError as e:
            raise FuseOSError(e.errno)

    def unlink(self, path):
        try:
            os.unlink(self._p(path))
        except OSError as e:
            raise FuseOSError(e.errno)

    def rename(self, old, new):
        try:
            os.rename(self._p(old), self._p(new))
        except OSError as e:
            raise FuseOSError(e.errno)

    def link(self, target, source):
        # refuse: link(target, source) makes `target` a new name for `source`.
        if self.nolink:
            self._note(f"link {source} -> {target}: {self.nolink}")
            raise FuseOSError(_errno(self.nolink))
        try:
            os.link(self._p(source), self._p(target), follow_symlinks=False)
        except OSError as e:
            raise FuseOSError(e.errno)

    def symlink(self, target, source):
        if self.nosymlink:
            self._note(f"symlink {target} -> {source}: {self.nosymlink}")
            raise FuseOSError(_errno(self.nosymlink))
        try:
            os.symlink(source, self._p(target))
        except OSError as e:
            raise FuseOSError(e.errno)

    # --- files
    def open(self, path, flags):
        try:
            return os.open(self._p(path), flags)
        except OSError as e:
            raise FuseOSError(e.errno)

    def create(self, path, mode, fi=None):
        try:
            return os.open(
                self._p(path),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                0o644 if self.nochmod else mode,
            )
        except OSError as e:
            raise FuseOSError(e.errno)

    def read(self, path, size, offset, fh):
        return os.pread(fh, size, offset)

    def write(self, path, data, offset, fh):
        return os.pwrite(fh, data, offset)

    def truncate(self, path, length, fh=None):
        try:
            with open(self._p(path), "r+b") as f:
                f.truncate(length)
        except OSError as e:
            raise FuseOSError(e.errno)

    def flush(self, path, fh):
        return 0

    def release(self, path, fh):
        os.close(fh)
        return 0

    def fsync(self, path, datasync, fh):
        os.fsync(fh)
        return 0


if __name__ == "__main__":
    back, mnt = sys.argv[1], sys.argv[2]
    FUSE(
        Share(back), mnt, foreground=True, nothreads=False, allow_other=True,
        use_ino=True, attr_timeout=0, entry_timeout=0, negative_timeout=0,
    )
