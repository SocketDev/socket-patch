import os, errno, sys, fcntl
os.chdir(sys.argv[1])
def t(name, fn):
    try:
        fn(); print(" ", name, "ok")
    except OSError as e:
        print(" ", name, errno.errorcode.get(e.errno), e.strerror)
open("a.txt", "w").write("hi\n")
print("  new file reads", oct(os.stat("a.txt").st_mode & 0o7777), "uid", os.stat("a.txt").st_uid)
t("chmod 0644", lambda: os.chmod("a.txt", 0o644)); print("  after chmod 0644:", oct(os.stat("a.txt").st_mode & 0o7777))
t("chmod 0444", lambda: os.chmod("a.txt", 0o444)); print("  after chmod 0444:", oct(os.stat("a.txt").st_mode & 0o7777))
t("chown 1000", lambda: os.chown("a.txt", 1000, 1000))
t("link", lambda: os.link("a.txt", "b.txt"))
t("symlink", lambda: os.symlink("a.txt", "c.txt"))
os.mkdir("dir"); print("  new dir reads", oct(os.stat("dir").st_mode & 0o7777)); t("rename dir", lambda: os.rename("dir", "dir2"))
f = open("a.txt"); t("flock", lambda: fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB))
t("utime", lambda: os.utime("a.txt", (1000000000, 1000000001))); print("  mtime", os.stat("a.txt").st_mtime)
for n in ("a.txt", "b.txt", "c.txt"):
    try: os.unlink(n)
    except OSError: pass
os.rmdir("dir2")
