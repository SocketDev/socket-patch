// LD_PRELOAD shim: the Nth fsync/fdatasync of the process fails, as a deferred write error does
// (a quota or a full disk on NFS is reported at fsync, not at write).
//   SYNC_FAIL_NTH=<n>  fail the nth counted call (unset or 0: never)
//   SYNC_KIND=f|d      count only regular files or only directories (unset: both)
//   SYNC_ERRNO=<n>     the errno (default EIO)
//   SYNC_LOG=<file>    one line per call: name, kind, index, path
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
static int n;
static int hook(int fd, const char *name, int (*real)(int)) {
  struct stat st; char kind = '?';
  if (fstat(fd, &st) == 0) kind = S_ISDIR(st.st_mode) ? 'd' : S_ISREG(st.st_mode) ? 'f' : 'o';
  const char *want = getenv("SYNC_KIND");
  int counted = !want || want[0] == kind;
  int idx = counted ? __sync_add_and_fetch(&n, 1) : 0;
  const char *nth = getenv("SYNC_FAIL_NTH"), *log = getenv("SYNC_LOG");
  int fail = counted && nth && atoi(nth) == idx;
  if (log) {
    char p[64], path[4096]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    ssize_t l = readlink(p, path, sizeof path - 1); if (l < 0) l = 0; path[l] = 0;
    FILE *f = fopen(log, "a"); if (f) { fprintf(f, "%s %c #%d %s%s\n", name, kind, idx, path, fail ? "  FAIL" : ""); fclose(f); }
  }
  if (fail) { const char *e = getenv("SYNC_ERRNO"); errno = e ? atoi(e) : EIO; return -1; }
  return real(fd);
}
int fsync(int fd) { static int (*r)(int); if (!r) r = dlsym(RTLD_NEXT, "fsync"); return hook(fd, "fsync", r); }
int fdatasync(int fd) { static int (*r)(int); if (!r) r = dlsym(RTLD_NEXT, "fdatasync"); return hook(fd, "fdatasync", r); }
