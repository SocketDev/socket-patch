// LD_PRELOAD shim: flock(2) fails with the errno named by NOFLOCK (default ENOLCK), as a mount without lock support does.
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <sys/file.h>
int flock(int fd, int op) { const char *e = getenv("NOFLOCK"); errno = e ? atoi(e) : ENOLCK; return -1; }
