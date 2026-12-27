// Linux/glibc test interposer. Only the daemon inherits this socket. Keep
// other threads out of a file operation until the controller has its image.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const char *root;
static int channel;

__attribute__((constructor)) static void init(void) {
    channel = atoi(getenv("CUT_FD"));
    root = getenv("CUT_ROOT");
}

static char exchange(const char *msg) {
    char reply;
    if (send(channel, msg, strlen(msg), MSG_NOSIGNAL) < 0 || recv(channel, &reply, 1, 0) != 1)
        _exit(125);
    if (reply == 'x') kill(getpid(), SIGKILL);
    return reply;
}

static int begin(const char *op, int fd, const char *name) {
    if (!root) return 0;
    char path[PATH_MAX], packet[PATH_MAX+32];
    if (*name != '/') {
        char key[64];
        if (fd == AT_FDCWD) strcpy(key, "/proc/self/cwd");
        else snprintf(key, sizeof key, "/proc/self/fd/%d", fd);
        ssize_t n = readlink(key, path, sizeof path - 1);
        if (n < 0) return 0;
        path[n] = 0;
        if (*name) snprintf(path+n, sizeof path-n, "/%s", name);
        name = path;
    }
    size_t len = strlen(root);
    if (strncmp(name, root, len) || (name[len] && name[len] != '/')) return 0;
    snprintf(packet, sizeof packet, "%s %s", op, name);
    pthread_mutex_lock(&lock);
    if (exchange(packet) != 'f') return 1;
    pthread_mutex_unlock(&lock);
    errno = (!strcmp(op, "read") || !strcmp(op, "open")) ? EIO : ENOSPC;
    return -1;
}

#define CALL(op, fd, path, ...) do {                    \
    int active = begin(op, fd, path);                   \
    if (active < 0) return -1;                          \
    long result = syscall(__VA_ARGS__);                 \
    if (active) {                                       \
        int saved = errno;                              \
        exchange(result < 0 ? "-" : "+");               \
        pthread_mutex_unlock(&lock);                    \
        errno = saved;                                  \
    }                                                   \
    return result;                                      \
} while (0)

#define OPEN(dir) do {                                                     \
    mode_t mode = 0;                                                       \
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {           \
        va_list args; va_start(args, flags);                               \
        mode = va_arg(args, mode_t); va_end(args);                         \
    }                                                                      \
    CALL(flags & (O_CREAT|O_TRUNC) ? "create" : "open", dir, path,         \
         SYS_openat, dir, path, flags, mode);                              \
} while (0)

int open(const char *path, int flags, ...) { OPEN(AT_FDCWD); }
int open64(const char *path, int flags, ...) { OPEN(AT_FDCWD); }
int openat(int dir, const char *path, int flags, ...) { OPEN(dir); }
int openat64(int dir, const char *path, int flags, ...) { OPEN(dir); }
int fsync(int f) { CALL("sync", f, "", SYS_fsync, f); }
int fdatasync(int f) { CALL("sync", f, "", SYS_fdatasync, f); }
int fchmod(int f, mode_t m) { CALL("chmod", f, "", SYS_fchmod, f, m); }
int ftruncate64(int f, off64_t n) { CALL("truncate", f, "", SYS_ftruncate, f, n); }
int ftruncate(int f, off_t n) { return ftruncate64(f, n); }
ssize_t read(int f, void *p, size_t n) { CALL("read", f, "", SYS_read, f, p, n); }
ssize_t write(int f, const void *p, size_t n) { CALL("write", f, "", SYS_write, f, p, n); }
ssize_t writev(int f, const struct iovec *v, int n) { CALL("write", f, "", SYS_writev, f, v, n); }
ssize_t readv(int f, const struct iovec *v, int n) { CALL("read", f, "", SYS_readv, f, v, n); }
ssize_t pread64(int f, void *p, size_t n, off64_t o) { CALL("read", f, "", SYS_pread64, f, p, n, o); }
ssize_t pwrite64(int f, const void *p, size_t n, off64_t o) { CALL("write", f, "", SYS_pwrite64, f, p, n, o); }
int mkdirat(int d, const char *p, mode_t m) { CALL("mkdir", d, p, SYS_mkdirat, d, p, m); }
int mkdir(const char *p, mode_t m) { return mkdirat(AT_FDCWD, p, m); }
int unlinkat(int d, const char *p, int flags) { CALL("delete", d, p, SYS_unlinkat, d, p, flags); }
int unlink(const char *p) { return unlinkat(AT_FDCWD, p, 0); }
int rmdir(const char *p) { return unlinkat(AT_FDCWD, p, AT_REMOVEDIR); }
int renameat2(int d, const char *p, int e, const char *q, unsigned flags) {
    CALL("rename", e, q, SYS_renameat2, d, p, e, q, flags);
}
int renameat(int d, const char *p, int e, const char *q) { return renameat2(d, p, e, q, 0); }
int rename(const char *p, const char *q) { return renameat(AT_FDCWD, p, AT_FDCWD, q); }
int linkat(int d, const char *p, int e, const char *q, int flags) {
    CALL("link", e, q, SYS_linkat, d, p, e, q, flags);
}
