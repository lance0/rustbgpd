// Only the child daemon inherits the mapping. Never change a host clock or disk.
#define _GNU_SOURCE
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static _Atomic int *control;

__attribute__((constructor)) static void setup(void) {
    int fd = atoi(getenv("LAB_CONTROL_FD"));
    control = mmap(NULL, 24, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (control == MAP_FAILED) abort();
    close(fd);
}

int clock_gettime(clockid_t id, struct timespec *tp) {
    if (syscall(SYS_clock_gettime, id, tp)) return -1;
    if (id == CLOCK_REALTIME && control && control[0]) {
        tp->tv_sec += control[0];
        control[1]++;
    }
    return 0;
}

// Report the first successful read of the staged SIGHUP input. Give the
// controller a bounded window before the parser consumes those bytes.
ssize_t read(int fd, void *buf, size_t n) {
    ssize_t got = syscall(SYS_read, fd, buf, n);
    struct stat st;
    if (got > 0 && control && control[4] == 1 && !fstat(fd, &st) &&
        S_ISREG(st.st_mode) && (int)st.st_ino == control[5]) {
        control[4] = 2;
        for (int i = 0; i < 15000 && control[4] == 2; i++) usleep(1000);
        if (control[4] == 2) _exit(124);
    }
    return got;
}

static int full(int fd) {
    struct stat st;
    if (!control || !control[2] || fd <= 2 || fstat(fd, &st) || !S_ISREG(st.st_mode)) return 0;
    control[3]++;
    errno = ENOSPC;
    return 1;
}

ssize_t write(int fd, const void *buf, size_t n) {
    return full(fd) ? -1 : syscall(SYS_write, fd, buf, n);
}

ssize_t writev(int fd, const struct iovec *iov, int n) {
    return full(fd) ? -1 : syscall(SYS_writev, fd, iov, n);
}
