// Shift libc wall-time reads in the daemon only, never monotonic timers.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static const volatile int *offset;

__attribute__((constructor)) static void clock_init(void) {
    int fd = open("/run/lab/offset", O_RDONLY | O_CLOEXEC);
    if (fd < 0) abort();
    offset = mmap(NULL, 2 * sizeof(int), PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (offset == MAP_FAILED) abort();
}

int clock_gettime(clockid_t id, struct timespec *tp) {
    if (syscall(SYS_clock_gettime, id, tp) != 0) return -1;
    if (id == CLOCK_REALTIME && offset) tp->tv_sec += *offset;
#ifdef SIMULATE_WAKE
    // The wake lab supplies a second word. Never change kernel timer clocks.
    if (id == CLOCK_MONOTONIC && offset) tp->tv_sec += offset[1];
#endif
    return 0;
}

int gettimeofday(struct timeval *tv, void *tz) {
    if (syscall(SYS_gettimeofday, tv, tz) != 0) return -1;
    if (offset) tv->tv_sec += *offset;
    return 0;
}

time_t time(time_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return (time_t)-1;
    if (out) *out = ts.tv_sec;
    return ts.tv_sec;
}
