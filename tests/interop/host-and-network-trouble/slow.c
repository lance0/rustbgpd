// Delay the config file and parent directory durability barriers.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void delay(int fd) {
    FILE *f = fopen("/run/delay", "r");
    if (!f) return;
    char link[64], path[512];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    if (n > 0) {
        path[n] = 0;
        unsigned ms;
        if ((!strcmp(path, "/state") || !strncmp(path, "/state/", 7)) &&
            fscanf(f, "%u", &ms) == 1) usleep(ms * 1000);
    }
    fclose(f);
}

int fsync(int fd) {
    delay(fd);
    return syscall(SYS_fsync, fd);
}

int fdatasync(int fd) {
    delay(fd);
    return syscall(SYS_fdatasync, fd);
}
