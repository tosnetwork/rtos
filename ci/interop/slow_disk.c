// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
// Test-only interposer that makes one node's disk slow; never linked into a node.
//
// Every fsync and fdatasync of the process waits before the real call, for
// files, directories and all databases alike. RTOS_SLOW_DISK_CONTROL names a
// file with "<milliseconds> disk" or "<milliseconds> disk-every"; it is read
// before each call, so a test can start and stop the delay. Any other content
// means no delay.
//   disk        only a synchronization that has something to write waits: the
//               file or directory changed since this process last synchronized it
//   disk-every  every call waits, also one with nothing to write
// RTOS_SLOW_DISK_TRACE names a file that gets one line per call while a delay
// is set: unix time in microseconds, thread, waited or not, path.
// Synchronizations by msync, by O_SYNC and by the kernel itself are not seen.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { SLOTS = 1 << 16 };

struct state {
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec changed;
};

static struct state synced[SLOTS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static int same(const struct state *a, const struct state *b) {
    return a->size == b->size && a->changed.tv_sec == b->changed.tv_sec
        && a->changed.tv_nsec == b->changed.tv_nsec;
}

// Whether the inode differs from what this process synchronized last. A full
// table answers "changed", so it can only add a wait.
static int changed_since_sync(const struct state *now, int store) {
    uint64_t hash = ((uint64_t)now->ino * 0x9E3779B97F4A7C15ull) ^ now->dev;
    int changed = 1;
    pthread_mutex_lock(&lock);
    for (size_t i = 0; i < 64; i++) {
        struct state *slot = &synced[(hash + i) % SLOTS];
        if (slot->ino && (slot->ino != now->ino || slot->dev != now->dev)) continue;
        changed = !slot->ino || !same(slot, now);
        if (store) *slot = *now;
        break;
    }
    pthread_mutex_unlock(&lock);
    return changed;
}

static void trace(int waited, const char *path) {
    static int fd = -2;
    if (fd == -2) {
        const char *name = getenv("RTOS_SLOW_DISK_TRACE");
        fd = name ? open(name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
    }
    if (fd < 0) return;
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    char line[PATH_MAX + 80];
    int length = snprintf(line, sizeof(line), "%lld %ld %d %s\n",
                          (long long)now.tv_sec * 1000000 + now.tv_nsec / 1000,
                          (long)syscall(SYS_gettid), waited, path);
    if (length > 0 && (size_t)length < sizeof(line)
        && syscall(SYS_write, fd, line, (size_t)length) != length) {
        _exit(93);
    }
}

static int slow_sync(int fd, const char *name) {
    int (*real_sync)(int) = dlsym(RTLD_NEXT, name);
    if (!real_sync) _exit(91);
    struct stat info;
    int known = fstat(fd, &info) == 0;
    struct state now = {0};
    if (known) {
        now = (struct state){info.st_dev, info.st_ino, info.st_size, info.st_mtim};
    }
    const char *control = getenv("RTOS_SLOW_DISK_CONTROL");
    char text[64] = {0}, scope[16] = {0};
    long ms = 0;
    int in = control ? open(control, O_RDONLY | O_CLOEXEC) : -1;
    if (in >= 0) {
        if (read(in, text, sizeof(text) - 1) > 0) sscanf(text, "%ld %15s", &ms, scope);
        close(in);
    }
    int every = !strcmp(scope, "disk-every");
    if (ms > 0 && (every || !strcmp(scope, "disk"))) {
        int wait = every || !known || changed_since_sync(&now, 0);
        char link[64], path[PATH_MAX];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link, path, sizeof(path) - 1);
        path[n > 0 ? n : 0] = 0;
        trace(wait, path);
        if (wait) {
            struct timespec delay = {ms / 1000, (ms % 1000) * 1000000};
            while (nanosleep(&delay, &delay)) {}
        }
    }
    int result = real_sync(fd);
    // What was seen before the call is on disk now; later changes are not.
    if (result == 0 && known) changed_since_sync(&now, 1);
    return result;
}

int fsync(int fd) { return slow_sync(fd, "fsync"); }
int fdatasync(int fd) { return slow_sync(fd, "fdatasync"); }
