// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
// Test-only interposer for one signing-journal fixture, never linked into a node.
//
// Every successful fsync/fdatasync of a regular file under the fixture root is
// appended to the ledger as "sync <size> <path>", so a test can drop exactly
// the bytes that were never synced (a power-loss model for append-only files;
// directory metadata is not modelled). Once the arm file exists, the selected
// call fails with EIO instead and "fault <call> <path>" is appended. In the
// one-shot directory mode only one call fails: the one after
// RTOS_JOURNAL_FAULT_SKIP (default 0) earlier selected calls. The directory
// modes target RTOS_JOURNAL_FAULT_DIR when it is set (the root itself or a
// directory above it), else the root.
//   wal-sync-eio    a RocksDB WAL file (*.log) under the root
//   dir-sync-eio    the target directory, every call
//   dir-sync-once   the target directory, one call
//   owner-sync-eio  the ownership marker <root>/signer.owner
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void append_ledger(const char *line) {
    const char *ledger = getenv("RTOS_JOURNAL_FAULT_LEDGER");
    if (!ledger) return;
    int fd = open(ledger, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) _exit(92);
    size_t length = strlen(line);
    if (syscall(SYS_write, fd, line, length) != (ssize_t)length) _exit(93);
    if (syscall(SYS_fsync, fd) != 0) _exit(94);
    close(fd);
}

static int ends_with(const char *text, const char *suffix) {
    size_t a = strlen(text), b = strlen(suffix);
    return a >= b && !strcmp(text + a - b, suffix);
}

static int sync_fd(int fd, const char *name) {
    int (*real_sync)(int) = dlsym(RTLD_NEXT, name);
    if (!real_sync) _exit(91);
    const char *root = getenv("RTOS_JOURNAL_FAULT_ROOT");
    char link[64], path[PATH_MAX];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof(path) - 1);
    if (!root || n <= 0) return real_sync(fd);
    path[n] = 0;
    const char *target = getenv("RTOS_JOURNAL_FAULT_DIR");
    if (!target) target = root;
    int is_target = !strcmp(path, target);
    size_t prefix = strlen(root);
    if (!is_target
        && ((size_t)n < prefix || strncmp(path, root, prefix)
            || (path[prefix] != '/' && path[prefix] != 0))) {
        return real_sync(fd);
    }
    struct stat info;
    if (fstat(fd, &info)) return real_sync(fd);
    const char *mode = getenv("RTOS_JOURNAL_FAULT_MODE");
    const char *arm = getenv("RTOS_WAL_FAIL_ARM");
    int selected = 0;
    if (mode && arm && access(arm, F_OK) == 0) {
        if (!strcmp(mode, "wal-sync-eio")) {
            selected = S_ISREG(info.st_mode) && ends_with(path, ".log");
        } else if (!strcmp(mode, "dir-sync-eio")) {
            selected = S_ISDIR(info.st_mode) && is_target;
        } else if (!strcmp(mode, "dir-sync-once")) {
            static long seen = 0;
            static int fired = 0;
            const char *skip = getenv("RTOS_JOURNAL_FAULT_SKIP");
            long wanted = skip ? strtol(skip, NULL, 10) : 0;
            if (S_ISDIR(info.st_mode) && is_target && !fired) {
                if (seen == wanted) {
                    selected = 1;
                    fired = 1;
                } else {
                    seen++;
                }
            }
        } else if (!strcmp(mode, "owner-sync-eio")) {
            selected = S_ISREG(info.st_mode) && path[prefix] == '/'
                && !strcmp(path + prefix + 1, "signer.owner");
        }
    }
    char line[PATH_MAX + 64];
    if (selected) {
        snprintf(line, sizeof(line), "fault %s %s\n", name, path);
        append_ledger(line);
        errno = EIO;
        return -1;
    }
    int result = real_sync(fd);
    int saved = errno;
    if (result == 0 && S_ISREG(info.st_mode)) {
        snprintf(line, sizeof(line), "sync %lld %s\n", (long long)info.st_size, path);
        append_ledger(line);
    }
    errno = saved;
    return result;
}

int fdatasync(int fd) { return sync_fd(fd, "fdatasync"); }
int fsync(int fd) { return sync_fd(fd, "fsync"); }
