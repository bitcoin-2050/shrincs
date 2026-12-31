/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The calls by which the examples reach the disk, noted in their order, one letter for each, and refused when a test
 * asks for it. A power cut loses what was written and not flushed: no test can cut the power, but the order of the
 * calls says what would be lost.
 *
 * Include this file, then the example: its calls go through the functions below. Then include disk_steps_end.h, for the
 * test itself to call the system.
 *
 *   w  bytes are written to a file             r  a file takes its name
 *   f  a file is flushed to the disk           d  a folder is flushed: its new name lasts
 *   L  the lock of the key is taken            U  it is given back
 *
 * On Windows, the new name goes to the disk through the open file: there is no folder to flush.
 */
#ifndef DISK_STEPS_H
#define DISK_STEPS_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#define STEPS_TO_STORE_A_FILE "wfr"
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#define STEPS_TO_STORE_A_FILE "wfrd"
#endif

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define MOST_STEPS_NOTED 64u
#define NO_STEP 0u

static char noted_steps[MOST_STEPS_NOTED];
/* The step that the disk refuses, counted from 1. */
static size_t refused_step = NO_STEP;
/* Called when the program is about to wait for a file that another one holds. */
static void (*when_it_waits)(void) = NULL;
/* The file that the program locks, so that its lock is told apart from those of the new files. */
static const char *path_of_the_lock = "";
static int open_lock = -1;

static void start_noting(size_t step_to_refuse) {
    memset(noted_steps, 0, sizeof(noted_steps));
    refused_step = step_to_refuse;
}

/* Notes a step. Returns 1 when the disk must refuse it, with the reason of a full disk. */
static int note_step(char letter) {
    size_t count = strlen(noted_steps);
    if (count + 1u < sizeof(noted_steps)) {
        noted_steps[count] = letter;
    }
    if (count + 1u != refused_step) {
        return 0;
    }
#ifdef _WIN32
    SetLastError(ERROR_DISK_FULL);
#else
    errno = ENOSPC;
#endif
    return 1;
}

/* Whether the steps are these ones. When they are not, says which they are. */
static int steps_are(const char *expected) {
    int is_expected = strcmp(noted_steps, expected) == 0;
    if (!is_expected) {
        fprintf(stderr, "    the steps are %s, not %s\n", noted_steps, expected);
    }
    return is_expected;
}

static void it_waits(void) {
    if (when_it_waits != NULL) {
        when_it_waits();
    }
}

#ifdef _WIN32

static BOOL noted_write(HANDLE file, const void *bytes, DWORD length, DWORD *written) {
    return note_step('w') ? FALSE : WriteFile(file, bytes, length, written, NULL);
}

static BOOL noted_flush(HANDLE file) {
    return note_step('f') ? FALSE : FlushFileBuffers(file);
}

static BOOL noted_change(HANDLE file, FILE_INFO_BY_HANDLE_CLASS kind, void *change, DWORD length) {
    return kind == FileRenameInfo && note_step('r') ? FALSE : SetFileInformationByHandle(file, kind, change, length);
}

/* The examples lock one file, that of the key. */
static BOOL noted_lock(HANDLE file, DWORD flags, OVERLAPPED *first_byte) {
    return note_step('L') ? FALSE : LockFileEx(file, flags, 0, 1, 0, first_byte);
}

static void noted_sleep(DWORD time_ms) {
    it_waits();
    Sleep(time_ms);
}

static int noted_close(int file) {
    if (file == open_lock) {
        (void)note_step('U');
        open_lock = -1;
    }
    return _close(file);
}

static int noted_descriptor(HANDLE file) {
    open_lock = _open_osfhandle((intptr_t)file, 0);
    return open_lock;
}

#define WriteFile(file, bytes, length, written, overlapped) noted_write((file), (bytes), (length), (written))
#define FlushFileBuffers(file) noted_flush(file)
#define SetFileInformationByHandle(file, kind, change, length) noted_change((file), (kind), (change), (length))
#define LockFileEx(file, flags, reserved, low, high, overlapped) noted_lock((file), (flags), (overlapped))
#define Sleep(time_ms) noted_sleep(time_ms)
#define _open_osfhandle(file, flags) noted_descriptor((HANDLE)(file))
#define _close(file) noted_close(file)

#else

static ssize_t noted_write(int file, const void *bytes, size_t length) {
    return note_step('w') ? -1 : write(file, bytes, length);
}

/* Notes the flush of a file or of a folder. */
static int is_flush_refused(int file) {
    struct stat flushed;
    int is_folder = fstat(file, &flushed) == 0 && S_ISDIR(flushed.st_mode);
    return note_step(is_folder ? 'd' : 'f');
}

#ifdef F_FULLFSYNC
/* The flush of macOS. When it fails the example tries fsync, which is still the same step. */
static int is_a_second_try = 0;
static int is_second_try_refused = 0;

static int noted_full_flush(int file) {
    is_second_try_refused = is_flush_refused(file);
    int answer = is_second_try_refused ? -1 : fcntl(file, F_FULLFSYNC);
    is_a_second_try = answer != 0;
    return answer;
}

static int noted_flush(int file) {
    int is_refused = is_a_second_try ? is_second_try_refused : is_flush_refused(file);
    is_a_second_try = 0;
    return is_refused ? -1 : fsync(file);
}
#define fcntl(file, command) noted_full_flush(file)
#else
static int noted_flush(int file) {
    return is_flush_refused(file) ? -1 : fsync(file);
}
#endif

static int noted_rename(const char *old_path, const char *new_path) {
    return note_step('r') ? -1 : rename(old_path, new_path);
}

static int noted_lock(int file, int operation) {
    struct stat locked;
    struct stat lock;
    int is_the_lock = fstat(file, &locked) == 0 && stat(path_of_the_lock, &lock) == 0 && locked.st_dev == lock.st_dev &&
                      locked.st_ino == lock.st_ino;
    if (is_the_lock && note_step('L')) {
        return -1;
    }
    open_lock = is_the_lock ? file : open_lock;
    it_waits();
    return flock(file, operation);
}

static int noted_close(int file) {
    if (file == open_lock) {
        (void)note_step('U');
        open_lock = -1;
    }
    return close(file);
}

#define write(file, bytes, length) noted_write((file), (bytes), (length))
#define fsync(file) noted_flush(file)
#define rename(old_path, new_path) noted_rename((old_path), (new_path))
#define flock(file, operation) noted_lock((file), (operation))
#define close(file) noted_close(file)

#endif

#endif
