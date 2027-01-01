/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Files that a crash or a power cut never leaves half written, for the examples that keep a key: write a new file,
 * flush it, rename it over the old one, make the new name last. For Linux, macOS and the BSDs, which have flock, and
 * for Windows.
 *
 * The program that includes this file first defines _POSIX_C_SOURCE as 200809L, but on the BSDs, which then hide flock,
 * and _DARWIN_C_SOURCE for F_FULLFSYNC on macOS. The functions that store, read and lock say on the standard error what
 * failed.
 */
#ifndef EXAMPLES_DURABLE_FILES_H
#define EXAMPLES_DURABLE_FILES_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
/* After windows.h, which it needs. */
#include <sddl.h>
#include <io.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Room for the folder's path and a file name. */
#define PATH_CAPACITY 1024u
/* What the name of a file ends with until the file is whole. */
#define UNFINISHED_ENDING ".unfinished"

#ifdef _WIN32
/* The rights of a file are those of its folder: see make_private_folder(). */
typedef int file_rights;
#define PRIVATE_MODE 0
#define PUBLIC_MODE 0
#else
typedef mode_t file_rights;
/* Read and write for the owner, nothing for the others. */
#define PRIVATE_MODE (S_IRUSR | S_IWUSR)
/* The same, and everyone may read it. */
#define PUBLIC_MODE (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH)
#endif

/* What becomes of a file that bears this name already. */
typedef enum file_there {
    REPLACED,
    KEPT
} file_there;

/* Where a file goes: its path, the name it has until it is whole, and the folder of both. */
typedef struct file_place {
    const char *path;
    const char *unfinished_path;
    const char *folder;
    /* Who can read it. */
    file_rights mode;
    file_there old_file;
} file_place;

static inline int join_path(char path[PATH_CAPACITY], const char *folder, const char *name) {
    int length = snprintf(path, PATH_CAPACITY, "%s/%s", folder, name);
    return length > 0 && (size_t)length < PATH_CAPACITY;
}

/* Whether the name is that of a file that store_file() had not finished, whose own name ends with `ending`. */
static inline int is_unfinished_name(const char *name, const char *ending) {
    size_t name_length = strlen(name);
    size_t ending_length = strlen(ending);
    size_t unfinished_length = sizeof(UNFINISHED_ENDING) - 1u;
    if (name_length < ending_length + unfinished_length) {
        return 0;
    }
    const char *last_part = &name[name_length - unfinished_length];
    return strcmp(last_part, UNFINISHED_ENDING) == 0 && memcmp(last_part - ending_length, ending, ending_length) == 0;
}

static inline int already_there(const char *path) {
    fprintf(stderr, "%s is already there\n", path);
    return 0;
}

#ifdef _WIN32

/* An antivirus reads each new file for an instant, and nobody can replace the file meanwhile: this is how long to wait
 * for it, and how often to try. */
#define LONGEST_HOLD_MS 5000u
#define TIME_BETWEEN_TRIES_MS 20u

/* Says what failed, with the system's reason, and returns 0. */
static inline int failed(const char *what, const char *path) {
    char reason[256] = "unknown error";
    DWORD error = GetLastError();
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK, NULL,
                   error, 0, reason, sizeof(reason), NULL);
    fprintf(stderr, "%s %s: %s\n", what, path, reason);
    return 0;
}

/* Whether something bears this name, a link whose file is away included. */
static inline int is_there(const char *path) {
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

/* Whether nothing bears this name. Neither is said of a name that the system does not let this program look at. */
static inline int is_absent(const char *path) {
    if (is_there(path)) {
        return 0;
    }
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

/* Whether this file has another name: this one is a symbolic link, or a hard link gave it a second one. What is not
 * there, or does not let itself be looked at, is left to the function that opens it. */
static inline int has_another_name(const char *path) {
    HANDLE file = CreateFileA(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return 0;
    }
    BY_HANDLE_FILE_INFORMATION found;
    int is_known = GetFileInformationByHandle(file, &found) != 0;
    CloseHandle(file);
    return !is_known || (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || found.nNumberOfLinks != 1u;
}

/* Makes a folder for its owner, the system and the administrators alone. What is made in it has the same rights. */
static inline int make_private_folder(const char *path) {
    static const char owner_system_and_administrators[] = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    SECURITY_ATTRIBUTES security = {sizeof(security), NULL, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(owner_system_and_administrators, SDDL_REVISION_1,
                                                              &security.lpSecurityDescriptor, NULL)) {
        return failed("cannot make the folder", path);
    }
    int is_made = CreateDirectoryA(path, &security) != 0;
    DWORD error = GetLastError();
    LocalFree(security.lpSecurityDescriptor);
    SetLastError(error);
    return is_made || failed("cannot make the folder", path);
}

static inline int is_held_for_an_instant(ULONGLONG start_ms) {
    DWORD error = GetLastError();
    if ((error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED) ||
        GetTickCount64() - start_ms > LONGEST_HOLD_MS) {
        SetLastError(error);
        return 0;
    }
    Sleep(TIME_BETWEEN_TRIES_MS);
    return 1;
}

/* Opens the new file for this program alone: no other one can open it, nor remove it, before it is closed. What is
 * written through this handle, its new name included, goes to the disk itself. */
static inline HANDLE open_unfinished(const char *path) {
    ULONGLONG start_ms = GetTickCount64();
    HANDLE file = INVALID_HANDLE_VALUE;
    do {
        file = CreateFileA(path, GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
    } while (file == INVALID_HANDLE_VALUE && is_held_for_an_instant(start_ms));
    return file;
}

static inline int write_and_flush(HANDLE file, const unsigned char *bytes, size_t length) {
    size_t written = 0;
    while (written < length) {
        DWORD step = length - written < MAXDWORD ? (DWORD)(length - written) : MAXDWORD;
        DWORD step_written = 0;
        if (!WriteFile(file, &bytes[written], step, &step_written, NULL) || step_written == 0) {
            return 0;
        }
        written += step_written;
    }
    return FlushFileBuffers(file) != 0;
}

/* Gives an open file its name, in one step. The file that bears it already is replaced, or kept: this one is then
 * refused. */
static inline int rename_open_file(HANDLE file, const char *path, file_there old_file) {
    char whole_path[PATH_CAPACITY];
    union {
        FILE_RENAME_INFO info;
        unsigned char room[sizeof(FILE_RENAME_INFO) + PATH_CAPACITY * sizeof(WCHAR)];
    } target;
    memset(&target, 0, sizeof(target));
    DWORD whole_length = GetFullPathNameA(path, PATH_CAPACITY, whole_path, NULL);
    if (whole_length == 0 || whole_length >= PATH_CAPACITY) {
        return 0;
    }
    int length = MultiByteToWideChar(CP_ACP, 0, whole_path, -1, target.info.FileName, (int)PATH_CAPACITY);
    if (length <= 1) {
        return 0;
    }
    target.info.ReplaceIfExists = old_file == REPLACED;
    target.info.FileNameLength = (DWORD)(length - 1) * (DWORD)sizeof(WCHAR);
    ULONGLONG start_ms = GetTickCount64();
    int is_renamed = 0;
    do {
        is_renamed = SetFileInformationByHandle(file, FileRenameInfo, &target, sizeof(target)) != 0;
    } while (!is_renamed && is_held_for_an_instant(start_ms));
    return is_renamed;
}

/*
 * Replaces a file in one step that a crash cannot cut in two: a new file, flushed, then renamed over the old one.
 * After a crash the file holds the old bytes or the new ones. Two programs that store the same file do it one after
 * the other: nobody else opens the new file before it has its name.
 */
static inline int replace_file(const file_place *place, const unsigned char *bytes, size_t length) {
    HANDLE file = open_unfinished(place->unfinished_path);
    if (file == INVALID_HANDLE_VALUE) {
        return failed("cannot create", place->unfinished_path);
    }
    if (place->old_file == KEPT && !is_absent(place->path)) {
        CloseHandle(file);
        DeleteFileA(place->unfinished_path);
        return already_there(place->path);
    }
    if (!write_and_flush(file, bytes, length)) {
        failed("cannot write", place->unfinished_path);
        CloseHandle(file);
        return 0;
    }
    int is_renamed = rename_open_file(file, place->path, place->old_file) || failed("cannot replace", place->path);
    return CloseHandle(file) != 0 && is_renamed;
}

/* Removes what programs that died left in a folder: the files that store_file() had not finished, whose own names end
 * with `ending`. Windows keeps those that a living program is writing. */
static inline void remove_unfinished(const char *folder, const char *ending) {
    char path[PATH_CAPACITY];
    WIN32_FIND_DATAA entry;
    if (!join_path(path, folder, "*" UNFINISHED_ENDING)) {
        return;
    }
    HANDLE entries = FindFirstFileA(path, &entry);
    if (entries == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        if (is_unfinished_name(entry.cFileName, ending) && join_path(path, folder, entry.cFileName)) {
            DeleteFileA(path);
        }
    } while (FindNextFileA(entries, &entry));
    FindClose(entries);
}

/*
 * Waits for the lock of this file, and returns the open file that holds it, or -1. unlock_file() gives the lock back,
 * and the system does it when the program ends, whatever its end. The lock belongs to the file opened here: another
 * program waits, and so does another thread of this one, which opens its own.
 */
static inline int lock_file(const char *path) {
    HANDLE file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        failed("cannot open", path);
        return -1;
    }
    OVERLAPPED first_byte;
    memset(&first_byte, 0, sizeof(first_byte));
    if (!LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &first_byte)) {
        failed("cannot lock", path);
        CloseHandle(file);
        return -1;
    }
    int lock = _open_osfhandle((intptr_t)file, 0);
    if (lock < 0) {
        CloseHandle(file);
    }
    return lock;
}

static inline void unlock_file(int lock) {
    _close(lock);
}

#else

/* How many times to open a new file that another program finishes, or removes, before this one has its lock. */
#define MOST_OPENINGS 1000

/* Says what failed, with the system's reason, and returns 0. */
static inline int failed(const char *what, const char *path) {
    fprintf(stderr, "%s %s: %s\n", what, path, strerror(errno));
    return 0;
}

/* Whether something bears this name, a link whose file is away included. */
static inline int is_there(const char *path) {
    struct stat entry;
    return lstat(path, &entry) == 0;
}

/*
 * Whether nothing bears this name. access() says so too for a link whose file is away, on a disk not
 * mounted for instance: a key that has signed would then pass for a new one. Neither is said of a name that the system
 * does not let this program look at.
 */
static inline int is_absent(const char *path) {
    struct stat entry;
    return lstat(path, &entry) != 0 && errno == ENOENT;
}

/* Whether this file has another name: this one is a symbolic link, or a hard link gave it a second one, as `ln` and
 * `cp -al` do. */
static inline int has_another_name(const char *path) {
    struct stat entry;
    return lstat(path, &entry) == 0 && (S_ISLNK(entry.st_mode) || entry.st_nlink != 1);
}

/* Makes a folder that its owner alone goes into. */
static inline int make_private_folder(const char *path) {
    return mkdir(path, S_IRWXU) == 0 || failed("cannot make the folder", path);
}

/* Sends what was written to the disk itself. On macOS, fsync leaves it in the drive's cache. */
static inline int flush_to_disk(int file) {
#ifdef F_FULLFSYNC
    if (fcntl(file, F_FULLFSYNC) == 0) {
        return 1;
    }
#endif
    return fsync(file) == 0;
}

/* Writes all the bytes and flushes them. */
static inline int write_and_flush(int file, const unsigned char *bytes, size_t length) {
    size_t written = 0;
    while (written < length) {
        ssize_t step = write(file, &bytes[written], length - written);
        if (step < 0 && errno == EINTR) {
            continue;
        }
        if (step <= 0) {
            return 0;
        }
        written += (size_t)step;
    }
    return flush_to_disk(file);
}

static inline int flush_folder(const char *folder) {
    int file = open(folder, O_RDONLY);
    if (file < 0) {
        return 0;
    }
    int is_flushed = flush_to_disk(file);
    return close(file) == 0 && is_flushed;
}

/* Whether this open file is still the one that bears this name. */
static inline int is_the_file_at(int file, const char *path) {
    struct stat opened;
    struct stat named;
    return fstat(file, &opened) == 0 && lstat(path, &named) == 0 && opened.st_dev == named.st_dev &&
           opened.st_ino == named.st_ino;
}

/* Waits for the lock of an open file. */
static inline int wait_for_lock(int file) {
    while (flock(file, LOCK_EX) != 0) {
        if (errno != EINTR) {
            return 0;
        }
    }
    return 1;
}

/* Opens the new file, and holds its lock until it is closed: remove_unfinished() leaves it alone, and another program
 * that stores the same file waits. While this one waited, the program that had the lock may have finished the file, or
 * removed it. It is then no longer the one of this name, and another one is opened. What a dead program left in the
 * file is erased, but only once the lock is held. */
static inline int open_unfinished(const char *path, file_rights mode) {
    for (int opening = 0; opening < MOST_OPENINGS; opening++) {
        int file = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW, mode);
        if (file < 0) {
            return -1;
        }
        int is_locked = wait_for_lock(file);
        if (is_locked && !is_the_file_at(file, path)) {
            close(file);
            continue;
        }
        if (is_locked && ftruncate(file, 0) == 0) {
            return file;
        }
        int error = errno;
        close(file);
        errno = error;
        return -1;
    }
    errno = EBUSY;
    return -1;
}

/*
 * Replaces a file in one step that a crash cannot cut in two: a new file, flushed, then renamed
 * over the old one, then the folder flushed, which makes the new name last. After a crash the file
 * holds the old bytes or the new ones. Two programs that store the same file do it one after the other.
 */
static inline int replace_file(const file_place *place, const unsigned char *bytes, size_t length) {
    int file = open_unfinished(place->unfinished_path, place->mode);
    if (file < 0) {
        return failed("cannot create", place->unfinished_path);
    }
    /* Asked while the lock is held: no other program can give this name to its own file before this one is closed. */
    if (place->old_file == KEPT && !is_absent(place->path)) {
        unlink(place->unfinished_path);
        close(file);
        return already_there(place->path);
    }
    if (!write_and_flush(file, bytes, length)) {
        failed("cannot write", place->unfinished_path);
        close(file);
        return 0;
    }
    /* Renamed before it is closed, and so before its lock is given back. */
    int is_renamed = rename(place->unfinished_path, place->path) == 0 || failed("cannot replace", place->path);
    if (close(file) != 0) {
        return failed("cannot write", place->path);
    }
    if (is_renamed && !flush_folder(place->folder)) {
        return failed("cannot flush", place->folder);
    }
    return is_renamed;
}

/* Removes what programs that died left in a folder: the files that store_file() had not finished, whose own names end
 * with `ending`. Those that a living program is writing are locked, and stay. */
static inline void remove_unfinished(const char *folder, const char *ending) {
    DIR *entries = opendir(folder);
    if (entries == NULL) {
        return;
    }
    for (struct dirent *entry = readdir(entries); entry != NULL; entry = readdir(entries)) {
        char path[PATH_CAPACITY];
        if (!is_unfinished_name(entry->d_name, ending) || !join_path(path, folder, entry->d_name)) {
            continue;
        }
        int file = open(path, O_RDONLY | O_NOFOLLOW);
        if (file < 0) {
            continue;
        }
        if (flock(file, LOCK_EX | LOCK_NB) == 0 && is_the_file_at(file, path)) {
            unlink(path);
        }
        close(file);
    }
    closedir(entries);
}

/*
 * Waits for the lock of this file, and returns the open file that holds it, or -1. unlock_file() gives the lock back,
 * and the system does it when the program ends, whatever its end.
 *
 * flock locks the file opened here: another program waits, and so does another thread of this one,
 * which opens its own. The locks of fcntl belong to the whole program: two of its threads would hold
 * one at the same time.
 */
static inline int lock_file(const char *path) {
    int lock = open(path, O_RDWR | O_CREAT, PRIVATE_MODE);
    if (lock < 0) {
        failed("cannot open", path);
        return -1;
    }
    if (!wait_for_lock(lock)) {
        failed("cannot lock", path);
        close(lock);
        return -1;
    }
    return lock;
}

static inline void unlock_file(int lock) {
    close(lock);
}

#endif

/* The folder of a path, which is the current one when the path names none. */
static inline void folder_of_path(char folder[PATH_CAPACITY], const char *path) {
    const char *name = path;
    for (const char *place = path; *place != '\0'; place++) {
#ifdef _WIN32
        int is_separator = *place == '/' || *place == '\\' || *place == ':';
#else
        int is_separator = *place == '/';
#endif
        if (is_separator) {
            name = place + 1;
        }
    }
    snprintf(folder, PATH_CAPACITY, "%.*s", (int)(name - path), path);
    if (name == path) {
        snprintf(folder, PATH_CAPACITY, ".");
    }
}

/* Stores a file as replace_file() does. Until it is whole, it is beside its place, under a name that ends with
 * ".unfinished". */
static inline int store_beside(const char *path, const unsigned char *bytes, size_t length, file_rights mode,
                               file_there old_file) {
    char unfinished_path[PATH_CAPACITY];
    char folder[PATH_CAPACITY];
    int path_length = snprintf(unfinished_path, sizeof(unfinished_path), "%s" UNFINISHED_ENDING, path);
    if (path_length < 0 || (size_t)path_length >= sizeof(unfinished_path)) {
        fprintf(stderr, "this path is too long: %s\n", path);
        return 0;
    }
    folder_of_path(folder, path);
    const file_place place = {path, unfinished_path, folder, mode, old_file};
    return replace_file(&place, bytes, length);
}

/* Stores a file, in the place of the one that is there. A program that is killed leaves an unfinished file:
 * remove_unfinished() removes it, and a program calls it when it starts. */
static inline int store_file(const char *path, const unsigned char *bytes, size_t length, file_rights mode) {
    return store_beside(path, bytes, length, mode, REPLACED);
}

/* The same for a file that is never replaced: when one is there, it stays as it is, and the answer is 0. */
static inline int store_new_file(const char *path, const unsigned char *bytes, size_t length, file_rights mode) {
    return store_beside(path, bytes, length, mode, KEPT);
}

/* Reads a file that must hold exactly `length` bytes. */
static inline int read_exactly(const char *path, unsigned char *bytes, size_t length) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return failed("cannot open", path);
    }
    int is_unbuffered = setvbuf(file, NULL, _IONBF, 0) == 0;
    size_t read_length = is_unbuffered ? fread(bytes, 1u, length, file) : 0u;
    int is_at_end = read_length == length && fgetc(file) == EOF;
    fclose(file);
    if (!is_at_end) {
        fprintf(stderr, "%s does not hold %zu bytes\n", path, length);
        return 0;
    }
    return 1;
}

#endif
