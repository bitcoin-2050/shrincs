/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The files of the examples (examples/durable_files.h), on Linux, macOS and Windows: a file is replaced whole, and
 * flushed before it has its name, two programs never write to the same one, a lock keeps the others waiting, and what a
 * killed program left is removed.
 *
 * Usage: test_shrincs_durable_files <folder that is not there yet>
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#define _DARWIN_C_SOURCE

#include <stdlib.h>
#include <string.h>

#include "support/disk_steps.h"
#include "../examples/durable_files.h"
#include "support/disk_steps_end.h"
#include "support/test_framework.h"
#ifndef _WIN32
#include <sys/wait.h>
#endif

/* What the files of the tests hold: the second one is shorter, so that a file written over the old one would show. */
static const unsigned char FIRST_BYTES[] = "the first bytes of a file";
static const unsigned char SECOND_BYTES[] = "the second ones";
#define ENDING ".kept"

static const char *test_folder;

static const char *in_the_folder(char path[PATH_CAPACITY], const char *name) {
    return join_path(path, test_folder, name) ? path : "";
}

/* A file that a program is writing at this moment. */
#ifdef _WIN32
typedef HANDLE file_being_written;
static file_being_written begin_to_write(const char *path) {
    return open_unfinished(path);
}
static void stop_writing(file_being_written file) {
    CloseHandle(file);
}
static int remove_file(const char *path) {
    return DeleteFileA(path) != 0;
}
static int give_its_name(file_being_written file, const char *unfinished, const char *path) {
    (void)unfinished;
    return rename_open_file(file, path, REPLACED);
}
static int give_a_second_name(const char *path, const char *second_name) {
    return CreateHardLinkA(second_name, path, NULL) != 0;
}
/* Only some users may: the others see it said, and the rest of the test runs. */
static int make_symbolic_link(const char *path, const char *link_path) {
    return CreateSymbolicLinkA(link_path, path, 0) != 0;
}
#else
typedef int file_being_written;
static file_being_written begin_to_write(const char *path) {
    return open_unfinished(path, PRIVATE_MODE);
}
static void stop_writing(file_being_written file) {
    close(file);
}
static int remove_file(const char *path) {
    return unlink(path) == 0;
}
static int give_its_name(file_being_written file, const char *unfinished, const char *path) {
    (void)file;
    return rename(unfinished, path) == 0;
}
static int give_a_second_name(const char *path, const char *second_name) {
    return link(path, second_name) == 0;
}
static int make_symbolic_link(const char *path, const char *link_path) {
    return symlink(path, link_path) == 0;
}
#endif

/* Another program, that stores the second bytes in a file that this one is writing. On Windows, where a file is held by
 * whoever opened it and not by a program, a thread does the same. */
typedef struct other_program {
    const char *path;
    file_there old_file;
#ifdef _WIN32
    HANDLE thread;
#else
    pid_t child;
#endif
} other_program;

static int store_the_second_bytes(const other_program *program) {
    return store_beside(program->path, SECOND_BYTES, sizeof(SECOND_BYTES), PUBLIC_MODE, program->old_file);
}

#ifdef _WIN32
/* The longest that a thread takes to come to a file: it is reached only by one that does not wait at all. */
#define LONGEST_START_MS 5000u
static HANDLE other_program_waits;

static void say_that_it_waits(void) {
    SetEvent(other_program_waits);
}

static DWORD WINAPI thread_of_the_other_program(void *argument) {
    return (DWORD)store_the_second_bytes((const other_program *)argument);
}

/* Returns once the other program waits for the file. */
static int start_until_it_waits(other_program *program, file_being_written written) {
    (void)written;
    other_program_waits = CreateEventA(NULL, TRUE, FALSE, NULL);
    when_it_waits = say_that_it_waits;
    program->thread = CreateThread(NULL, 0, thread_of_the_other_program, program, 0, NULL);
    return program->thread != NULL && WaitForSingleObject(other_program_waits, LONGEST_START_MS) == WAIT_OBJECT_0;
}

/* Whether it says that it stored its bytes. */
static int end_of(const other_program *program) {
    DWORD answer = 0;
    WaitForSingleObject(program->thread, INFINITE);
    GetExitCodeThread(program->thread, &answer);
    CloseHandle(program->thread);
    CloseHandle(other_program_waits);
    when_it_waits = NULL;
    return answer != 0;
}
#else
static int end_that_says_it_waits = -1;

/* Once: the first program then stops reading. */
static void say_that_it_waits(void) {
    ssize_t written = write(end_that_says_it_waits, "w", 1u);
    (void)written;
    when_it_waits = NULL;
}

/* Returns once the other program waits for the file. */
static int start_until_it_waits(other_program *program, file_being_written written) {
    int ends[2];
    char byte = 0;
    if (pipe(ends) != 0) {
        return 0;
    }
    /* The child would print again what this process has not printed yet. */
    fflush(stdout);
    program->child = fork();
    if (program->child == 0) {
        close(ends[0]);
        close(written);
        end_that_says_it_waits = ends[1];
        when_it_waits = say_that_it_waits;
        _exit(store_the_second_bytes(program) ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    close(ends[1]);
    int is_waiting = program->child > 0 && read(ends[0], &byte, 1u) == 1;
    close(ends[0]);
    return is_waiting;
}

/* Whether it says that it stored its bytes. */
static int end_of(const other_program *program) {
    int status = 0;
    return waitpid(program->child, &status, 0) == program->child && WIFEXITED(status) &&
           WEXITSTATUS(status) == EXIT_SUCCESS;
}
#endif

/* Whether another one would wait for the lock of this file. */
static int is_locked(const char *path) {
#ifdef _WIN32
    HANDLE file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    OVERLAPPED first_byte;
    memset(&first_byte, 0, sizeof(first_byte));
    int is_taken = LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &first_byte) != 0;
    CloseHandle(file);
#else
    int file = open(path, O_RDWR);
    int is_taken = flock(file, LOCK_EX | LOCK_NB) == 0;
    close(file);
#endif
    return !is_taken;
}

static void test_passing_a_file_is_replaced_whole(test_context *context) {
    char path[PATH_CAPACITY];
    char unfinished[PATH_CAPACITY];
    unsigned char read_back[sizeof(FIRST_BYTES)];
    in_the_folder(path, "replaced");
    in_the_folder(unfinished, "replaced" UNFINISHED_ENDING);
    CHECK(context, store_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PRIVATE_MODE));
    CHECK(context, read_exactly(path, read_back, sizeof(FIRST_BYTES)));
    CHECK_BYTES(context, read_back, FIRST_BYTES, sizeof(FIRST_BYTES));
    CHECK(context, store_file(path, SECOND_BYTES, sizeof(SECOND_BYTES), PRIVATE_MODE));
    CHECK(context, read_exactly(path, read_back, sizeof(SECOND_BYTES)));
    CHECK_BYTES(context, read_back, SECOND_BYTES, sizeof(SECOND_BYTES));
    CHECK(context, is_absent(unfinished));
    CHECK(context, remove_file(path));
}

/* What a killed program had written is longer than the new file: nothing of it stays at the end. */
static void test_passing_a_file_that_was_left_unfinished_is_written_from_its_start(test_context *context) {
    char path[PATH_CAPACITY];
    char unfinished[PATH_CAPACITY];
    unsigned char read_back[sizeof(SECOND_BYTES)];
    in_the_folder(path, "started again");
    in_the_folder(unfinished, "started again" UNFINISHED_ENDING);
    file_being_written written = begin_to_write(unfinished);
    CHECK(context, write_and_flush(written, FIRST_BYTES, sizeof(FIRST_BYTES)));
    stop_writing(written);
    CHECK(context, store_file(path, SECOND_BYTES, sizeof(SECOND_BYTES), PRIVATE_MODE));
    CHECK(context, read_exactly(path, read_back, sizeof(SECOND_BYTES)));
    CHECK_BYTES(context, read_back, SECOND_BYTES, sizeof(SECOND_BYTES));
    CHECK(context, remove_file(path));
}

static void test_passing_what_was_left_behind_is_removed(test_context *context) {
    char left_behind[PATH_CAPACITY];
    char of_someone_else[PATH_CAPACITY];
    in_the_folder(left_behind, "one" ENDING UNFINISHED_ENDING);
    in_the_folder(of_someone_else, "download" UNFINISHED_ENDING);
    stop_writing(begin_to_write(left_behind));
    stop_writing(begin_to_write(of_someone_else));
    remove_unfinished(test_folder, ENDING);
    CHECK(context, is_absent(left_behind));
    CHECK(context, is_there(of_someone_else));
    CHECK(context, remove_file(of_someone_else));
}

static void test_breaking_a_file_in_a_folder_that_is_not_there_is_refused(test_context *context) {
    char path[PATH_CAPACITY];
    in_the_folder(path, "nowhere/file");
    CHECK(context, !store_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PRIVATE_MODE));
    CHECK(context, is_absent(path));
    CHECK_INTEGER(context, lock_file(path), -1);
}

static void test_breaking_a_file_of_another_length_is_refused(test_context *context) {
    char path[PATH_CAPACITY];
    unsigned char read_back[sizeof(FIRST_BYTES) + 1u];
    in_the_folder(path, "another length");
    CHECK(context, store_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PUBLIC_MODE));
    CHECK(context, !read_exactly(path, read_back, sizeof(FIRST_BYTES) - 1u));
    CHECK(context, !read_exactly(path, read_back, sizeof(FIRST_BYTES) + 1u));
    CHECK(context, remove_file(path));
}

static void test_breaking_a_new_file_never_takes_the_place_of_another(test_context *context) {
    char path[PATH_CAPACITY];
    char unfinished[PATH_CAPACITY];
    unsigned char read_back[sizeof(FIRST_BYTES)];
    in_the_folder(path, "new");
    in_the_folder(unfinished, "new" UNFINISHED_ENDING);
    CHECK(context, store_new_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PUBLIC_MODE));
    CHECK(context, !store_new_file(path, SECOND_BYTES, sizeof(SECOND_BYTES), PUBLIC_MODE));
    CHECK(context, read_exactly(path, read_back, sizeof(FIRST_BYTES)));
    CHECK_BYTES(context, read_back, FIRST_BYTES, sizeof(FIRST_BYTES));
    CHECK(context, is_absent(unfinished));
    CHECK(context, remove_file(path));
    CHECK(context, store_new_file(path, SECOND_BYTES, sizeof(SECOND_BYTES), PUBLIC_MODE));
    CHECK(context, remove_file(path));
}

/* Two keys that sign the same file at the same moment do it: each holds the lock of its own key. The second program
 * comes while the first one writes. It waits, then replaces the whole file, or leaves it when it never replaces one.
 * What it says is what it did. */
static void test_breaking_two_programs_that_store_one_file_never_mix_their_bytes(test_context *context) {
    static const file_there old_files[2] = {REPLACED, KEPT};
    for (size_t i = 0; i < 2u; i++) {
        char path[PATH_CAPACITY];
        char unfinished[PATH_CAPACITY];
        unsigned char read_back[sizeof(FIRST_BYTES)];
        in_the_folder(path, "stored twice");
        in_the_folder(unfinished, "stored twice" UNFINISHED_ENDING);
        file_being_written written = begin_to_write(unfinished);
        CHECK(context, write_and_flush(written, FIRST_BYTES, sizeof(FIRST_BYTES)));
        other_program second = {.path = path, .old_file = old_files[i]};
        CHECK(context, start_until_it_waits(&second, written));
        CHECK(context, give_its_name(written, unfinished, path));
        stop_writing(written);
        int is_replaced = old_files[i] == REPLACED;
        const unsigned char *expected = is_replaced ? SECOND_BYTES : FIRST_BYTES;
        size_t expected_length = is_replaced ? sizeof(SECOND_BYTES) : sizeof(FIRST_BYTES);
        CHECK_INTEGER(context, end_of(&second), is_replaced);
        CHECK(context, read_exactly(path, read_back, expected_length));
        CHECK_BYTES(context, read_back, expected, expected_length);
        CHECK(context, is_absent(unfinished));
        CHECK(context, remove_file(path));
    }
}

/* The disk is full, or it fails, at each step in turn: the program knows it, and the old file is whole until the new
 * one has its name. */
static void test_breaking_a_step_that_the_disk_refuses_is_said_and_keeps_the_old_file(test_context *context) {
    char path[PATH_CAPACITY];
    in_the_folder(path, "refused" ENDING);
    for (size_t step = 1; step <= strlen(STEPS_TO_STORE_A_FILE); step++) {
        unsigned char read_back[sizeof(FIRST_BYTES)];
        int has_its_name = STEPS_TO_STORE_A_FILE[step - 1u] == 'd';
        const unsigned char *expected = has_its_name ? SECOND_BYTES : FIRST_BYTES;
        size_t expected_length = has_its_name ? sizeof(SECOND_BYTES) : sizeof(FIRST_BYTES);
        start_noting(NO_STEP);
        CHECK(context, store_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PRIVATE_MODE));
        start_noting(step);
        CHECK(context, !store_file(path, SECOND_BYTES, sizeof(SECOND_BYTES), PRIVATE_MODE));
        CHECK(context, read_exactly(path, read_back, expected_length));
        CHECK_BYTES(context, read_back, expected, expected_length);
        remove_unfinished(test_folder, ENDING);
    }
    start_noting(NO_STEP);
    CHECK(context, remove_file(path));
}

/* `ln`, and the copies of a backup made with links: the file is one, and each name can be given to another program. */
static void test_breaking_a_second_name_of_a_file_is_seen(test_context *context) {
    char path[PATH_CAPACITY];
    char second_name[PATH_CAPACITY];
    in_the_folder(path, "one name");
    in_the_folder(second_name, "second name");
    CHECK(context, !has_another_name(path));
    CHECK(context, store_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PRIVATE_MODE));
    CHECK(context, !has_another_name(path));
    CHECK(context, give_a_second_name(path, second_name));
    CHECK(context, has_another_name(path));
    CHECK(context, has_another_name(second_name));
    CHECK(context, remove_file(second_name));
    CHECK(context, !has_another_name(path));
    if (make_symbolic_link(path, second_name)) {
        CHECK(context, has_another_name(second_name));
        CHECK(context, remove_file(second_name));
    } else {
        printf("    no symbolic link can be made here, so none is tried\n");
    }
    CHECK(context, remove_file(path));
}

static void test_neutral_a_file_that_is_being_written_is_not_removed(test_context *context) {
    char written[PATH_CAPACITY];
    in_the_folder(written, "two" ENDING UNFINISHED_ENDING);
    file_being_written writer = begin_to_write(written);
    remove_unfinished(test_folder, ENDING);
    CHECK(context, is_there(written));
    stop_writing(writer);
    remove_unfinished(test_folder, ENDING);
    CHECK(context, is_absent(written));
}

static void test_inverse_a_lock_that_is_given_back_can_be_taken_again(test_context *context) {
    char path[PATH_CAPACITY];
    in_the_folder(path, "lock");
    for (int turn = 0; turn < 2; turn++) {
        int lock = lock_file(path);
        CHECK(context, lock >= 0);
        CHECK(context, is_locked(path));
        unlock_file(lock);
        CHECK(context, !is_locked(path));
    }
    CHECK(context, remove_file(path));
}

static void test_derived_the_folder_of_a_path_is_all_that_comes_before_its_name(test_context *context) {
    static const char *const paths_and_folders[][2] = {
        {"file", "."},
        {"folder/file", "folder/"},
        {"/file", "/"},
        {"a/b.c/file.d", "a/b.c/"},
#ifdef _WIN32
        {"folder\\file", "folder\\"},
        {"C:\\a\\file", "C:\\a\\"},
        {"C:file", "C:"},
#endif
    };
    for (size_t i = 0; i < sizeof(paths_and_folders) / sizeof(paths_and_folders[0]); i++) {
        char folder[PATH_CAPACITY];
        folder_of_path(folder, paths_and_folders[i][0]);
        CHECK(context, strcmp(folder, paths_and_folders[i][1]) == 0);
    }
}

/* A name given before the bytes are on the disk would be, after a power cut, that of an empty file. */
static void test_derived_a_file_is_flushed_before_it_has_its_name(test_context *context) {
    char path[PATH_CAPACITY];
    in_the_folder(path, "flushed");
    start_noting(NO_STEP);
    CHECK(context, store_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PRIVATE_MODE));
    CHECK(context, steps_are(STEPS_TO_STORE_A_FILE));
    CHECK(context, remove_file(path));
    start_noting(NO_STEP);
    CHECK(context, store_new_file(path, FIRST_BYTES, sizeof(FIRST_BYTES), PRIVATE_MODE));
    CHECK(context, steps_are(STEPS_TO_STORE_A_FILE));
    CHECK(context, remove_file(path));
}

/* The folder of the tests is the last thing left: each test removed what it made. */
static int remove_test_folder(void) {
#ifdef _WIN32
    return RemoveDirectoryA(test_folder) != 0;
#else
    return rmdir(test_folder) == 0;
#endif
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_a_file_is_replaced_whole),
        TEST_CASE(test_passing_a_file_that_was_left_unfinished_is_written_from_its_start),
        TEST_CASE(test_passing_what_was_left_behind_is_removed),
        TEST_CASE(test_breaking_a_file_in_a_folder_that_is_not_there_is_refused),
        TEST_CASE(test_breaking_a_file_of_another_length_is_refused),
        TEST_CASE(test_breaking_a_new_file_never_takes_the_place_of_another),
        TEST_CASE(test_breaking_two_programs_that_store_one_file_never_mix_their_bytes),
        TEST_CASE(test_breaking_a_step_that_the_disk_refuses_is_said_and_keeps_the_old_file),
        TEST_CASE(test_breaking_a_second_name_of_a_file_is_seen),
        TEST_CASE(test_neutral_a_file_that_is_being_written_is_not_removed),
        TEST_CASE(test_inverse_a_lock_that_is_given_back_can_be_taken_again),
        TEST_CASE(test_derived_the_folder_of_a_path_is_all_that_comes_before_its_name),
        TEST_CASE(test_derived_a_file_is_flushed_before_it_has_its_name),
    };
    if (argument_count != 2 || !is_absent(arguments[1]) || !make_private_folder(arguments[1])) {
        fprintf(stderr, "usage: test_shrincs_durable_files <folder that is not there yet>\n");
        return EXIT_FAILURE;
    }
    test_folder = arguments[1];
    int result = test_run_suite("durable files", cases, TEST_CASE_COUNT(cases), NULL);
    if (!remove_test_folder()) {
        failed("something is left in", test_folder);
        return EXIT_FAILURE;
    }
    return result;
}
