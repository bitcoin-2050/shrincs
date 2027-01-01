/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The signer of examples/sign_file.c, killed at each of its steps: what it leaves is a whole signature or none, a
 * whole key or none, and no leaf signs twice.
 *
 * The file is included as it is, but its main. Each call by which it touches the disk is a step. A child process
 * runs the signer and dies of SIGKILL just before its first step, then another one before its second step, and so
 * on, until a run has fewer steps than that. A write that is fatal writes half of its bytes first.
 *
 * Built with SHRINCS_TEST_WRITES_IN_PLACE=1, the signer writes each file at its own place, without a new file and a
 * rename. A half of a signature is then found, which shows what the test is for.
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../include/shrincs.h"
#include "support/test_framework.h"

/* The step before which this process dies, 0 for none, and the steps it has gone through. */
static size_t fatal_step = 0;
static size_t steps_done = 0;

static int is_fatal_step(void) {
    steps_done++;
    return steps_done == fatal_step;
}

static void one_more_step(void) {
    if (is_fatal_step()) {
        kill(getpid(), SIGKILL);
    }
}

static ssize_t write_or_half(int file, const void *bytes, size_t length) {
    if (is_fatal_step()) {
        ssize_t half = write(file, bytes, length / 2u);
        (void)half;
        kill(getpid(), SIGKILL);
    }
    return write(file, bytes, length);
}

#ifdef SHRINCS_TEST_WRITES_IN_PLACE
#define PLACE_CAPACITY 1024u

/* The file that will be whole takes the place of the unfinished one: the same path, without ".unfinished". */
static void find_place(char place[PLACE_CAPACITY], const char *path) {
    snprintf(place, PLACE_CAPACITY, "%s", path);
    char *ending = strstr(place, ".unfinished");
    if (ending != NULL) {
        *ending = '\0';
    }
}

static int open_in_place(const char *path, int flags, ...) {
    char place[PLACE_CAPACITY];
    find_place(place, path);
    return open(place, flags, S_IRUSR | S_IWUSR);
}

/* A signature that has just been opened there is empty: it passes for one that is not there yet. */
static int lstat_in_place(const char *path, struct stat *entry) {
    char place[PLACE_CAPACITY];
    find_place(place, path);
    int answer = lstat(place, entry);
    int is_asked_for_by_its_name = strcmp(place, path) == 0 && strstr(path, ".signature") != NULL;
    if (answer == 0 && is_asked_for_by_its_name && entry->st_size == 0) {
        errno = ENOENT;
        return -1;
    }
    return answer;
}
#define LSTAT lstat_in_place
#define OPEN open_in_place
#define RENAME(old_path, new_path) ((void)(old_path), (void)(new_path), 0)
#else
#define LSTAT lstat
#define OPEN open
#define RENAME rename
#endif

/* Inside its own definition a macro is not replaced again: these are the functions of the system. */
#define mkdir(path, mode) (one_more_step(), mkdir((path), (mode)))
#define flock(file, operation) (one_more_step(), flock((file), (operation)))
#define open(...) (one_more_step(), OPEN(__VA_ARGS__))
#define lstat(path, entry) LSTAT((path), (entry))
#define ftruncate(file, length) (one_more_step(), ftruncate((file), (length)))
#define write(file, bytes, length) write_or_half((file), (bytes), (length))
#define fsync(file) (one_more_step(), fsync(file))
#define fcntl(...) (one_more_step(), fcntl(__VA_ARGS__))
#define close(file) (one_more_step(), close(file))
#define rename(old_path, new_path) (one_more_step(), RENAME((old_path), (new_path)))
int sign_file_main(int argument_count, char **arguments);
#define main sign_file_main
#include "../examples/sign_file.c"
#undef main
#undef mkdir
#undef flock
#undef open
#undef lstat
#undef ftruncate
#undef write
#undef fsync
#undef fcntl
#undef close
#undef rename

/* More steps than a run has: reaching it means that the runs never end. */
#define MOST_STEPS 200u
#define MESSAGE "the bytes of the file\n"
#define MESSAGE_LENGTH (sizeof(MESSAGE) - 1u)

/* The places of a test, in a folder of its own. */
typedef struct test_places {
    char root[PATH_CAPACITY];
    char key[PATH_CAPACITY];
    char file[PATH_CAPACITY];
    char signature[PATH_CAPACITY];
    key_files files;
} test_places;

static int make_places(test_context *context, test_places *places) {
    const char *temporary_folder = getenv("TMPDIR");
    snprintf(places->root, PATH_CAPACITY, "%s/shrincs-file-XXXXXX",
             temporary_folder != NULL ? temporary_folder : "/tmp");
    CHECK(context, mkdtemp(places->root) != NULL);
    CHECK(context, join_path(places->key, places->root, "key"));
    CHECK(context, join_path(places->file, places->root, "file"));
    CHECK(context, join_path(places->signature, places->root, "file.signature"));
    int is_made = fill_key_files(&places->files, places->key) &&
                  store_file(places->file, (const unsigned char *)MESSAGE, MESSAGE_LENGTH, PUBLIC_MODE);
    CHECK(context, is_made);
    return is_made;
}

static void remove_with_unfinished(const char *path) {
    char unfinished_path[PATH_CAPACITY + 16u];
    snprintf(unfinished_path, sizeof(unfinished_path), "%s.unfinished", path);
    unlink(unfinished_path);
    unlink(path);
}

static void remove_places(const test_places *places) {
    remove_with_unfinished(places->files.secret_key);
    remove_with_unfinished(places->files.public_key);
    remove_with_unfinished(places->files.state);
    remove_with_unfinished(places->signature);
    unlink(places->files.lock);
    unlink(places->file);
    rmdir(places->key);
    rmdir(places->root);
}

/* The child: it says nothing, and dies at its step. */
static void run_and_exit(char **arguments, int argument_count, size_t step) {
    if (freopen("/dev/null", "w", stdout) == NULL || freopen("/dev/null", "w", stderr) == NULL) {
        _exit(EXIT_FAILURE);
    }
    steps_done = 0;
    fatal_step = step;
    _exit(sign_file_main(argument_count, arguments));
}

/* How a run of the program ended. */
typedef enum run_end {
    RUN_DONE,
    RUN_REFUSED,
    RUN_KILLED
} run_end;

/* Runs the program with these words; it dies at the step given, or never when it is 0. */
static run_end run_program(test_context *context, char **arguments, int argument_count, size_t step) {
    /* The child would print again what this process has not printed yet. */
    fflush(stdout);
    pid_t child = fork();
    CHECK(context, child >= 0);
    if (child == 0) {
        run_and_exit(arguments, argument_count, step);
    }
    int status = 0;
    CHECK_INTEGER(context, waitpid(child, &status, 0), child);
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) {
        return RUN_KILLED;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS ? RUN_DONE : RUN_REFUSED;
}

static run_end run_new_key(test_context *context, test_places *places, size_t step) {
    char program_name[] = "sign_file";
    char command[] = "new-key";
    char *arguments[] = {program_name, command, places->key, NULL};
    return run_program(context, arguments, 3, step);
}

static run_end run_sign(test_context *context, test_places *places, size_t step) {
    char program_name[] = "sign_file";
    char command[] = "sign-short";
    char *arguments[] = {program_name, command, places->key, places->file, NULL};
    return run_program(context, arguments, 4, step);
}

/* What is at the place of the signature. */
typedef enum signature_found {
    SIGNATURE_ABSENT,
    SIGNATURE_GOOD,
    SIGNATURE_BAD
} signature_found;

/* Looks at the signature with the public key of the folder. `length` receives its length, 0 when it is absent. */
static signature_found look_at_signature(const test_places *places, size_t *length) {
    *length = 0;
    if (is_absent(places->signature)) {
        return SIGNATURE_ABSENT;
    }
    whole_file signature = read_whole_file(places->signature);
    whole_file public_key = read_whole_file(places->files.public_key);
    shrincs_status status = shrincs_verify(shrincs_engine_fastest(), (const unsigned char *)MESSAGE, MESSAGE_LENGTH,
                                           signature.bytes, signature.length, file_context, sizeof(file_context),
                                           public_key.bytes, public_key.length, NULL, NULL);
    *length = signature.length;
    free(signature.bytes);
    free(public_key.bytes);
    return status == SHRINCS_OK ? SIGNATURE_GOOD : SIGNATURE_BAD;
}

#ifdef SHRINCS_TEST_WRITES_IN_PLACE

static void test_breaking_a_signer_that_writes_in_place_leaves_a_half_of_a_signature(test_context *context) {
    test_places places;
    if (!make_places(context, &places)) {
        return;
    }
    CHECK_INTEGER(context, run_new_key(context, &places, 0), RUN_DONE);
    /* The state would be the first file cut in two, and each later run would then have fewer steps. So it is lost,
     * and a first run says so for all the others. */
    unlink(places.files.state);
    CHECK_INTEGER(context, run_sign(context, &places, 0), RUN_DONE);
    unlink(places.signature);
    size_t halves = 0;
    size_t step = 1;
    for (; step < MOST_STEPS && run_sign(context, &places, step) == RUN_KILLED; step++) {
        size_t length = 0;
        if (look_at_signature(&places, &length) == SIGNATURE_BAD) {
            halves++;
        }
        unlink(places.signature);
    }
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK(context, halves > 0);
    remove_places(&places);
}

#else

static void test_passing_a_signer_killed_at_any_step_leaves_a_whole_signature_or_none(test_context *context) {
    test_places places;
    if (!make_places(context, &places)) {
        return;
    }
    CHECK_INTEGER(context, run_new_key(context, &places, 0), RUN_DONE);
    size_t step = 1;
    size_t absent_signatures = 0;
    for (; step < MOST_STEPS && run_sign(context, &places, step) == RUN_KILLED; step++) {
        size_t length = 0;
        signature_found found = look_at_signature(&places, &length);
        CHECK(context, found != SIGNATURE_BAD);
        absent_signatures += found == SIGNATURE_ABSENT ? 1u : 0u;
        unlink(places.signature);
    }
    printf("  %zu steps to sign, a signer killed at each one, %zu left no signature\n", step - 1u, absent_signatures);
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK(context, absent_signatures > 0 && absent_signatures < step - 1u);
    remove_places(&places);
}

/* In a tree of this shape, each leaf gives a longer signature than the one before: a length seen again would be a
 * leaf used again. */
static void test_derived_no_leaf_signs_twice_whatever_the_step_of_the_kill(test_context *context) {
    test_places places;
    if (!make_places(context, &places)) {
        return;
    }
    CHECK_INTEGER(context, run_new_key(context, &places, 0), RUN_DONE);
    size_t longest = 0;
    size_t step = 1;
    for (; step < MOST_STEPS && run_sign(context, &places, step) == RUN_KILLED; step++) {
        size_t killed_length = 0;
        look_at_signature(&places, &killed_length);
        unlink(places.signature);
        CHECK(context, killed_length == 0 || killed_length > longest);
        longest = killed_length > longest ? killed_length : longest;
        CHECK_INTEGER(context, run_sign(context, &places, 0), RUN_DONE);
        size_t next_length = 0;
        CHECK_INTEGER(context, look_at_signature(&places, &next_length), SIGNATURE_GOOD);
        unlink(places.signature);
        CHECK(context, next_length > longest);
        longest = next_length;
    }
    CHECK(context, step > 1u && step < MOST_STEPS);
    remove_places(&places);
}

/* A key that was not finished never signs, and one that was signs what its public key checks. */
static void test_inverse_a_key_killed_while_it_is_made_is_whole_or_refuses_to_sign(test_context *context) {
    size_t refusals = 0;
    size_t step = 1;
    for (; step < MOST_STEPS; step++) {
        test_places places;
        if (!make_places(context, &places)) {
            return;
        }
        run_end end = run_new_key(context, &places, step);
        run_end signed_end = run_sign(context, &places, 0);
        size_t length = 0;
        signature_found found = look_at_signature(&places, &length);
        remove_places(&places);
        CHECK_INTEGER(context, found, signed_end == RUN_DONE ? SIGNATURE_GOOD : SIGNATURE_ABSENT);
        if (end != RUN_KILLED) {
            CHECK_INTEGER(context, signed_end, RUN_DONE);
            break;
        }
        refusals += signed_end == RUN_REFUSED ? 1u : 0u;
    }
    printf("  %zu steps to make a key, killed at each one, %zu left no key\n", step - 1u, refusals);
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK(context, refusals > 0 && refusals < step - 1u);
}

/* A signer that is killed while it writes leaves an unfinished file. The next one that signs in this folder removes
 * it, whatever the file that it signs. */
static void test_passing_what_a_killed_signer_left_is_removed_by_the_next_one(test_context *context) {
    test_places places;
    if (!make_places(context, &places)) {
        return;
    }
    CHECK_INTEGER(context, run_new_key(context, &places, 0), RUN_DONE);
    test_places next = places;
    CHECK(context, join_path(next.file, places.root, "next"));
    CHECK(context, join_path(next.signature, places.root, "next.signature"));
    CHECK(context, store_file(next.file, (const unsigned char *)MESSAGE, MESSAGE_LENGTH, PUBLIC_MODE));
    char unfinished[PATH_CAPACITY];
    CHECK(context, join_path(unfinished, places.root, "file.signature.unfinished"));
    size_t left_behind = 0;
    size_t step = 1;
    for (; step < MOST_STEPS && run_sign(context, &places, step) == RUN_KILLED; step++) {
        left_behind += is_there(unfinished) ? 1u : 0u;
        CHECK_INTEGER(context, run_sign(context, &next, 0), RUN_DONE);
        CHECK(context, is_absent(unfinished));
        unlink(places.signature);
        unlink(next.signature);
    }
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK(context, left_behind > 0);
    unlink(next.file);
    remove_places(&places);
}

/* The file that another program is writing at this moment is not one that was left behind, nor is a file that only
 * has the same ending. */
static void test_neutral_a_file_that_is_being_written_is_not_removed(test_context *context) {
    test_places places;
    if (!make_places(context, &places)) {
        return;
    }
    char written[PATH_CAPACITY];
    char of_someone_else[PATH_CAPACITY];
    CHECK(context, join_path(written, places.root, "file.signature.unfinished"));
    CHECK(context, join_path(of_someone_else, places.root, "download.unfinished"));
    int writer = open_unfinished(written, PUBLIC_MODE);
    CHECK(context, writer >= 0);
    close(open_unfinished(of_someone_else, PUBLIC_MODE));
    remove_unfinished(places.root, SIGNATURE_ENDING);
    CHECK(context, is_there(written));
    close(writer);
    remove_unfinished(places.root, SIGNATURE_ENDING);
    CHECK(context, is_absent(written));
    CHECK(context, is_there(of_someone_else));
    unlink(of_someone_else);
    remove_places(&places);
}

/* The signature that is there is never touched, by a signer that is killed or by one that goes to its end. */
static void test_neutral_the_signature_that_is_there_stays_whatever_the_step_of_the_kill(test_context *context) {
    test_places places;
    if (!make_places(context, &places)) {
        return;
    }
    CHECK_INTEGER(context, run_new_key(context, &places, 0), RUN_DONE);
    CHECK_INTEGER(context, run_sign(context, &places, 0), RUN_DONE);
    size_t step = 1;
    for (; step < MOST_STEPS && run_sign(context, &places, step) == RUN_KILLED; step++) {
        size_t length = 0;
        CHECK_INTEGER(context, look_at_signature(&places, &length), SIGNATURE_GOOD);
    }
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK_INTEGER(context, run_sign(context, &places, 0), RUN_REFUSED);
    remove_places(&places);
}

#endif

int main(void) {
    static const test_case cases[] = {
#ifdef SHRINCS_TEST_WRITES_IN_PLACE
        TEST_CASE(test_breaking_a_signer_that_writes_in_place_leaves_a_half_of_a_signature),
#else
        TEST_CASE(test_passing_a_signer_killed_at_any_step_leaves_a_whole_signature_or_none),
        TEST_CASE(test_passing_what_a_killed_signer_left_is_removed_by_the_next_one),
        TEST_CASE(test_neutral_a_file_that_is_being_written_is_not_removed),
        TEST_CASE(test_neutral_the_signature_that_is_there_stays_whatever_the_step_of_the_kill),
        TEST_CASE(test_inverse_a_key_killed_while_it_is_made_is_whole_or_refuses_to_sign),
        TEST_CASE(test_derived_no_leaf_signs_twice_whatever_the_step_of_the_kill),
#endif
    };
    return test_run_suite("file signer killed", cases, TEST_CASE_COUNT(cases), NULL);
}
