/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The signer of examples/stateful_signer.c, killed at each of its steps and started again: no leaf comes out
 * twice, and a kill costs one leaf at most.
 *
 * The file is included as it is, but its main. Each call by which it touches the disk, and each call to the
 * library that signs or verifies, is a step. A child process runs the signer and dies of SIGKILL just before
 * its first step, then another one before its second step, and so on, until a run has fewer steps than that.
 *
 * It shows what a program that dies leaves behind. A power cut can also lose what was written and not
 * flushed: test_signer_steps.c looks at the order of the calls for that.
 *
 * Built with SHRINCS_TEST_LOST_RECORD=1, a record that is there already is never replaced, as if the disk had
 * lost the new one. The same leaf then comes out again, which shows what the test is for.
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

static void one_more_step(void) {
    steps_done++;
    if (steps_done == fatal_step) {
        kill(getpid(), SIGKILL);
    }
}

#ifdef SHRINCS_TEST_LOST_RECORD
static int rename_unless_there(const char *old_path, const char *new_path) {
    return access(new_path, F_OK) == 0 ? 0 : rename(old_path, new_path);
}
#define RENAME rename_unless_there
#else
#define RENAME rename
#endif

/* Inside its own definition a macro is not replaced again: these are the functions of the system. */
#define flock(file, operation) (one_more_step(), flock((file), (operation)))
#define open(...) (one_more_step(), open(__VA_ARGS__))
#define ftruncate(file, length) (one_more_step(), ftruncate((file), (length)))
#define write(file, bytes, length) (one_more_step(), write((file), (bytes), (length)))
#define fsync(file) (one_more_step(), fsync(file))
#define fcntl(...) (one_more_step(), fcntl(__VA_ARGS__))
#define close(file) (one_more_step(), close(file))
#define rename(old_path, new_path) (one_more_step(), RENAME((old_path), (new_path)))
#define shrincs_sign_stateful(...) (one_more_step(), shrincs_sign_stateful(__VA_ARGS__))
#define shrincs_verify(...) (one_more_step(), shrincs_verify(__VA_ARGS__))
int stateful_signer_main(int argument_count, char **arguments);
#define main stateful_signer_main
#include "../examples/stateful_signer.c"
#undef main
#undef flock
#undef open
#undef ftruncate
#undef write
#undef fsync
#undef fcntl
#undef close
#undef rename
#undef shrincs_sign_stateful
#undef shrincs_verify

/* More steps than a run has: reaching it means that the runs never end. */
#define MOST_STEPS 200u
/* A key signs 256 times, and a run takes one leaf at most. */
#define MOST_LEAVES 256u
#define NO_LEAF (-1)
/* The first line of what the signer prints. */
#define FIRST_LINE_BYTES 64u

/* How a run of the signer ended, and the leaf it printed. */
typedef struct signer_run {
    int is_killed;
    int is_success;
    long long leaf;
} signer_run;

/* A folder of its own for each signer. */
static int make_folder(test_context *context, char folder[PATH_CAPACITY]) {
    const char *temporary_folder = getenv("TMPDIR");
    snprintf(folder, PATH_CAPACITY, "%s/shrincs-killed-XXXXXX", temporary_folder != NULL ? temporary_folder : "/tmp");
    int is_made = mkdtemp(folder) != NULL;
    CHECK(context, is_made);
    return is_made;
}

static void remove_folder(const char *folder) {
    signer_paths paths;
    if (!fill_paths(&paths, folder)) {
        return;
    }
    unlink(paths.lock);
    unlink(paths.key);
    unlink(paths.state);
    unlink(paths.temporary);
    rmdir(paths.folder);
}

/* The child: its standard output goes to the pipe byte by byte, so that nothing printed is lost with it. */
static void sign_and_exit(char *folder, size_t step, int output) {
    char program_name[] = "stateful_signer";
    char message[] = "the same message each time";
    char *arguments[] = {program_name, folder, message, NULL};
    if (dup2(output, STDOUT_FILENO) < 0 || setvbuf(stdout, NULL, _IONBF, 0) != 0) {
        _exit(EXIT_FAILURE);
    }
    /* A signer that refuses says why: here it is expected. */
    if (freopen("/dev/null", "w", stderr) == NULL) {
        _exit(EXIT_FAILURE);
    }
    steps_done = 0;
    fatal_step = step;
    _exit(stateful_signer_main(3, arguments));
}

/* Reads the first line and lets the rest go by, so that the child never waits for a full pipe. */
static void read_first_line(int input, char line[FIRST_LINE_BYTES]) {
    char byte = 0;
    size_t length = 0;
    int is_first_line = 1;
    while (read(input, &byte, 1u) == 1) {
        is_first_line = is_first_line && byte != '\n';
        if (is_first_line && length < FIRST_LINE_BYTES - 1u) {
            line[length] = byte;
            length++;
        }
    }
    line[length] = '\0';
}

/* Runs the signer once in the folder; it dies before the step given, or never when it is 0. */
static signer_run run_signer(test_context *context, char *folder, size_t step) {
    signer_run run = {0, 0, NO_LEAF};
    int ends[2];
    CHECK_INTEGER(context, pipe(ends), 0);
    /* The child would print again what this process has not printed yet. */
    fflush(stdout);
    pid_t child = fork();
    CHECK(context, child >= 0);
    if (child == 0) {
        close(ends[0]);
        sign_and_exit(folder, step, ends[1]);
    }
    close(ends[1]);
    char line[FIRST_LINE_BYTES];
    read_first_line(ends[0], line);
    close(ends[0]);
    int status = 0;
    CHECK_INTEGER(context, waitpid(child, &status, 0), child);
    run.is_killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    run.is_success = WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
    if (sscanf(line, "leaf %lld,", &run.leaf) != 1) {
        run.leaf = NO_LEAF;
    }
    return run;
}

#ifdef SHRINCS_TEST_LOST_RECORD

static void test_breaking_a_record_the_disk_has_lost_gives_a_leaf_twice(test_context *context) {
    char folder[PATH_CAPACITY];
    if (!make_folder(context, folder)) {
        return;
    }
    signer_run first = run_signer(context, folder, 0);
    signer_run second = run_signer(context, folder, 0);
    CHECK(context, first.is_success && second.is_success);
    CHECK_INTEGER(context, first.leaf, 0);
    CHECK_INTEGER(context, second.leaf, 0);
    remove_folder(folder);
}

#else

static void test_passing_a_signer_killed_at_each_step_signs_when_it_is_started_again(test_context *context) {
    char folder[PATH_CAPACITY];
    if (!make_folder(context, folder)) {
        return;
    }
    signer_run previous = run_signer(context, folder, 0);
    CHECK_INTEGER(context, previous.leaf, 0);
    size_t step = 1;
    for (; step < MOST_STEPS; step++) {
        signer_run killed = run_signer(context, folder, step);
        if (!killed.is_killed) {
            break;
        }
        CHECK_INTEGER(context, killed.leaf, NO_LEAF);
        signer_run next = run_signer(context, folder, 0);
        CHECK(context, next.is_success);
        /* The leaf after the last one, or the one after it when the killed signer had stored the record. */
        CHECK(context, next.leaf == previous.leaf + 1 || next.leaf == previous.leaf + 2);
        previous = next;
    }
    printf("  %zu steps of a run, a signer killed before each one\n", step - 1u);
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK(context, previous.leaf < (long long)MOST_LEAVES);
    remove_folder(folder);
}

/* The first run makes the key. Killed between the record and the key, it leaves a signer that refuses. */
static void test_derived_a_signer_killed_while_it_makes_its_key_gives_no_leaf_twice(test_context *context) {
    size_t refusals = 0;
    size_t step = 1;
    for (; step < MOST_STEPS; step++) {
        char folder[PATH_CAPACITY];
        if (!make_folder(context, folder)) {
            return;
        }
        signer_run killed = run_signer(context, folder, step);
        signer_run next = run_signer(context, folder, 0);
        signer_run last = run_signer(context, folder, 0);
        remove_folder(folder);
        if (!killed.is_killed) {
            break;
        }
        CHECK_INTEGER(context, killed.leaf, NO_LEAF);
        if (next.is_success) {
            CHECK(context, next.leaf == 0 || next.leaf == 1);
            CHECK_INTEGER(context, last.leaf, next.leaf + 1);
        } else {
            refusals++;
            CHECK_INTEGER(context, next.leaf, NO_LEAF);
            CHECK_INTEGER(context, last.leaf, NO_LEAF);
        }
    }
    printf("  %zu steps of a first run, a signer killed before each one, %zu refuse to sign after it\n", step - 1u,
           refusals);
    CHECK(context, step > 1u && step < MOST_STEPS);
    CHECK(context, refusals > 0 && refusals < step - 1u);
}

static void test_neutral_a_signer_that_nobody_kills_loses_no_leaf(test_context *context) {
    char folder[PATH_CAPACITY];
    if (!make_folder(context, folder)) {
        return;
    }
    for (long long leaf = 0; leaf < 4; leaf++) {
        signer_run run = run_signer(context, folder, 0);
        CHECK(context, run.is_success && !run.is_killed);
        CHECK_INTEGER(context, run.leaf, leaf);
    }
    remove_folder(folder);
}

#endif

int main(void) {
    static const test_case cases[] = {
#ifdef SHRINCS_TEST_LOST_RECORD
        TEST_CASE(test_breaking_a_record_the_disk_has_lost_gives_a_leaf_twice),
#else
        TEST_CASE(test_passing_a_signer_killed_at_each_step_signs_when_it_is_started_again),
        TEST_CASE(test_derived_a_signer_killed_while_it_makes_its_key_gives_no_leaf_twice),
        TEST_CASE(test_neutral_a_signer_that_nobody_kills_loses_no_leaf),
#endif
    };
    return test_run_suite("signer killed", cases, TEST_CASE_COUNT(cases), NULL);
}
