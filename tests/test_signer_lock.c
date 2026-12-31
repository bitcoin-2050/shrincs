/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Several signers at once on the state of examples/stateful_signer.c, threads of one program or programs:
 * no leaf comes out twice. The file is included as it is, but its main.
 *
 * Built with SHRINCS_TEST_PROCESS_LOCK=1, the example takes a lock of fcntl instead, which belongs to the
 * whole program. Two of its threads then get the same leaf, which shows what the test is for.
 */
int stateful_signer_main(int argument_count, char **arguments);
#define main stateful_signer_main
#ifdef SHRINCS_TEST_PROCESS_LOCK
#define flock lock_of_the_whole_program
#endif
#include "../examples/stateful_signer.c"
#undef main

#include <pthread.h>
#include <sys/wait.h>
#include <time.h>

#include "support/test_framework.h"

#define SIGNER_COUNT 8u
#define LEAVES_PER_SIGNER 3u
#define LEAF_COUNT (SIGNER_COUNT * LEAVES_PER_SIGNER)
/* How long a slow signer keeps the lock: any other one has the time to run into it. */
#define SLOW_SIGNER_NANOSECONDS 200000000L

#ifdef SHRINCS_TEST_PROCESS_LOCK
int lock_of_the_whole_program(int file, int operation) {
    struct flock whole_file;
    memset(&whole_file, 0, sizeof(whole_file));
    whole_file.l_type = operation == LOCK_EX ? F_WRLCK : F_UNLCK;
    whole_file.l_whence = SEEK_SET;
    return fcntl(file, F_SETLKW, &whole_file);
}
#endif

/* What one signer got. */
typedef struct signer_leaves {
    const signer_paths *paths;
    pthread_mutex_t *start;
    size_t wanted;
    uint64_t counters[LEAVES_PER_SIGNER];
    size_t count;
} signer_leaves;

/* Takes leaves one after the other, and stops at the first refusal. */
static void take_leaves(signer_leaves *leaves) {
    while (leaves->count < leaves->wanted) {
        unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
        shrincs_reservation reservation;
        int is_reserved = reserve_next_leaf(leaves->paths, shrincs_engine_fastest(), secret_key, &reservation);
        shrincs_wipe(secret_key, sizeof(secret_key));
        if (!is_reserved) {
            return;
        }
        leaves->counters[leaves->count] = reservation.counter;
        leaves->count++;
    }
}

static void *thread_of_signer(void *argument) {
    signer_leaves *leaves = argument;
    /* The test holds this mutex until every thread is there. */
    pthread_mutex_lock(leaves->start);
    pthread_mutex_unlock(leaves->start);
    take_leaves(leaves);
    return NULL;
}

/* An empty folder and the key of a signer in it, whose first leaf is used. */
static int prepare_signer(test_context *context, signer_paths *paths, char folder[PATH_CAPACITY]) {
    const char *temporary_folder = getenv("TMPDIR");
    snprintf(folder, PATH_CAPACITY, "%s/shrincs-lock-XXXXXX", temporary_folder != NULL ? temporary_folder : "/tmp");
    CHECK(context, mkdtemp(folder) != NULL);
    CHECK(context, fill_paths(paths, folder));
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    shrincs_reservation first;
    int is_reserved = reserve_next_leaf(paths, shrincs_engine_fastest(), secret_key, &first);
    CHECK(context, is_reserved);
    CHECK_INTEGER(context, is_reserved ? first.counter : 1u, 0);
    return is_reserved;
}

static void remove_signer(const signer_paths *paths) {
    unlink(paths->lock);
    unlink(paths->key);
    unlink(paths->state);
    unlink(paths->temporary);
    rmdir(paths->folder);
}

/* How many of the counters were already given to another signer. */
static size_t repeated_leaves(const uint64_t *counters, size_t count) {
    size_t repeated = 0;
    for (size_t i = 0; i < count; i++) {
        for (size_t earlier = 0; earlier < i; earlier++) {
            if (counters[i] == counters[earlier]) {
                repeated++;
                break;
            }
        }
    }
    return repeated;
}

/* The leaves that threads started at the same moment took: their number, and how many came out twice. */
static size_t leaves_of_threads(test_context *context, size_t *repeated) {
    signer_paths paths;
    char folder[PATH_CAPACITY];
    uint64_t counters[LEAF_COUNT];
    size_t count = 0;
    *repeated = 0;
    if (!prepare_signer(context, &paths, folder)) {
        return 0;
    }
    pthread_mutex_t start = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&start);
    pthread_t threads[SIGNER_COUNT];
    signer_leaves leaves[SIGNER_COUNT];
    for (size_t i = 0; i < SIGNER_COUNT; i++) {
        memset(&leaves[i], 0, sizeof(leaves[i]));
        leaves[i].paths = &paths;
        leaves[i].start = &start;
        leaves[i].wanted = LEAVES_PER_SIGNER;
        CHECK_INTEGER(context, pthread_create(&threads[i], NULL, thread_of_signer, &leaves[i]), 0);
    }
    pthread_mutex_unlock(&start);
    for (size_t i = 0; i < SIGNER_COUNT; i++) {
        CHECK_INTEGER(context, pthread_join(threads[i], NULL), 0);
        memcpy(&counters[count], leaves[i].counters, leaves[i].count * sizeof(counters[0]));
        count += leaves[i].count;
    }
    remove_signer(&paths);
    *repeated = repeated_leaves(counters, count);
    return count;
}

/*
 * Two signers in one program. The slow one takes the lock and reads the record; the other one, in its own
 * thread, comes meanwhile for a leaf; then the slow one reserves from what it read and stores the record.
 */
static void take_leaves_in_two_threads(test_context *context, uint64_t *slow_counter, uint64_t *other_counter) {
    signer_paths paths;
    char folder[PATH_CAPACITY];
    if (!prepare_signer(context, &paths, folder)) {
        return;
    }
    int lock = take_lock(&paths);
    CHECK(context, lock >= 0);
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    CHECK(context, read_exactly(paths.key, secret_key, sizeof(secret_key)));
    CHECK(context, read_exactly(paths.state, record, sizeof(record)));
    pthread_mutex_t start = PTHREAD_MUTEX_INITIALIZER;
    signer_leaves other = {&paths, &start, 1u, {0}, 0};
    pthread_t thread;
    CHECK_INTEGER(context, pthread_create(&thread, NULL, thread_of_signer, &other), 0);
#ifdef SHRINCS_TEST_PROCESS_LOCK
    /* Nothing stops the other thread: it takes its leaf and ends. */
    CHECK_INTEGER(context, pthread_join(thread, NULL), 0);
#else
    const struct timespec slowness = {0, SLOW_SIGNER_NANOSECONDS};
    nanosleep(&slowness, NULL);
#endif
    shrincs_reservation reservation;
    CHECK_INTEGER(context, shrincs_state_reserve(record, secret_key, sizeof(secret_key), &reservation, NULL),
                  SHRINCS_OK);
    CHECK(context, store_durably(&paths, paths.state, record, sizeof(record)));
    close(lock);
#ifndef SHRINCS_TEST_PROCESS_LOCK
    CHECK_INTEGER(context, pthread_join(thread, NULL), 0);
#endif
    CHECK_INTEGER(context, other.count, 1);
    *slow_counter = reservation.counter;
    *other_counter = other.counters[0];
    shrincs_wipe(secret_key, sizeof(secret_key));
    remove_signer(&paths);
}

#ifdef SHRINCS_TEST_PROCESS_LOCK

/* The same leaf twice: with it, anyone can forge. */
static void test_breaking_a_lock_of_the_whole_program_gives_two_threads_one_leaf(test_context *context) {
    uint64_t slow_counter = 0;
    uint64_t other_counter = 0;
    take_leaves_in_two_threads(context, &slow_counter, &other_counter);
    CHECK_INTEGER(context, slow_counter, 1);
    CHECK_INTEGER(context, other_counter, 1);
}

#else

static void test_passing_a_thread_waits_for_the_one_that_holds_the_lock(test_context *context) {
    uint64_t slow_counter = 0;
    uint64_t other_counter = 0;
    take_leaves_in_two_threads(context, &slow_counter, &other_counter);
    CHECK_INTEGER(context, slow_counter, 1);
    CHECK_INTEGER(context, other_counter, 2);
}

static void test_passing_threads_of_one_program_never_take_the_same_leaf(test_context *context) {
    size_t repeated = 0;
    CHECK_INTEGER(context, leaves_of_threads(context, &repeated), LEAF_COUNT);
    CHECK_INTEGER(context, repeated, 0);
}

/* The same with programs: each child writes its counters into a pipe, in one piece. */
static void test_passing_programs_started_together_never_take_the_same_leaf(test_context *context) {
    signer_paths paths;
    char folder[PATH_CAPACITY];
    int ends[2];
    CHECK_INTEGER(context, pipe(ends), 0);
    if (!prepare_signer(context, &paths, folder)) {
        return;
    }
    for (size_t i = 0; i < SIGNER_COUNT; i++) {
        pid_t child = fork();
        CHECK(context, child >= 0);
        if (child == 0) {
            signer_leaves leaves;
            memset(&leaves, 0, sizeof(leaves));
            leaves.paths = &paths;
            leaves.wanted = LEAVES_PER_SIGNER;
            take_leaves(&leaves);
            size_t length = leaves.count * sizeof(leaves.counters[0]);
            _exit(write(ends[1], leaves.counters, length) == (ssize_t)length ? EXIT_SUCCESS : EXIT_FAILURE);
        }
    }
    close(ends[1]);
    for (size_t i = 0; i < SIGNER_COUNT; i++) {
        int status = 0;
        CHECK(context, wait(&status) > 0);
        CHECK(context, WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
    }
    uint64_t counters[LEAF_COUNT];
    size_t count = 0;
    while (count < LEAF_COUNT && read(ends[0], &counters[count], sizeof(counters[0])) == (ssize_t)sizeof(counters[0])) {
        count++;
    }
    close(ends[0]);
    remove_signer(&paths);
    CHECK_INTEGER(context, count, LEAF_COUNT);
    CHECK_INTEGER(context, repeated_leaves(counters, count), 0);
}

#endif

int main(void) {
    static const test_case cases[] = {
#ifdef SHRINCS_TEST_PROCESS_LOCK
        TEST_CASE(test_breaking_a_lock_of_the_whole_program_gives_two_threads_one_leaf),
#else
        TEST_CASE(test_passing_a_thread_waits_for_the_one_that_holds_the_lock),
        TEST_CASE(test_passing_threads_of_one_program_never_take_the_same_leaf),
        TEST_CASE(test_passing_programs_started_together_never_take_the_same_leaf),
#endif
    };
    return test_run_suite("signer lock", cases, TEST_CASE_COUNT(cases), NULL);
}
