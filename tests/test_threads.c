/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The library on several threads, through its header only.
 *
 * The first part is for your program, to copy: a function for the field `run_jobs` of shrincs_help, with POSIX
 * threads. The second part tests it: the same keys, trees and signatures as on one thread, with any number of them,
 * and from two callers at once. A sanitizer of threads sees here any byte that two jobs would share.
 * Usage: test_threads [part of the names of the tests to run]
 */

/* ---- To copy: jobs on POSIX threads. ----------------------------------------------------------------------------
 *
 *     size_t thread_count = 4;
 *     shrincs_help help = {.run_jobs = run_on_threads, .run_context = &thread_count};
 *     shrincs_sign_stateless_with_help(engine, message, message_length, NULL, 0, secret_key, SHRINCS_SECRET_KEY_BYTES,
 *                                      NULL, &help, signature, sizeof(signature), &signature_length, NULL);
 *
 * Give as many threads as the processor has fast cores. The threads live as long as the call: a program that signs
 * all day would keep a pool of them, and wait in run_on_threads until its jobs are done. */
/* PTHREAD_STACK_MIN is hidden in strict C99. */
#define _POSIX_C_SOURCE 200809L
#include <limits.h>
#ifdef _WIN32
#include "support/windows_threads.h"
#else
#include <pthread.h>
#endif
#include <stddef.h>

#define MOST_THREADS 64u

/* The jobs of one call. Each thread takes the next one until none is left: some are longer than others. */
typedef struct job_queue {
    pthread_mutex_t lock;
    size_t next;
    size_t count;
    void (*job)(void *job_context, size_t number);
    void *job_context;
} job_queue;

/* The number of a job that no other thread has taken; `count` or more when none is left. */
static size_t take_job(job_queue *queue) {
    pthread_mutex_lock(&queue->lock);
    size_t number = queue->next;
    if (queue->next < queue->count) {
        queue->next++;
    }
    pthread_mutex_unlock(&queue->lock);
    return number;
}

/* What each thread does. */
static void *run_jobs_of_queue(void *argument) {
    job_queue *queue = argument;
    for (size_t number = take_job(queue); number < queue->count; number = take_job(queue)) {
        queue->job(queue->job_context, number);
    }
    return NULL;
}

/* Runs every job on new threads, as many as `run_context`, a size_t, says, and returns once all have ended. When a
 * thread cannot be made, those that are there do its work; when none can, no job runs, and the library answers
 * SHRINCS_JOB_NOT_RUN. The stack that a system gives to a thread is larger than SHRINCS_STACK_BYTES. To choose it
 * yourself, see make_thread_with_stack() below. */
static void run_on_threads(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                           void *job_context) {
    size_t wanted_threads = *(const size_t *)run_context;
    job_queue queue = {.next = 0, .count = job_count, .job = job, .job_context = job_context};
    if (pthread_mutex_init(&queue.lock, NULL) != 0) {
        return;
    }
    pthread_t threads[MOST_THREADS];
    size_t made_threads = 0;
    while (made_threads < wanted_threads && made_threads < MOST_THREADS &&
           pthread_create(&threads[made_threads], NULL, run_jobs_of_queue, &queue) == 0) {
        made_threads++;
    }
    for (size_t thread = 0; thread < made_threads; thread++) {
        pthread_join(threads[thread], NULL);
    }
    pthread_mutex_destroy(&queue.lock);
}

/* ---- The tests. ------------------------------------------------------------------------------------------------- */

#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "support/test_framework.h"

/* The most threads that the tests give. */
#define TESTED_THREADS 8u
/* The kept trees of the structure below. */
#define KEPT_BYTES 24560u

static const unsigned char tree_structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 255u};

/* A key, its trees, and one signature of each kind. */
typedef struct results {
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char trees[KEPT_BYTES];
    unsigned char stateful[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t stateful_length;
    unsigned char stateless[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t stateless_length;
    uint64_t compressions;
    shrincs_status statuses[5];
} results;

static void compute(results *all, const shrincs_help *help) {
    static const unsigned char seed[SHRINCS_SEED_BYTES] = {5, 4, 3, 2, 1};
    const shrincs_engine engine = shrincs_engine_fastest();
    memset(all, 0, sizeof(*all));
    all->statuses[0] = shrincs_generate_keys_with_help(engine, seed, tree_structure, help, all->secret_key,
                                                       all->public_key, &all->compressions, NULL);
    all->statuses[1] = shrincs_keep_trees(engine, all->secret_key, sizeof(all->secret_key), help, all->trees,
                                          sizeof(all->trees), NULL);
    /* The reservation of a record that has never served. */
    shrincs_reservation reservation;
    reservation.counter = 0;
    memcpy(reservation.public_key, all->public_key, sizeof(reservation.public_key));
    all->statuses[2] = shrincs_sign_stateful_with_help(engine, seed, sizeof(seed), NULL, 0, all->secret_key,
                                                       sizeof(all->secret_key), &reservation, help, all->stateful,
                                                       sizeof(all->stateful), &all->stateful_length, NULL);
    all->statuses[3] = shrincs_sign_stateless_with_help(engine, seed, sizeof(seed), NULL, 0, all->secret_key,
                                                        sizeof(all->secret_key), NULL, help, all->stateless,
                                                        sizeof(all->stateless), &all->stateless_length, NULL);
    all->statuses[4] = shrincs_verify(engine, seed, sizeof(seed), all->stateless, all->stateless_length, NULL, 0,
                                      all->public_key, sizeof(all->public_key), NULL, NULL);
}

static void test_neutral_the_number_of_threads_changes_no_byte(test_context *context) {
    static results expected, obtained;
    compute(&expected, NULL);
    for (size_t call = 0; call < 5u; call++) {
        CHECK_INTEGER(context, expected.statuses[call], SHRINCS_OK);
    }
    for (size_t thread_count = 1; thread_count <= TESTED_THREADS; thread_count++) {
        const shrincs_help help = {.run_jobs = run_on_threads, .run_context = &thread_count};
        compute(&obtained, &help);
        for (size_t call = 0; call < 5u; call++) {
            CHECK_INTEGER(context, obtained.statuses[call], SHRINCS_OK);
        }
        CHECK(context, memcmp(&obtained, &expected, sizeof(expected)) == 0);
    }
}

/* A runner that has no thread to give runs nothing, and the library says so. */
static void test_breaking_without_a_thread_no_signature_is_given(test_context *context) {
    static results expected, obtained;
    compute(&expected, NULL);
    size_t no_thread = 0;
    const shrincs_help help = {.run_jobs = run_on_threads, .run_context = &no_thread};
    size_t signature_length = 1u;
    CHECK_INTEGER(context,
                  shrincs_sign_stateless_with_help(shrincs_engine_fastest(), NULL, 0, NULL, 0, expected.secret_key,
                                                   sizeof(expected.secret_key), NULL, &help, obtained.stateless,
                                                   sizeof(obtained.stateless), &signature_length, NULL),
                  SHRINCS_JOB_NOT_RUN);
    CHECK_INTEGER(context, signature_length, 0);
}

/* Two threads that each call the library, with threads of their own. */
typedef struct caller {
    size_t thread_count;
    results all;
} caller;

static void *call_the_library(void *argument) {
    caller *self = argument;
    const shrincs_help help = {.run_jobs = run_on_threads, .run_context = &self->thread_count};
    compute(&self->all, &help);
    return argument;
}

static void test_passing_two_callers_at_once_do_not_disturb_each_other(test_context *context) {
    static caller callers[2];
    static results expected;
    compute(&expected, NULL);
    pthread_t threads[2];
    for (size_t i = 0; i < 2u; i++) {
        callers[i].thread_count = 2u;
        CHECK_INTEGER(context, pthread_create(&threads[i], NULL, call_the_library, &callers[i]), 0);
    }
    for (size_t i = 0; i < 2u; i++) {
        CHECK_INTEGER(context, pthread_join(threads[i], NULL), 0);
        CHECK(context, memcmp(&callers[i].all, &expected, sizeof(expected)) == 0);
    }
}

/* A thread with a stack of at least `stack_bytes`: a system refuses less than PTHREAD_STACK_MIN. */
static int make_thread_with_stack(pthread_t *thread, size_t stack_bytes, void *(*work)(void *argument),
                                  void *argument) {
    const size_t least_bytes = (size_t)PTHREAD_STACK_MIN;
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) {
        return 0;
    }
    int is_made = pthread_attr_setstacksize(&attributes, stack_bytes > least_bytes ? stack_bytes : least_bytes) == 0 &&
                  pthread_create(thread, &attributes, work, argument) == 0;
    pthread_attr_destroy(&attributes);
    return is_made;
}

/* Runs the jobs on the thread that calls the library. */
static void run_here(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                     void *job_context) {
    (void)run_context;
    for (size_t number = 0; number < job_count; number++) {
        job(job_context, number);
    }
}

static void *compute_alone(void *argument) {
    compute(argument, NULL);
    return argument;
}

static void *compute_with_jobs_here(void *argument) {
    const shrincs_help help = {.run_jobs = run_here};
    compute(argument, &help);
    return argument;
}

/* What the functions of a program may have used of the stack when they call the library. */
#define STACK_OF_THE_CALLER_BYTES 8192u

static void *compute_below_a_caller(void *argument) {
    volatile unsigned char own_bytes[STACK_OF_THE_CALLER_BYTES];
    own_bytes[0] = 1;
    own_bytes[STACK_OF_THE_CALLER_BYTES - 1u] = 1;
    compute(argument, NULL);
    /* Read after the call: these bytes are on the stack until then. */
    return own_bytes[0] == own_bytes[STACK_OF_THE_CALLER_BYTES - 1u] ? argument : NULL;
}

/* The computation of a thread with this stack. One that goes past its end stops this program. */
static void check_a_stack(test_context *context, size_t stack_bytes, void *(*work)(void *argument)) {
    static results expected, obtained;
    pthread_t thread;
    compute(&expected, NULL);
    memset(&obtained, 0, sizeof(obtained));
    int is_made = make_thread_with_stack(&thread, stack_bytes, work, &obtained);
    CHECK(context, is_made);
    CHECK_INTEGER(context, is_made ? pthread_join(thread, NULL) : -1, 0);
    CHECK(context, memcmp(&obtained, &expected, sizeof(expected)) == 0);
}

/* The library is not alone on the stack of a thread, and Windows keeps a part of it for itself. */
static void test_passing_the_stack_of_the_header_leaves_room_for_the_caller(test_context *context) {
    check_a_stack(context, SHRINCS_STACK_BYTES, compute_below_a_caller);
}

/* As the system gives it: on Linux, the C library takes its own part of what was asked for. */
static void test_passing_the_stacks_of_the_header_are_enough(test_context *context) {
    check_a_stack(context, SHRINCS_STACK_BYTES, compute_alone);
    check_a_stack(context, SHRINCS_STACK_WITH_JOBS_BYTES, compute_with_jobs_here);
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_neutral_the_number_of_threads_changes_no_byte),
        TEST_CASE(test_breaking_without_a_thread_no_signature_is_given),
        TEST_CASE(test_passing_two_callers_at_once_do_not_disturb_each_other),
        TEST_CASE(test_passing_the_stacks_of_the_header_are_enough),
        TEST_CASE(test_passing_the_stack_of_the_header_leaves_room_for_the_caller),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("threads", cases, TEST_CASE_COUNT(cases), filter);
}
