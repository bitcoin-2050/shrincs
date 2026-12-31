/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Work cut into jobs that do not wait for each other. They run one after the other on the calling thread, or
 * wherever the function that the caller gave runs them (shrincs_help): the library starts no thread itself.
 *
 * Each job counts the compressions that it runs, and none runs none: a count of 0 says that the job has not run.
 * What the others computed is then worth nothing, since a tree with a node missing has another root.
 */
#ifndef SHRINCS_JOBS_H
#define SHRINCS_JOBS_H

#include <stddef.h>
#include <stdint.h>

#include "../include/shrincs.h"
#include "wipe.h"

/* The most jobs of one call: those of a signature without state (stateless_trees.h). */
#define SHRINCS_MAX_JOBS 90u

/* The work of one call. */
typedef struct shrincs_jobs {
    /* Does the job of this number, and returns the compressions that it ran. Two jobs write to no common byte. */
    uint64_t (*run)(void *work, size_t number);
    void *work;
    size_t count;
    uint64_t compressions[SHRINCS_MAX_JOBS];
} shrincs_jobs;

/* One of the jobs. */
typedef struct shrincs_job_call {
    shrincs_jobs *jobs;
    size_t number;
} shrincs_job_call;

static shrincs_status shrincs_job_apart(void *call) {
    const shrincs_job_call *job = call;
    shrincs_jobs *jobs = job->jobs;
    jobs->compressions[job->number] = jobs->run(jobs->work, job->number);
    return SHRINCS_OK;
}

/* What the caller's threads run. Their stacks and their registers are not those that the public function erases
 * before it returns: each job erases its own. */
static void shrincs_job_on_a_thread(void *job_context, size_t number) {
    shrincs_job_call call = {job_context, number};
    if (number < call.jobs->count) {
        (void)shrincs_run_and_scrub(shrincs_job_apart, &call);
    }
}

/* Runs the jobs, and adds their compressions to `compressions`. Returns 0 when one of them has not run, 1
 * otherwise. */
static int shrincs_run_jobs(shrincs_jobs *jobs, const shrincs_help *help, uint64_t *compressions) {
    for (size_t number = 0; number < jobs->count; number++) {
        jobs->compressions[number] = 0;
    }
    if (help != NULL && help->run_jobs != NULL) {
        help->run_jobs(help->run_context, jobs->count, shrincs_job_on_a_thread, jobs);
    } else {
        for (size_t number = 0; number < jobs->count; number++) {
            jobs->compressions[number] = jobs->run(jobs->work, number);
        }
    }
    for (size_t number = 0; number < jobs->count; number++) {
        if (jobs->compressions[number] == 0) {
            return 0;
        }
        *compressions += jobs->compressions[number];
    }
    return 1;
}

#endif
