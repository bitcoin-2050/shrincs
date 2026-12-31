/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * How the measurement programs take a time:
 *
 * - a sample runs the operation a fixed number of times on prepared inputs, and records the
 *   elapsed nanoseconds divided by the number of operations;
 * - a first sample warms the machine up and is thrown away;
 * - the median, the minimum and the maximum of the others are printed, in nanoseconds;
 * - the clock is the monotonic clock of POSIX; on macOS, which counts that one in whole microseconds, the raw one;
 *   on Windows, its performance counter.
 *
 * Output line: `<operation> median_ns=<m> min_ns=<a> max_ns=<b> samples=<s> operations=<n>`.
 */
#ifndef BENCHMARKS_TIMING_H
#define BENCHMARKS_TIMING_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

/* The most samples a measurement keeps. */
#define TIMING_MAX_SAMPLES 101u
/* Nanoseconds per second. */
#define TIMING_NANOSECONDS_PER_SECOND UINT64_C(1000000000)

#ifdef _WIN32

static uint64_t timing_ticks_per_second(void) {
    LARGE_INTEGER ticks;
    QueryPerformanceFrequency(&ticks);
    return (uint64_t)ticks.QuadPart;
}

/* The smallest step of the clock, rounded up. */
static uint64_t timing_clock_step_ns(void) {
    uint64_t ticks_per_second = timing_ticks_per_second();
    return (TIMING_NANOSECONDS_PER_SECOND + ticks_per_second - 1u) / ticks_per_second;
}

static uint64_t timing_now_ns(void) {
    uint64_t ticks_per_second = timing_ticks_per_second();
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t ticks = (uint64_t)now.QuadPart;
    /* The whole seconds apart: the product of all the ticks would not fit after a few minutes. */
    uint64_t whole_seconds = ticks / ticks_per_second;
    uint64_t other_ticks = ticks % ticks_per_second;
    return whole_seconds * TIMING_NANOSECONDS_PER_SECOND +
           other_ticks * TIMING_NANOSECONDS_PER_SECOND / ticks_per_second;
}

#else

/* The monotonic clock, in nanoseconds. */
#if defined(__APPLE__)
#define TIMING_CLOCK CLOCK_MONOTONIC_RAW
#else
#define TIMING_CLOCK CLOCK_MONOTONIC
#endif

/* The smallest step of the clock. */
static uint64_t timing_clock_step_ns(void) {
    struct timespec step;
    clock_getres(TIMING_CLOCK, &step);
    return (uint64_t)step.tv_sec * TIMING_NANOSECONDS_PER_SECOND + (uint64_t)step.tv_nsec;
}

static uint64_t timing_now_ns(void) {
    struct timespec now;
    clock_gettime(TIMING_CLOCK, &now);
    return (uint64_t)now.tv_sec * TIMING_NANOSECONDS_PER_SECOND + (uint64_t)now.tv_nsec;
}

#endif

/* Sorts a few samples in place (insertion sort: at most 101 values). */
static void timing_sort_samples(double *samples, size_t count) {
    for (size_t i = 1; i < count; i++) {
        double value = samples[i];
        size_t position = i;
        while (position > 0 && samples[position - 1u] > value) {
            samples[position] = samples[position - 1u];
            position--;
        }
        samples[position] = value;
    }
}

/* Prints the summary line of a measurement. */
static void timing_report(const char *operation, double *samples, size_t sample_count, size_t operations_per_sample) {
    timing_sort_samples(samples, sample_count);
    double median = samples[sample_count / 2u];
    printf("%s median_ns=%.1f min_ns=%.1f max_ns=%.1f samples=%zu operations=%zu\n", operation, median, samples[0],
           samples[sample_count - 1u], sample_count, operations_per_sample);
    fflush(stdout);
}

#endif
