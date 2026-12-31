/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A timing test in the way of dudect (Reparaz, Balasch and Verbauwhede, "Dude, is my code
 * constant time?", DATE 2017).
 *
 * For each operation that handles a secret, two classes of inputs: one fixed value, and random
 * values prepared before the measurements. The class of each measurement is drawn in advance
 * from a seeded generator, since a draw between two measurements disturbs them. Welch's
 * t-test compares the two time distributions, on all measurements and on those below the 90th
 * percentile (to drop the interrupts of a shared machine): |t| above 4.5 is the usual
 * threshold for a leak. An operation that is variable-time on purpose is measured the same way as
 * a control: if it is not caught, the run proves nothing.
 *
 * The trial must see the secret and nothing else, and the time to read a secret follows its address: a place in memory
 * can be slower than its neighbour, by some tenths of a nanosecond, and 100,000 measurements see it. So the measurements
 * go by rounds. A round times each place once, and before it every place receives a class and a secret drawn anew: a
 * slow place slows both classes alike. The operation is told the place alone. Two classes with the same values are timed
 * as well: an alarm there is a fault of the trial.
 *
 * It is a measurement on one machine and one compiler. It can show a leak; it cannot prove that
 * there is none.
 */
#ifndef BENCHMARKS_DUDECT_H
#define BENCHMARKS_DUDECT_H

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "command_line.h"
#include "timing.h"

/* The dudect threshold. */
#define DUDECT_LEAK_THRESHOLD_T 4.5
/* The cropped test keeps the measurements below this percentile. */
#define DUDECT_CROP_PERCENTILE 90u
/* The fewest and the most measurements per operation. */
#define DUDECT_MIN_MEASUREMENTS 2u
#define DUDECT_MAX_MEASUREMENTS 1000000u
/* A clock that counts in larger steps blurs what a branch costs, a few nanoseconds. */
#define DUDECT_COARSEST_CLOCK_STEP_NS 100u
/* The random secrets that an operation prepares. */
#define DUDECT_RANDOM_SECRET_COUNT 1024u
/* The places that a round times: few enough for their secrets to stay in the cache. */
#define DUDECT_PLACE_COUNT 256u

/* The fixed secret, or one of the random ones. */
typedef enum dudect_class {
    DUDECT_FIXED_CLASS,
    DUDECT_RANDOM_CLASS
} dudect_class;
#define DUDECT_CLASS_COUNT 2u

/* What a place holds during one round. `random_secret` is below DUDECT_RANDOM_SECRET_COUNT, and says nothing for the
 * fixed class. */
typedef struct dudect_content {
    dudect_class secret_class;
    size_t random_secret;
} dudect_content;

/* Copies a secret to a place, before the round. */
typedef void (*dudect_placement)(void *operation_context, size_t place, const dudect_content *content);

/* One operation under test, called on the secret at `place`, below DUDECT_PLACE_COUNT. */
typedef void (*dudect_operation)(void *operation_context, size_t place);

typedef struct dudect_case {
    const char *name;
    int is_control;
    dudect_placement put_secret;
    dudect_operation run;
    void *operation_context;
} dudect_case;

/* How many times the trial itself is tried, in each direction. */
#define DUDECT_TRIES 50u
/* The bytes that the fault planted in the trial compares, and the value it expects of each. */
#define DUDECT_COMPARED_BYTES 96u
#define DUDECT_EXPECTED_BYTE 0x5au

/* The outcome of one operation's measurements. */
typedef struct dudect_result {
    double t_all;
    double t_cropped;
    double mean_fixed_ns;
    double mean_random_ns;
} dudect_result;

/* SplitMix64 (Steele, Lea and Flood, OOPSLA 2014): repeatable test randomness, not
 * cryptographic. */
static uint64_t dudect_next_random(uint64_t *state) {
    *state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t mixed = *state;
    mixed = (mixed ^ (mixed >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    mixed = (mixed ^ (mixed >> 27)) * UINT64_C(0x94d049bb133111eb);
    return mixed ^ (mixed >> 31);
}

/* Draws what each place holds during the next round. */
static void dudect_draw_round(dudect_content contents[DUDECT_PLACE_COUNT], uint64_t *random_state) {
    for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
        uint64_t draw = dudect_next_random(random_state);
        contents[place].secret_class = (draw & 1u) != 0 ? DUDECT_RANDOM_CLASS : DUDECT_FIXED_CLASS;
        contents[place].random_secret = (size_t)((draw >> 1) % DUDECT_RANDOM_SECRET_COUNT);
    }
}

/*
 * The arguments of a probe, `[measurements per operation] [seed]` (command_line.h): the
 * count must lie in [2, DUDECT_MAX_MEASUREMENTS], since Welch's test needs two measurements;
 * the seed of the class draws and of the inputs keeps the caller's default when absent, and
 * three runs with three seeds are three independent experiments. Returns 0 and names the
 * refused argument on standard error.
 */
static int dudect_parse_arguments(int argument_count, char **arguments, const char *program_name,
                                  size_t *measurement_count, uint64_t *seed) {
    uint64_t count = *measurement_count;
    command_line_status status = command_line_parse_count_and_seed(argument_count, arguments, DUDECT_MIN_MEASUREMENTS,
                                                                   DUDECT_MAX_MEASUREMENTS, &count, seed);
    switch (status) {
    case COMMAND_LINE_OK:
        *measurement_count = (size_t)count;
        return 1;
    case COMMAND_LINE_TOO_MANY:
        fprintf(stderr, "%s: usage: %s [measurements per operation] [seed]\n", program_name, program_name);
        return 0;
    case COMMAND_LINE_BAD_COUNT:
        fprintf(stderr, "%s: the count `%s` must be a number between %u and %u\n", program_name, arguments[1],
                DUDECT_MIN_MEASUREMENTS, DUDECT_MAX_MEASUREMENTS);
        return 0;
    case COMMAND_LINE_BAD_SEED:
        fprintf(stderr, "%s: the seed `%s` must be a decimal or 0x-prefixed number of 64 bits\n", program_name,
                arguments[2]);
        return 0;
    }
    return 0;
}

/* Welch's t statistic of the two classes, over the measurements at or below `limit_ns`. */
static double dudect_welch_t(const double *times_ns, const unsigned char *classes, size_t count, double limit_ns,
                             double *mean_fixed, double *mean_random) {
    double sums[2] = {0.0, 0.0};
    double squares[2] = {0.0, 0.0};
    double counts[2] = {0.0, 0.0};
    for (size_t i = 0; i < count; i++) {
        if (times_ns[i] > limit_ns) {
            continue;
        }
        sums[classes[i]] += times_ns[i];
        squares[classes[i]] += times_ns[i] * times_ns[i];
        counts[classes[i]] += 1.0;
    }
    if (counts[0] < 2.0 || counts[1] < 2.0) {
        return 0.0;
    }
    double means[2] = {sums[0] / counts[0], sums[1] / counts[1]};
    double variances[2] = {(squares[0] - counts[0] * means[0] * means[0]) / (counts[0] - 1.0),
                           (squares[1] - counts[1] * means[1] * means[1]) / (counts[1] - 1.0)};
    *mean_fixed = means[0];
    *mean_random = means[1];
    double spread = sqrt(variances[0] / counts[0] + variances[1] / counts[1]);
    if (spread == 0.0) {
        return 0.0;
    }
    return (means[0] - means[1]) / spread;
}

/* The value at a percentile of the measurements (a copy is sorted). */
static double dudect_percentile(const double *times_ns, size_t count, unsigned percentile) {
    static double sorted[DUDECT_MAX_MEASUREMENTS];
    for (size_t i = 0; i < count; i++) {
        sorted[i] = times_ns[i];
    }
    /* Shell sort with Ciura's gaps: no allocation, fast enough for a million values. */
    static const size_t gaps[] = {701u, 301u, 132u, 57u, 23u, 10u, 4u, 1u};
    for (size_t gap_index = 0; gap_index < sizeof(gaps) / sizeof(gaps[0]); gap_index++) {
        size_t gap = gaps[gap_index];
        for (size_t i = gap; i < count; i++) {
            double value = sorted[i];
            size_t position = i;
            while (position >= gap && sorted[position - gap] > value) {
                sorted[position] = sorted[position - gap];
                position -= gap;
            }
            sorted[position] = value;
        }
    }
    return sorted[(count * percentile) / 100u];
}

/* Times each place once, or the first `measurement_count` ones, with new secrets in them. */
static void dudect_time_round(const dudect_case *operation, size_t measurement_count, uint64_t *random_state,
                              double *times_ns, unsigned char *classes) {
    dudect_content contents[DUDECT_PLACE_COUNT];
    dudect_draw_round(contents, random_state);
    for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
        operation->put_secret(operation->operation_context, place, &contents[place]);
    }
    for (size_t place = 0; place < measurement_count; place++) {
        uint64_t start_ns = timing_now_ns();
        operation->run(operation->operation_context, place);
        uint64_t end_ns = timing_now_ns();
        times_ns[place] = (double)(end_ns - start_ns);
        classes[place] = (unsigned char)contents[place].secret_class;
    }
}

/* Both statistics of the times of an operation. */
static dudect_result dudect_compare_classes(const double *times_ns, const unsigned char *classes,
                                            size_t measurement_count) {
    dudect_result result;
    double limit_ns = dudect_percentile(times_ns, measurement_count, DUDECT_CROP_PERCENTILE);
    double ignored_fixed = 0.0;
    double ignored_random = 0.0;
    result.t_all =
        dudect_welch_t(times_ns, classes, measurement_count, INFINITY, &result.mean_fixed_ns, &result.mean_random_ns);
    result.t_cropped = dudect_welch_t(times_ns, classes, measurement_count, limit_ns, &ignored_fixed, &ignored_random);
    return result;
}

/* Measures one operation `measurement_count` times (at most DUDECT_MAX_MEASUREMENTS). */
static dudect_result dudect_measure(const dudect_case *operation, size_t measurement_count, uint64_t *random_state) {
    static double times_ns[DUDECT_MAX_MEASUREMENTS];
    static unsigned char classes[DUDECT_MAX_MEASUREMENTS];
    for (size_t first = 0; first < measurement_count; first += DUDECT_PLACE_COUNT) {
        size_t left = measurement_count - first;
        size_t round_count = left < DUDECT_PLACE_COUNT ? left : DUDECT_PLACE_COUNT;
        dudect_time_round(operation, round_count, random_state, &times_ns[first], &classes[first]);
    }
    return dudect_compare_classes(times_ns, classes, measurement_count);
}

static int dudect_is_alarming(const dudect_result *result) {
    return fabs(result->t_all) > DUDECT_LEAK_THRESHOLD_T || fabs(result->t_cropped) > DUDECT_LEAK_THRESHOLD_T;
}

/* How many tries of an operation raise an alarm. */
static size_t dudect_count_alarms(const dudect_case *operation, size_t measurement_count, uint64_t *random_state) {
    size_t alarm_count = 0;
    for (size_t try_index = 0; try_index < DUDECT_TRIES; try_index++) {
        const dudect_result result = dudect_measure(operation, measurement_count, random_state);
        alarm_count += (size_t)dudect_is_alarming(&result);
    }
    return alarm_count;
}

/* What the fault planted in the trial compares: messages that are the expected one, or differ from their first byte. */
typedef struct dudect_comparison {
    unsigned char messages[DUDECT_PLACE_COUNT][DUDECT_COMPARED_BYTES];
    volatile int is_equal;
} dudect_comparison;

static void dudect_put_message(void *operation_context, size_t place, const dudect_content *content) {
    dudect_comparison *comparison = (dudect_comparison *)operation_context;
    unsigned char difference = content->secret_class == DUDECT_RANDOM_CLASS ? 1u : 0u;
    for (size_t i = 0; i < DUDECT_COMPARED_BYTES; i++) {
        comparison->messages[place][i] = (unsigned char)(DUDECT_EXPECTED_BYTE ^ difference);
    }
}

/* A comparison that stops at the first byte that differs: its time says how many bytes are right. */
static void dudect_compare_with_an_early_exit(void *operation_context, size_t place) {
    dudect_comparison *comparison = (dudect_comparison *)operation_context;
    const volatile unsigned char *message = comparison->messages[place];
    comparison->is_equal = 0;
    for (size_t i = 0; i < DUDECT_COMPARED_BYTES; i++) {
        if (message[i] != DUDECT_EXPECTED_BYTE) {
            return;
        }
    }
    comparison->is_equal = 1;
}

/* Tries the trial in both directions, and prints a line for each. `same_values` puts the same values whatever the class:
 * no try may raise an alarm. Then the comparison above must raise one each time. */
static int dudect_trial_is_sound(const dudect_case *same_values, size_t measurement_count, uint64_t seed) {
    static dudect_comparison comparison;
    const dudect_case early_exit = {"", 1, dudect_put_message, dudect_compare_with_an_early_exit, &comparison};
    uint64_t random_state = seed;
    size_t false_alarms = dudect_count_alarms(same_values, measurement_count, &random_state);
    printf("two classes with the same values | %zu alarms in %u tries, 0 expected\n", false_alarms, DUDECT_TRIES);
    size_t alarms = dudect_count_alarms(&early_exit, measurement_count, &random_state);
    printf("a comparison that stops early | %zu alarms in %u tries, %u expected\n", alarms, DUDECT_TRIES, DUDECT_TRIES);
    fflush(stdout);
    return false_alarms == 0 && alarms == DUDECT_TRIES;
}

/* Runs every case and prints one line each; returns 0 when every verdict holds (no leak on
 * a secret operation, a caught control). */
static int dudect_run_cases(const dudect_case *cases, size_t case_count, size_t measurement_count, uint64_t seed) {
    if (timing_clock_step_ns() > DUDECT_COARSEST_CLOCK_STEP_NS) {
        printf("THE CLOCK IS TOO COARSE (steps of %llu ns): the run proves nothing\n",
               (unsigned long long)timing_clock_step_ns());
        return 1;
    }
    printf("dudect, %zu measurements per operation, seed 0x%016llx, threshold |t| > %.1f\n", measurement_count,
           (unsigned long long)seed, DUDECT_LEAK_THRESHOLD_T);
    printf("operation | |t| all | |t| below p90 | mean fixed (ns) | mean random (ns) | verdict\n");
    int every_verdict_holds = 1;
    for (size_t i = 0; i < case_count; i++) {
        uint64_t random_state = seed + i;
        const dudect_result result = dudect_measure(&cases[i], measurement_count, &random_state);
        int leaks = dudect_is_alarming(&result);
        const char *verdict = "no leak";
        if (cases[i].is_control) {
            verdict = leaks ? "control caught (expected)" : "CONTROL NOT CAUGHT: the run proves nothing";
            every_verdict_holds &= leaks;
        } else if (leaks) {
            verdict = "LEAK";
            every_verdict_holds = 0;
        }
        printf("%s | %.2f | %.2f | %.1f | %.1f | %s\n", cases[i].name, fabs(result.t_all), fabs(result.t_cropped),
               result.mean_fixed_ns, result.mean_random_ns, verdict);
        fflush(stdout);
    }
    return every_verdict_holds ? 0 : 1;
}

#endif
