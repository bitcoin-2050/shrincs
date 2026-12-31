/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Tests of the argument reader of the measurement programs (benchmarks/command_line.h): the
 * constant-time probe takes `[count] [seed]`, and a mistyped argument must stop it with its own
 * status instead of running it on a count or a seed of zero.
 */
#ifndef TEST_COMMAND_LINE_H
#define TEST_COMMAND_LINE_H

#include <stdint.h>
#include <stdio.h>

#include "../benchmarks/command_line.h"
#include "support/test_framework.h"

/* The bounds and defaults of the tests, those of the probes (benchmarks/dudect.h). */
#define ARGUMENTS_TEST_MIN_COUNT UINT64_C(2)
#define ARGUMENTS_TEST_MAX_COUNT UINT64_C(1000000)
#define ARGUMENTS_TEST_DEFAULT_COUNT UINT64_C(100000)
#define ARGUMENTS_TEST_DEFAULT_SEED UINT64_C(0x2026121800290027)
/* Room for a seed printed as the probes print it: "0x", sixteen digits, the terminator. */
#define ARGUMENTS_TEST_SEED_TEXT_BYTES 19u

/* Parses `arguments` (program name first) from the defaults into `count` and `seed`. */
static command_line_status arguments_test_parse(int argument_count, char *const *arguments, uint64_t *count,
                                                uint64_t *seed) {
    *count = ARGUMENTS_TEST_DEFAULT_COUNT;
    *seed = ARGUMENTS_TEST_DEFAULT_SEED;
    return command_line_parse_count_and_seed(argument_count, arguments, ARGUMENTS_TEST_MIN_COUNT,
                                             ARGUMENTS_TEST_MAX_COUNT, count, seed);
}

static void test_passing_probe_arguments_take_a_count_and_a_seed(test_context *context) {
    char *const arguments[] = {"dudect", "200000", "7"};
    uint64_t count = 0;
    uint64_t seed = 0;
    CHECK_INTEGER(context, arguments_test_parse(3, arguments, &count, &seed), COMMAND_LINE_OK);
    CHECK(context, count == UINT64_C(200000));
    CHECK(context, seed == UINT64_C(7));
}

static void test_breaking_mistyped_or_out_of_bounds_arguments_get_their_status(test_context *context) {
    char *const letters[] = {"dudect", "abc"};
    char *const trailing[] = {"dudect", "1e5"};
    char *const empty[] = {"dudect", ""};
    char *const negative[] = {"dudect", "-5"};
    char *const below[] = {"dudect", "1"};
    char *const above[] = {"dudect", "1000001"};
    char *const bad_seed[] = {"dudect", "1000", "0xg"};
    char *const wide_seed[] = {"dudect", "1000", "0x10000000000000000"};
    char *const too_many[] = {"dudect", "1000", "7", "extra"};
    uint64_t count = 0;
    uint64_t seed = 0;
    CHECK_INTEGER(context, arguments_test_parse(2, letters, &count, &seed), COMMAND_LINE_BAD_COUNT);
    CHECK_INTEGER(context, arguments_test_parse(2, trailing, &count, &seed), COMMAND_LINE_BAD_COUNT);
    CHECK_INTEGER(context, arguments_test_parse(2, empty, &count, &seed), COMMAND_LINE_BAD_COUNT);
    CHECK_INTEGER(context, arguments_test_parse(2, negative, &count, &seed), COMMAND_LINE_BAD_COUNT);
    CHECK_INTEGER(context, arguments_test_parse(2, below, &count, &seed), COMMAND_LINE_BAD_COUNT);
    CHECK_INTEGER(context, arguments_test_parse(2, above, &count, &seed), COMMAND_LINE_BAD_COUNT);
    CHECK_INTEGER(context, arguments_test_parse(3, bad_seed, &count, &seed), COMMAND_LINE_BAD_SEED);
    CHECK_INTEGER(context, arguments_test_parse(3, wide_seed, &count, &seed), COMMAND_LINE_BAD_SEED);
    CHECK_INTEGER(context, arguments_test_parse(4, too_many, &count, &seed), COMMAND_LINE_TOO_MANY);
}

static void test_neutral_absent_or_refused_arguments_keep_the_defaults(test_context *context) {
    char *const program_only[] = {"dudect"};
    char *const count_only[] = {"dudect", "5000"};
    char *const refused_seed[] = {"dudect", "5000", "seven"};
    uint64_t count = 0;
    uint64_t seed = 0;
    CHECK_INTEGER(context, arguments_test_parse(1, program_only, &count, &seed), COMMAND_LINE_OK);
    CHECK(context, count == ARGUMENTS_TEST_DEFAULT_COUNT);
    CHECK(context, seed == ARGUMENTS_TEST_DEFAULT_SEED);
    CHECK_INTEGER(context, arguments_test_parse(2, count_only, &count, &seed), COMMAND_LINE_OK);
    CHECK(context, count == UINT64_C(5000));
    CHECK(context, seed == ARGUMENTS_TEST_DEFAULT_SEED);
    CHECK_INTEGER(context, arguments_test_parse(3, refused_seed, &count, &seed), COMMAND_LINE_BAD_SEED);
    CHECK(context, count == ARGUMENTS_TEST_DEFAULT_COUNT);
    CHECK(context, seed == ARGUMENTS_TEST_DEFAULT_SEED);
}

static void test_inverse_a_seed_printed_by_a_probe_reads_back_to_itself(test_context *context) {
    char seed_text[ARGUMENTS_TEST_SEED_TEXT_BYTES];
    snprintf(seed_text, sizeof(seed_text), "0x%016llx", (unsigned long long)ARGUMENTS_TEST_DEFAULT_SEED);
    char *const arguments[] = {"dudect", "1000", seed_text};
    uint64_t count = 0;
    uint64_t seed = 0;
    CHECK_INTEGER(context,
                  command_line_parse_count_and_seed(3, arguments, ARGUMENTS_TEST_MIN_COUNT, ARGUMENTS_TEST_MAX_COUNT,
                                                    &count, &seed),
                  COMMAND_LINE_OK);
    CHECK(context, seed == ARGUMENTS_TEST_DEFAULT_SEED);
}

static void test_derived_decimal_and_hexadecimal_spellings_give_the_same_bounds(test_context *context) {
    char *const decimal_bounds[] = {"dudect", "1000000", "18446744073709551615"};
    char *const hexadecimal_bounds[] = {"dudect", "0xf4240", "0xffffffffffffffff"};
    uint64_t decimal_count = 0;
    uint64_t decimal_seed = 0;
    uint64_t hexadecimal_count = 0;
    uint64_t hexadecimal_seed = 0;
    CHECK_INTEGER(context, arguments_test_parse(3, decimal_bounds, &decimal_count, &decimal_seed), COMMAND_LINE_OK);
    CHECK_INTEGER(context, arguments_test_parse(3, hexadecimal_bounds, &hexadecimal_count, &hexadecimal_seed),
                  COMMAND_LINE_OK);
    CHECK(context, decimal_count == ARGUMENTS_TEST_MAX_COUNT);
    CHECK(context, hexadecimal_count == decimal_count);
    CHECK(context, decimal_seed == UINT64_MAX);
    CHECK(context, hexadecimal_seed == decimal_seed);
}

#endif
