/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The command-line arguments of the measurement programs, read strictly: a
 * number is the whole argument, in decimal or 0x-prefixed hexadecimal, within 64 bits;
 * anything else is refused with its own status, never read as zero (strtoull alone turns
 * "abc" into 0 and "1e5" into 1).
 */
#ifndef BENCHMARKS_COMMAND_LINE_H
#define BENCHMARKS_COMMAND_LINE_H

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>

/* The base strtoull reads when it is given 0: decimal, or hexadecimal after "0x". */
#define COMMAND_LINE_AUTOMATIC_BASE 0
/* Positions of the arguments `<program> [count] [seed]`. */
#define COMMAND_LINE_COUNT_POSITION 1
#define COMMAND_LINE_SEED_POSITION 2
#define COMMAND_LINE_MOST_ARGUMENTS 3

/* The verdict on a probe's arguments. */
typedef enum command_line_status {
    COMMAND_LINE_OK = 0,
    /* More than `[count] [seed]`. */
    COMMAND_LINE_TOO_MANY = 1,
    /* The count is not a number, or lies outside its bounds. */
    COMMAND_LINE_BAD_COUNT = 2,
    /* The seed is not a number of 64 bits. */
    COMMAND_LINE_BAD_SEED = 3
} command_line_status;

/* Reads the whole of `text` as a number into `value`; returns 0, leaving `value` untouched,
 * when the text is empty, signed, holds anything else, or does not fit in 64 bits. */
static int command_line_parse_number(const char *text, uint64_t *value) {
    if (text[0] == '\0' || text[0] == '-' || text[0] == '+') {
        return 0;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(text, &end, COMMAND_LINE_AUTOMATIC_BASE);
    int is_whole_text = *end == '\0';
    int is_in_range = errno != ERANGE;
    if (!is_whole_text || !is_in_range) {
        return 0;
    }
    *value = (uint64_t)parsed;
    return 1;
}

/*
 * Reads `<program> [count] [seed]`: the count must lie in [minimum_count, maximum_count];
 * an absent argument leaves its output at the caller's default. On a refusal, no output
 * changes.
 */
static command_line_status command_line_parse_count_and_seed(int argument_count, char *const *arguments,
                                                             uint64_t minimum_count, uint64_t maximum_count,
                                                             uint64_t *count, uint64_t *seed) {
    if (argument_count > COMMAND_LINE_MOST_ARGUMENTS) {
        return COMMAND_LINE_TOO_MANY;
    }
    uint64_t parsed_count = *count;
    if (argument_count > COMMAND_LINE_COUNT_POSITION) {
        if (!command_line_parse_number(arguments[COMMAND_LINE_COUNT_POSITION], &parsed_count)) {
            return COMMAND_LINE_BAD_COUNT;
        }
        if (parsed_count < minimum_count || parsed_count > maximum_count) {
            return COMMAND_LINE_BAD_COUNT;
        }
    }
    uint64_t parsed_seed = *seed;
    if (argument_count > COMMAND_LINE_SEED_POSITION) {
        if (!command_line_parse_number(arguments[COMMAND_LINE_SEED_POSITION], &parsed_seed)) {
            return COMMAND_LINE_BAD_SEED;
        }
    }
    *count = parsed_count;
    *seed = parsed_seed;
    return COMMAND_LINE_OK;
}

#endif
