/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The line protocol of the oracle.
 *
 * One request per line on standard input: a command name, then fields separated by
 * spaces (bytes in lowercase hexadecimal, "-" for an empty string, numbers in decimal).
 * One answer per line on standard output, flushed at once:
 *   ok [field ...]
 *   error <error-name> [key=value ...]
 * An error name with its values is the same text in every implementation, so that refusals are
 * compared as strings. A request the oracle cannot read is answered
 * `error oracle-bad-request <reason>`.
 */
#ifndef DIFFERENTIAL_PROTOCOL_H
#define DIFFERENTIAL_PROTOCOL_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../support/hex.h"

/* The most fields of one request. */
#define ORACLE_MAX_FIELDS 4096u

/* A request split into fields; field 0 is the command. */
typedef struct oracle_request {
    char *fields[ORACLE_MAX_FIELDS];
    size_t field_count;
} oracle_request;

/* Answers that the request could not be read, with a one-word reason. */
static void oracle_bad_request(const char *reason) {
    printf("error oracle-bad-request %s\n", reason);
}

/* Whether the request has exactly `count` fields after the command; answers otherwise. */
static int oracle_expect_arguments(const oracle_request *request, size_t count) {
    if (request->field_count != count + 1u) {
        oracle_bad_request("argument-count");
        return 0;
    }
    return 1;
}

/* Decodes field `index` as hexadecimal into `bytes`; answers on failure. */
static int oracle_field_bytes(unsigned char *bytes, size_t capacity, size_t *length, const oracle_request *request,
                              size_t index) {
    if (!hex_decode_string(bytes, capacity, length, request->fields[index])) {
        oracle_bad_request("hexadecimal-field");
        return 0;
    }
    return 1;
}

/* Decodes field `index` as hexadecimal of exactly `length` bytes; answers on failure. */
static int oracle_field_exact_bytes(unsigned char *bytes, size_t length, const oracle_request *request, size_t index) {
    size_t decoded_length = 0;
    if (!oracle_field_bytes(bytes, length, &decoded_length, request, index)) {
        return 0;
    }
    if (decoded_length != length) {
        oracle_bad_request("field-length");
        return 0;
    }
    return 1;
}

/* Reads field `index` as a decimal unsigned number; answers on failure. */
static int oracle_field_number(unsigned long long *number, const oracle_request *request, size_t index) {
    char *end = NULL;
    const char *text = request->fields[index];
    *number = strtoull(text, &end, 10);
    if (end == text || *end != '\0') {
        oracle_bad_request("decimal-field");
        return 0;
    }
    return 1;
}

/* Writes " <hex>" after an answer's opening word. */
static void oracle_write_hex_field(const unsigned char *bytes, size_t length) {
    fputc(' ', stdout);
    hex_write(stdout, bytes, length);
}

#endif
