/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The library behind a line protocol (protocol.h): requests on standard input, answers on
 * standard output. Another implementation that speaks the same protocol can be compared with it
 * answer for answer, whatever its language. It includes the library's source, so that some
 * commands reach the SHA-256 kernels.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/shrincs.c"
#include "commands.h"
#include "protocol.h"

/* The longest request line: a stateless signature is 11,554 hexadecimal characters, and a
 * message may take 2 MiB of them. */
#define ORACLE_MAX_LINE_BYTES (8u * 1024u * 1024u)

/* Splits a line in place into space-separated fields. Returns 0 when there are too many. */
static int oracle_split_fields(oracle_request *request, char *line) {
    request->field_count = 0;
    char *cursor = line;
    while (*cursor != '\0') {
        while (*cursor == ' ') {
            cursor++;
        }
        if (*cursor == '\0') {
            break;
        }
        if (request->field_count == ORACLE_MAX_FIELDS) {
            return 0;
        }
        request->fields[request->field_count] = cursor;
        request->field_count++;
        while (*cursor != ' ' && *cursor != '\0') {
            cursor++;
        }
        if (*cursor == ' ') {
            *cursor = '\0';
            cursor++;
        }
    }
    return 1;
}

/* Answers one request line. */
static void oracle_answer(char *line) {
    static oracle_request request;
    if (!oracle_split_fields(&request, line)) {
        oracle_bad_request("too-many-fields");
        return;
    }
    if (request.field_count == 0) {
        oracle_bad_request("empty-line");
        return;
    }
    if (shrincs_oracle_handle(&request)) {
        return;
    }
    oracle_bad_request("unknown-command");
}

int main(void) {
    static char line[ORACLE_MAX_LINE_BYTES];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t length = strlen(line);
        if (length == 0 || line[length - 1u] != '\n') {
            oracle_bad_request("line-too-long-or-unterminated");
            fflush(stdout);
            return EXIT_FAILURE;
        }
        line[length - 1u] = '\0';
        oracle_answer(line);
        fflush(stdout);
    }
    return EXIT_SUCCESS;
}
