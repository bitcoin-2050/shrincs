/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The answers of the library in words. The statuses are read from the header, as a reader sees them: one added
 * there without a text fails here.
 * Usage: test_status_text [part of the names of the tests to run]
 */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/shrincs_status_text.h"
#include "../src/params.h"
#include "support/test_framework.h"

/* The build defines SHRINCS_TEST_SOURCE_DIRECTORY, the folder of the library. */
#define HEADER_FILE SHRINCS_TEST_SOURCE_DIRECTORY "/include/shrincs.h"
#define LIBRARY_FILE SHRINCS_TEST_SOURCE_DIRECTORY "/src/shrincs.c"
#define ENUMERATION_START "typedef enum shrincs_status {"
#define ENUMERATION_END "} shrincs_status;"
#define UNKNOWN_TEXT "unknown status"

#define MOST_STATUSES 256u
#define LINE_CAPACITY 512u
#define TEXT_CAPACITY 128u
/* A line of a terminal, after the name of a program. */
#define LONGEST_TEXT 110u
/* Room for the kept trees of a small key. */
#define SMALL_TREES_CAPACITY 20000u

/* The numbers of the enumeration of the header. */
typedef struct header_statuses {
    int numbers[MOST_STATUSES];
    size_t count;
} header_statuses;

static int starts_with(const char *line, const char *start) {
    return strncmp(line, start, strlen(start)) == 0;
}

static void read_statuses(test_context *context, header_statuses *statuses) {
    statuses->count = 0;
    FILE *header = fopen(HEADER_FILE, "r");
    CHECK(context, header != NULL);
    if (header == NULL) {
        return;
    }
    char line[LINE_CAPACITY];
    int is_inside = 0;
    while (fgets(line, sizeof(line), header) != NULL && !starts_with(line, ENUMERATION_END)) {
        is_inside = is_inside || starts_with(line, ENUMERATION_START);
        int number = 0;
        if (is_inside && sscanf(line, " SHRINCS_%*[A-Z0-9_] = %d", &number) == 1 && statuses->count < MOST_STATUSES) {
            statuses->numbers[statuses->count] = number;
            statuses->count++;
        }
    }
    fclose(header);
    CHECK(context, statuses->count > 1u && statuses->count < MOST_STATUSES);
}

static int is_in_the_header(const header_statuses *statuses, int number) {
    for (size_t i = 0; i < statuses->count; i++) {
        if (statuses->numbers[i] == number) {
            return 1;
        }
    }
    return 0;
}

static const char *text_of(int number) {
    return shrincs_status_text((shrincs_status)number);
}

static void check_text(test_context *context, int number, const char *expected) {
    const char *text = text_of(number);
    CHECK(context, strcmp(text, expected) == 0);
    if (strcmp(text, expected) != 0) {
        fprintf(stderr, "    status %d says \"%s\", not \"%s\"\n", number, text, expected);
    }
}

static void test_passing_every_status_of_the_header_has_a_text_of_its_own(test_context *context) {
    header_statuses statuses;
    read_statuses(context, &statuses);
    for (size_t i = 0; i < statuses.count; i++) {
        const char *text = text_of(statuses.numbers[i]);
        CHECK(context, strcmp(text, UNKNOWN_TEXT) != 0);
        for (size_t earlier = 0; earlier < i; earlier++) {
            CHECK(context, strcmp(text, text_of(statuses.numbers[earlier])) != 0);
        }
    }
}

static void test_breaking_a_number_that_is_no_status_is_said_to_be_unknown(test_context *context) {
    header_statuses statuses;
    read_statuses(context, &statuses);
    for (int number = 0; number < (int)MOST_STATUSES; number++) {
        if (!is_in_the_header(&statuses, number)) {
            check_text(context, number, UNKNOWN_TEXT);
        }
    }
    check_text(context, -1, UNKNOWN_TEXT);
    check_text(context, INT_MAX, UNKNOWN_TEXT);
}

/* The two files that the proofs read, and that one can take alone. */
static void test_neutral_the_library_does_not_need_the_texts(test_context *context) {
    static const char *const files[] = {HEADER_FILE, LIBRARY_FILE};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        FILE *file = fopen(files[i], "r");
        CHECK(context, file != NULL);
        if (file == NULL) {
            continue;
        }
        char line[LINE_CAPACITY];
        while (fgets(line, sizeof(line), file) != NULL) {
            CHECK(context, strstr(line, "status_text") == NULL);
        }
        fclose(file);
    }
}

static void test_inverse_a_refusal_of_the_library_says_what_was_wrong(test_context *context) {
    const unsigned char bytes[SHRINCS_SIGNATURE_MAX_BYTES] = {0};
    const shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    const size_t key_length = SHRINCS_PUBLIC_KEY_BYTES;
    check_text(context, shrincs_verify(engine, NULL, 0, bytes, sizeof(bytes), NULL, 0, bytes, 47u, NULL, NULL),
               "a public key has 48 bytes");
    check_text(context,
               shrincs_verify(engine, NULL, 0, bytes, sizeof(bytes), bytes, 256u, bytes, key_length, NULL, NULL),
               "a context has 255 bytes at most");
    check_text(context, shrincs_verify(engine, NULL, 0, NULL, 0, NULL, 0, bytes, key_length, NULL, NULL),
               "the signature is empty");
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    check_text(context, shrincs_public_key_from_secret_key(bytes, 81u, public_key, NULL), "a secret key has 82 bytes");
}

/* A seed that has changed since the trees were kept: nothing came out twice, and it is the trees that do not fit. */
static void test_inverse_a_signature_that_does_not_fit_the_kept_trees_says_so(test_context *context) {
    static const unsigned char seed[SHRINCS_SEED_BYTES] = {1u};
    static const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 1u};
    const shrincs_engine engine = shrincs_engine_fastest();
    static unsigned char trees[SMALL_TREES_CAPACITY];
    const size_t trees_length = shrincs_kept_trees_bytes(structure);
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    CHECK(context, trees_length > 0 && trees_length <= sizeof(trees));
    CHECK_INTEGER(context, shrincs_generate_keys(engine, seed, structure, secret_key, public_key, NULL, NULL),
                  SHRINCS_OK);
    CHECK_INTEGER(context,
                  shrincs_keep_trees(engine, secret_key, sizeof(secret_key), NULL, trees, trees_length, NULL),
                  SHRINCS_OK);
    secret_key[0] ^= 1u;
    const shrincs_help help = {.kept_trees = trees, .kept_trees_length = trees_length};
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    check_text(context,
               shrincs_sign_stateless_with_help(engine, NULL, 0, NULL, 0, secret_key, sizeof(secret_key), NULL, &help,
                                                signature, sizeof(signature), &signature_length, NULL),
               "the signature did not come out the same twice, or does not fit the trees that were kept");
}

static void test_derived_the_sizes_in_the_texts_are_those_of_the_library(test_context *context) {
    char expected[TEXT_CAPACITY];
    snprintf(expected, sizeof(expected), "a stateful signature has %u to %u bytes",
             (unsigned int)SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES, (unsigned int)SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES);
    check_text(context, SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE, expected);
    snprintf(expected, sizeof(expected), "a stateless signature has %u bytes",
             (unsigned int)SHRINCS_SL_SIGNATURE_SIZE_BYTES);
    check_text(context, SHRINCS_MALFORMED_STATELESS_LENGTH, expected);
    snprintf(expected, sizeof(expected), "a context has %u bytes at most",
             (unsigned int)SHRINCS_MAX_CONTEXT_SIZE_BYTES);
    check_text(context, SHRINCS_CONTEXT_TOO_LONG, expected);
}

/* A program writes "<file>: <text>", in a log or on a line of its own. */
static void test_derived_a_text_can_follow_a_colon_on_one_line(test_context *context) {
    header_statuses statuses;
    read_statuses(context, &statuses);
    for (size_t i = 0; i < statuses.count; i++) {
        const char *text = text_of(statuses.numbers[i]);
        size_t length = strlen(text);
        CHECK(context, length > 0 && length <= LONGEST_TEXT);
        CHECK(context, text[0] >= 'a' && text[0] <= 'z');
        CHECK(context, length > 0 && text[length - 1u] != '.');
        for (size_t place = 0; place < length; place++) {
            CHECK(context, text[place] >= ' ' && text[place] <= '~' && text[place] != '%');
        }
    }
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_status_of_the_header_has_a_text_of_its_own),
        TEST_CASE(test_breaking_a_number_that_is_no_status_is_said_to_be_unknown),
        TEST_CASE(test_neutral_the_library_does_not_need_the_texts),
        TEST_CASE(test_inverse_a_refusal_of_the_library_says_what_was_wrong),
        TEST_CASE(test_inverse_a_signature_that_does_not_fit_the_kept_trees_says_so),
        TEST_CASE(test_derived_the_sizes_in_the_texts_are_those_of_the_library),
        TEST_CASE(test_derived_a_text_can_follow_a_colon_on_one_line),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("status text", cases, TEST_CASE_COUNT(cases), filter);
}
