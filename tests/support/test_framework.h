/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A minimal test framework for the C suites, without global state.
 *
 * A test is a function `static void test_<family>_<behaviour>(test_context *context)`; its
 * family is passing, breaking, neutral, inverse or derived (CONTRIBUTING.md). The suite lists
 * its tests with TEST_CASE in a table and calls test_run_suite. A failed check is reported with
 * its file and line, and the test goes on, so that one run shows every failure.
 */
#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* The state of the running test: its name and its check counts. */
typedef struct test_context {
    const char *test_name;
    size_t passed_checks;
    size_t failed_checks;
} test_context;

typedef void (*test_function)(test_context *context);

/* One entry of a suite's table. */
typedef struct test_case {
    const char *name;
    test_function run;
} test_case;

#define TEST_CASE(function_name) {#function_name, function_name}
#define TEST_CASE_COUNT(cases) (sizeof(cases) / sizeof((cases)[0]))

/* The most failures printed per test, so that a broken loop does not flood the output. */
#define TEST_MAX_PRINTED_FAILURES 20u
/* Bytes shown of each side of a failed byte comparison. */
#define TEST_MAX_SHOWN_BYTES 48u

static void test_record(test_context *context, int holds, const char *expression, const char *file, int line) {
    if (holds) {
        context->passed_checks++;
        return;
    }
    context->failed_checks++;
    if (context->failed_checks <= TEST_MAX_PRINTED_FAILURES) {
        fprintf(stderr, "  FAILED %s:%d in %s: %s\n", file, line, context->test_name, expression);
    }
}

static void test_print_bytes(const char *label, const unsigned char *bytes, size_t length) {
    fprintf(stderr, "    %s: ", label);
    size_t shown = length < TEST_MAX_SHOWN_BYTES ? length : TEST_MAX_SHOWN_BYTES;
    for (size_t i = 0; i < shown; i++) {
        fprintf(stderr, "%02x", bytes[i]);
    }
    fprintf(stderr, "%s\n", shown < length ? "..." : "");
}

static void test_record_bytes(test_context *context, const unsigned char *actual, const unsigned char *expected,
                              size_t length, const char *expression, const char *file, int line) {
    int holds = memcmp(actual, expected, length) == 0;
    test_record(context, holds, expression, file, line);
    if (!holds && context->failed_checks <= TEST_MAX_PRINTED_FAILURES) {
        test_print_bytes("actual  ", actual, length);
        test_print_bytes("expected", expected, length);
    }
}

static void test_record_integer(test_context *context, long long actual, long long expected, const char *expression,
                                const char *file, int line) {
    int holds = actual == expected;
    test_record(context, holds, expression, file, line);
    if (!holds && context->failed_checks <= TEST_MAX_PRINTED_FAILURES) {
        fprintf(stderr, "    actual %lld, expected %lld\n", actual, expected);
    }
}

#define CHECK(context, condition) test_record((context), (condition) ? 1 : 0, #condition, __FILE__, __LINE__)
#define CHECK_BYTES(context, actual, expected, length)                                                                 \
    test_record_bytes((context), (actual), (expected), (length), #actual " == " #expected, __FILE__, __LINE__)
#define CHECK_INTEGER(context, actual, expected)                                                                       \
    test_record_integer((context), (long long)(actual), (long long)(expected), #actual " == " #expected, __FILE__,     \
                        __LINE__)

/* Runs every test whose name contains `filter` (every test when NULL); returns 0 when all
 * checks passed, 1 otherwise. A test without any check counts as a failure, and so does a filter
 * that matches no test: they prove nothing. */
static int test_run_suite(const char *suite_name, const test_case *cases, size_t case_count, const char *filter) {
    size_t failed_tests = 0;
    size_t run_tests = 0;
    size_t total_checks = 0;
    for (size_t i = 0; i < case_count; i++) {
        if (filter != NULL && strstr(cases[i].name, filter) == NULL) {
            continue;
        }
        test_context context = {cases[i].name, 0, 0};
        cases[i].run(&context);
        run_tests++;
        total_checks += context.passed_checks + context.failed_checks;
        int has_failed = context.failed_checks != 0 || context.passed_checks == 0;
        if (has_failed) {
            failed_tests++;
        }
        printf("%s %s (%zu checks)\n", has_failed ? "FAILED" : "ok    ", cases[i].name,
               context.passed_checks + context.failed_checks);
    }
    printf("%s: %zu tests, %zu checks, %zu failed\n", suite_name, run_tests, total_checks, failed_tests);
    return failed_tests == 0 && run_tests > 0 ? 0 : 1;
}

#endif
