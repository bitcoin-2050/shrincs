/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The rule that forgives nothing, "write the state, then sign", in the two examples that sign with a state: the order
 * of the calls by which they reach the disk, take the lock and sign, and what they do when the disk refuses one.
 *
 * Both files are included as they are, but their main. The letters of the steps are those of support/disk_steps.h, and:
 *   S  a leaf signs
 *   N  the key signs without a state
 *
 * Usage: test_shrincs_signer_steps <folder that is not there yet>
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#define _DARWIN_C_SOURCE
#define _CRT_RAND_S

#include <stdlib.h>

#include "../include/shrincs.h"
#include "support/disk_steps.h"

/* Inside its own definition a macro is not replaced again: these are the functions of the library. */
#define shrincs_sign_stateful(...) ((void)note_step('S'), shrincs_sign_stateful(__VA_ARGS__))
#define shrincs_sign_stateless(...) ((void)note_step('N'), shrincs_sign_stateless(__VA_ARGS__))
int sign_file_main(int argument_count, char **arguments);
#define main sign_file_main
#include "../examples/sign_file.c"
#undef main
int stateful_signer_main(int argument_count, char **arguments);
#define main stateful_signer_main
#include "../examples/stateful_signer.c"
#undef main
#undef shrincs_sign_stateful
#undef shrincs_sign_stateless
#include "support/disk_steps_end.h"
#include "support/test_framework.h"

#define STORE STEPS_TO_STORE_A_FILE
#define STATELESS_BYTES SHRINCS_SIGNATURE_MAX_BYTES

static const char *test_folder;

/* The places of sign_file: the folder of the key, the file and its signature. */
typedef struct file_test {
    char key[PATH_CAPACITY];
    char file[PATH_CAPACITY];
    char signature[PATH_CAPACITY];
    key_files files;
} file_test;

static void remove_file(const char *path) {
#ifdef _WIN32
    DeleteFileA(path);
#else
    unlink(path);
#endif
}

static int remove_folder(const char *path) {
#ifdef _WIN32
    return RemoveDirectoryA(path) != 0;
#else
    return rmdir(path) == 0;
#endif
}

static int run_sign_file(char *command, char *key, char *file, size_t step_to_refuse) {
    char program_name[] = "sign_file";
    char *arguments[] = {program_name, command, key, file, NULL};
    start_noting(step_to_refuse);
    int result = sign_file_main(file != NULL ? 4 : 3, arguments);
    fflush(stdout);
    return result == EXIT_SUCCESS;
}

static int sign_short(file_test *places, size_t step_to_refuse) {
    char command[] = "sign-short";
    remove_file(places->signature);
    return run_sign_file(command, places->key, places->file, step_to_refuse);
}

static size_t length_of_the_signature(const file_test *places) {
    whole_file signature = read_whole_file(places->signature);
    free(signature.bytes);
    return signature.length;
}

/* A new key, and a file to sign. */
static void make_file_test(test_context *context, file_test *places) {
    char command[] = "new-key";
    CHECK(context, join_path(places->key, test_folder, "key"));
    CHECK(context, join_path(places->file, test_folder, "file"));
    CHECK(context, join_path(places->signature, test_folder, "file" SIGNATURE_ENDING));
    CHECK(context, fill_key_files(&places->files, places->key));
    path_of_the_lock = places->files.lock;
    CHECK(context, run_sign_file(command, places->key, NULL, NO_STEP));
    CHECK(context, store_file(places->file, (const unsigned char *)"bytes", 5u, PUBLIC_MODE));
}

static void remove_file_test(test_context *context, const file_test *places) {
    remove_unfinished(places->key, "");
    remove_unfinished(test_folder, "");
    remove_file(places->files.secret_key);
    remove_file(places->files.public_key);
    remove_file(places->files.state);
    remove_file(places->files.lost_state);
    remove_file(places->files.lock);
    remove_file(places->signature);
    remove_file(places->file);
    CHECK(context, remove_folder(places->key));
}

/* A run of stateful_signer in its folder. */
static int run_stateful_signer(signer_paths *paths, size_t step_to_refuse) {
    char program_name[] = "stateful_signer";
    char message[] = "a message";
    char *arguments[] = {program_name, paths->folder, message, NULL};
    path_of_the_lock = paths->lock;
    start_noting(step_to_refuse);
    int result = stateful_signer_main(3, arguments);
    fflush(stdout);
    return result == EXIT_SUCCESS;
}

static void make_signer_test(test_context *context, signer_paths *paths) {
    char folder[PATH_CAPACITY];
    CHECK(context, join_path(folder, test_folder, "signer"));
    CHECK(context, fill_paths(paths, folder));
    CHECK(context, run_stateful_signer(paths, NO_STEP));
}

static void remove_signer_test(test_context *context, const signer_paths *paths) {
    remove_file(paths->lock);
    remove_file(paths->key);
    remove_file(paths->state);
    remove_file(paths->temporary);
    CHECK(context, remove_folder(paths->folder));
}

static void test_derived_the_signer_of_files_stores_its_state_before_it_signs(test_context *context) {
    static file_test places;
    char sign[] = "sign";
    make_file_test(context, &places);
    CHECK(context, sign_short(&places, NO_STEP));
    CHECK(context, steps_are("L" STORE "S" STORE "U"));
    /* Without a state, there is nothing to store before. */
    remove_file(places.signature);
    CHECK(context, run_sign_file(sign, places.key, places.file, NO_STEP));
    CHECK(context, steps_are("LN" STORE "U"));
    remove_file_test(context, &places);
}

/* The lock is given back before the signature: the leaf is out of the state on the disk. */
static void test_derived_the_stateful_signer_stores_its_state_before_it_signs(test_context *context) {
    static signer_paths paths;
    make_signer_test(context, &paths);
    /* The first run stores the state, the key, then the state without its first leaf. */
    CHECK(context, steps_are("L" STORE STORE STORE "US"));
    CHECK(context, run_stateful_signer(&paths, NO_STEP));
    CHECK(context, steps_are("L" STORE "US"));
    remove_signer_test(context, &paths);
}

/* The disk is full when the state is stored: no leaf signs, since the next run could take the same one. The file is
 * signed without a state. */
static void test_breaking_a_state_that_is_not_stored_gives_the_signer_of_files_no_leaf(test_context *context) {
    static file_test places;
    make_file_test(context, &places);
    const size_t first_step = strlen("L") + 1u;
    size_t last_length = 0;
    for (size_t step = first_step; step < first_step + strlen(STORE); step++) {
        CHECK(context, sign_short(&places, step));
        CHECK(context, strchr(noted_steps, 'S') == NULL && strchr(noted_steps, 'N') != NULL);
        CHECK_INTEGER(context, length_of_the_signature(&places), STATELESS_BYTES);
        /* Each leaf gives a longer signature than the one before: this one had never signed. */
        CHECK(context, sign_short(&places, NO_STEP));
        size_t length = length_of_the_signature(&places);
        CHECK(context, length > last_length && length < STATELESS_BYTES);
        last_length = length;
    }
    remove_file_test(context, &places);
}

static void test_breaking_a_state_that_is_not_stored_stops_the_stateful_signer(test_context *context) {
    static signer_paths paths;
    make_signer_test(context, &paths);
    const size_t first_step = strlen("L") + 1u;
    for (size_t step = first_step; step < first_step + strlen(STORE); step++) {
        CHECK(context, !run_stateful_signer(&paths, step));
        CHECK(context, strchr(noted_steps, 'S') == NULL);
    }
    CHECK(context, run_stateful_signer(&paths, NO_STEP));
    remove_signer_test(context, &paths);
}

/* Without the lock, another program may be reading the same state. */
static void test_breaking_without_the_lock_of_the_key_nothing_is_signed(test_context *context) {
    static file_test places;
    static signer_paths paths;
    make_file_test(context, &places);
    CHECK(context, !sign_short(&places, 1u));
    CHECK(context, steps_are("L"));
    CHECK(context, is_absent(places.signature));
    remove_file_test(context, &places);
    make_signer_test(context, &paths);
    CHECK(context, !run_stateful_signer(&paths, 1u));
    CHECK(context, steps_are("L"));
    remove_signer_test(context, &paths);
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_breaking_a_state_that_is_not_stored_gives_the_signer_of_files_no_leaf),
        TEST_CASE(test_breaking_a_state_that_is_not_stored_stops_the_stateful_signer),
        TEST_CASE(test_breaking_without_the_lock_of_the_key_nothing_is_signed),
        TEST_CASE(test_derived_the_signer_of_files_stores_its_state_before_it_signs),
        TEST_CASE(test_derived_the_stateful_signer_stores_its_state_before_it_signs),
    };
    if (argument_count != 2 || !is_absent(arguments[1]) || !make_private_folder(arguments[1])) {
        fprintf(stderr, "usage: test_shrincs_signer_steps <folder that is not there yet>\n");
        return EXIT_FAILURE;
    }
    test_folder = arguments[1];
    int result = test_run_suite("signer steps", cases, TEST_CASE_COUNT(cases), NULL);
    if (!remove_folder(test_folder)) {
        failed("something is left in", test_folder);
        return EXIT_FAILURE;
    }
    return result;
}
