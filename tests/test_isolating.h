/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * One test per check of the verifier, on signatures in which that check decides alone
 * (tests/data/isolating-dfc4508.txt, made by differential/make_isolating_vectors.py). A signature
 * changed at random fails several checks at once: a verifier that compares half of a root still
 * refuses it.
 */
#ifndef TEST_ISOLATING_H
#define TEST_ISOLATING_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_reservation.h"
#include "test_support.h"
#include "test_verify.h"

#define ISOLATING_FILE SHRINCS_TEST_DATA_DIRECTORY "/isolating-dfc4508.txt"
#define ISOLATING_VECTOR_COUNT 52u
#define ISOLATING_ACCEPTED_COUNT 14u

static shrincs_reference_vector isolating_vectors[SHRINCS_TEST_MAX_VECTORS];
static shrincs_status isolating_statuses[SHRINCS_TEST_MAX_VECTORS];
static size_t isolating_vector_count;

/* The status of a verdict written in the file; returns 0 for an unknown word. */
static int status_of_verdict(shrincs_status *status, const char *verdict) {
    static const struct {
        const char *verdict;
        shrincs_status status;
    } statuses[7] = {
        {"accepted", SHRINCS_OK},
        {"counter", SHRINCS_WOTS_C_COUNTER_REJECTED},
        {"stateful-root", SHRINCS_STATEFUL_ROOT_MISMATCH},
        {"stateless-root", SHRINCS_STATELESS_ROOT_MISMATCH},
        {"index-range", SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE},
        {"context", SHRINCS_CONTEXT_TOO_LONG},
        {"length", SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH},
    };
    for (size_t i = 0; i < 7u; i++) {
        if (strcmp(statuses[i].verdict, verdict) == 0) {
            *status = statuses[i].status;
            return 1;
        }
    }
    return 0;
}

static int read_isolating_line(void *destination, size_t index, char **fields, size_t field_count) {
    if (!shrincs_test_read_reference_line(destination, index, fields, field_count) ||
        !status_of_verdict(&isolating_statuses[index], fields[1])) {
        return 0;
    }
    /* A wrong length has its own status on each path. */
    int is_stateless = strncmp(fields[0], "stateless", 9u) == 0;
    if (is_stateless && isolating_statuses[index] == SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH) {
        isolating_statuses[index] = SHRINCS_MALFORMED_STATELESS_LENGTH;
    }
    return 1;
}

/* Loads the vectors once; the suite runs single-threaded. */
static size_t loaded_isolating_vectors(void) {
    if (isolating_vector_count == 0) {
        isolating_vector_count = shrincs_test_for_each_line(ISOLATING_FILE, isolating_vectors, read_isolating_line);
    }
    return isolating_vector_count;
}

/* Every vector whose label starts with `label_prefix`, on every engine: there are
 * `expected_count` of them, and each gets `expected_status`. */
static void check_isolating(test_context *context, const char *label_prefix, size_t expected_count,
                            shrincs_status expected_status) {
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    size_t vector_count = loaded_isolating_vectors();
    size_t matching_count = 0;
    for (size_t i = 0; i < vector_count; i++) {
        if (strncmp(isolating_vectors[i].label, label_prefix, strlen(label_prefix)) != 0) {
            continue;
        }
        matching_count++;
        CHECK_INTEGER(context, isolating_statuses[i], expected_status);
        for (size_t engine = 0; engine < engine_count; engine++) {
            CHECK_INTEGER(context, verify_vector(engines[engine], &isolating_vectors[i], NULL, NULL), expected_status);
        }
    }
    CHECK_INTEGER(context, matching_count, expected_count);
}

/* The signatures the others are made from: with nothing wrong, they are accepted. */
static void test_passing_the_isolating_signatures_without_a_fault_are_accepted(test_context *context) {
    check_isolating(context, "stateful-valid", 1u, SHRINCS_OK);
    check_isolating(context, "stateless-valid", 1u, SHRINCS_OK);
}

/* The counter has two bytes, and the verifier takes any counter that reaches the sum: the smallest
 * one is the signer's rule. */
static void test_passing_a_counter_above_255_or_not_the_smallest_is_accepted(test_context *context) {
    check_isolating(context, "stateful-counter-above-255", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-counter-not-the-smallest", 1u, SHRINCS_OK);
}

/* The largest index of its depth, up to 2^32 - 1, and an index that no tree of this library has. */
static void test_passing_every_leaf_index_that_fits_its_depth_is_accepted(test_context *context) {
    check_isolating(context, "stateful-depth-8-index-255", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-depth-9-index-511", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-depth-31-index-2147483647", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-depth-32-index-4294967295", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-depth-33-index-4294967295", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-depth-40-index-2", 1u, SHRINCS_OK);
    check_isolating(context, "stateful-depth-255-index-4294967295", 1u, SHRINCS_OK);
}

static void test_passing_a_context_of_255_bytes_is_accepted(test_context *context) {
    check_isolating(context, "stateful-context-of-255-bytes", 1u, SHRINCS_OK);
}

/* All 16 bytes of the stateful root count, one at a time and two at a time. */
static void test_breaking_a_stateful_root_that_differs_in_any_byte_is_refused(test_context *context) {
    check_isolating(context, "stateful-root-differs-at-byte-", 16u, SHRINCS_STATEFUL_ROOT_MISMATCH);
    check_isolating(context, "stateful-root-differs-in-both-halves", 1u, SHRINCS_STATEFUL_ROOT_MISMATCH);
}

/* One computation of the signature without state of an empty message, whatever the root of the key: the signer
 * refuses a key whose root is not its own only once it has computed twice. */
static shrincs_status sign_with_any_root(const unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                                         unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES]) {
    shrincs_error_detail detail;
    const shrincs_signing signing = {
        .engine = shrincs_engine_fastest(),
        .secret_key = secret_key,
        .secret_key_length = SHRINCS_SECRET_KEY_BYTES,
        .signature_capacity = SHRINCS_SIGNATURE_MAX_BYTES,
        .detail = &detail,
    };
    shrincs_signature_writer writer = shrincs_writer_on(signature, SHRINCS_WRITES_FIELDS);
    return shrincs_compute_stateless(&signing, &writer);
}

/* The same for the stateless root, on sixteen signatures made here. */
static void test_breaking_a_stateless_root_that_differs_in_any_byte_is_refused(test_context *context) {
    check_isolating(context, "stateless-root-differs-at-byte-", 2u, SHRINCS_STATELESS_ROOT_MISMATCH);
    check_isolating(context, "stateless-root-differs-in-both-halves", 1u, SHRINCS_STATELESS_ROOT_MISMATCH);
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    for (size_t position = 0; position < SHRINCS_HASH_SIZE_BYTES; position++) {
        signer.secret_key[SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET + position] ^= 1u;
        signer.public_key[SHRINCS_STATELESS_ROOT_OFFSET + position] ^= 1u;
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        CHECK_INTEGER(context, sign_with_any_root(signer.secret_key, signature), SHRINCS_OK);
        CHECK_INTEGER(context,
                      shrincs_verify(shrincs_engine_fastest(), NULL, 0, signature, sizeof(signature), NULL, 0,
                                     signer.public_key, SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL),
                      SHRINCS_STATELESS_ROOT_MISMATCH);
        signer.secret_key[SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET + position] ^= 1u;
        signer.public_key[SHRINCS_STATELESS_ROOT_OFFSET + position] ^= 1u;
    }
}

/* Bytes, not a string: a zero byte does not end the comparison. */
static void test_breaking_a_root_that_differs_after_a_zero_byte_is_refused(test_context *context) {
    check_isolating(context, "stateful-root-differs-after-a-zero-byte", 1u, SHRINCS_STATEFUL_ROOT_MISMATCH);
    check_isolating(context, "stateless-root-differs-after-a-zero-byte", 1u, SHRINCS_STATELESS_ROOT_MISMATCH);
}

/* Each path has its own root: leading to the other one of the key is not enough. */
static void test_breaking_a_signature_that_leads_to_the_other_root_is_refused(test_context *context) {
    check_isolating(context, "stateful-climb-gives-the-other-root", 1u, SHRINCS_STATEFUL_ROOT_MISMATCH);
    check_isolating(context, "stateless-climb-gives-the-other-root", 1u, SHRINCS_STATELESS_ROOT_MISMATCH);
}

/* A root of zeros is how a signer shows that it does not use a path (BIP 363, "Disabling a Signing
 * Component"). On that path it accepts nothing, whatever else is wrong. */
static void test_breaking_a_root_of_zeros_accepts_nothing_on_its_path(test_context *context) {
    check_isolating(context, "stateful-zero-stateful-root-valid-climb", 1u, SHRINCS_STATEFUL_ROOT_MISMATCH);
    check_isolating(context, "stateful-zero-stateful-root-digit-sum-241", 1u, SHRINCS_WOTS_C_COUNTER_REJECTED);
    check_isolating(context, "stateful-zero-stateful-root-index-out-of-range", 1u,
                    SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE);
    check_isolating(context, "stateless-zero-stateless-root", 1u, SHRINCS_STATELESS_ROOT_MISMATCH);
}

/* And it changes nothing for the other path. */
static void test_neutral_a_root_of_zeros_on_the_other_path_is_accepted(test_context *context) {
    check_isolating(context, "stateful-zero-stateless-root", 1u, SHRINCS_OK);
    check_isolating(context, "stateless-zero-stateful-root", 1u, SHRINCS_OK);
}

/* 239 and 241, with chains that reach their ends: only the sum is wrong. */
static void test_breaking_digit_sums_next_to_240_are_refused(test_context *context) {
    check_isolating(context, "stateful-digit-sum-239", 1u, SHRINCS_WOTS_C_COUNTER_REJECTED);
    check_isolating(context, "stateful-digit-sum-241", 1u, SHRINCS_WOTS_C_COUNTER_REJECTED);
}

/* The first index past each depth, under a root that this index leads to: only its range is wrong. */
static void test_breaking_the_first_leaf_index_past_the_depth_is_refused(test_context *context) {
    static const char *const labels[4] = {"stateful-depth-1-index-out-of-range", "stateful-depth-7-index-out-of-range",
                                          "stateful-depth-9-index-out-of-range",
                                          "stateful-depth-31-index-out-of-range"};
    for (size_t i = 0; i < 4u; i++) {
        check_isolating(context, labels[i], 1u, SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE);
    }
}

/* 256 written on one byte is 0: only the check of the length refuses these. */
static void test_breaking_a_context_whose_length_wraps_to_zero_is_refused(test_context *context) {
    check_isolating(context, "stateful-context-of-256-bytes", 1u, SHRINCS_CONTEXT_TOO_LONG);
    check_isolating(context, "stateless-context-of-256-bytes", 1u, SHRINCS_CONTEXT_TOO_LONG);
}

static void test_breaking_one_byte_after_a_valid_signature_is_refused(test_context *context) {
    check_isolating(context, "stateful-trailing-byte", 1u, SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH);
    check_isolating(context, "stateless-trailing-byte", 1u, SHRINCS_MALFORMED_STATELESS_LENGTH);
}

/* The whole file, so that no line is left out of the tests above. */
static void test_derived_every_isolating_vector_gets_the_verdict_of_the_file(test_context *context) {
    size_t vector_count = loaded_isolating_vectors();
    CHECK_INTEGER(context, vector_count, ISOLATING_VECTOR_COUNT);
    size_t accepted_count = 0;
    for (size_t i = 0; i < vector_count; i++) {
        shrincs_status status = verify_vector(SHRINCS_ENGINE_PORTABLE, &isolating_vectors[i], NULL, NULL);
        CHECK_INTEGER(context, status, isolating_statuses[i]);
        accepted_count += status == SHRINCS_OK ? 1u : 0u;
    }
    CHECK_INTEGER(context, accepted_count, ISOLATING_ACCEPTED_COUNT);
}

#endif
