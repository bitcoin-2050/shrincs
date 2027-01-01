/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Verification: the reference's signatures accepted on both engines, their cost equal to
 * the BIP's model, and every malformed or forged input refused with its exact status and
 * values.
 */
#ifndef TEST_SHRINCS_VERIFY_H
#define TEST_SHRINCS_VERIFY_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_support.h"

/* The pk_seed block, absorbed once per verification (the BIP counts it as cached). */
#define SEED_ABSORPTION 1u
/* The lengths of the BIP's signature shapes. */
#define STATELESS_LENGTH 5777u
#define STATEFUL_MIN_LENGTH 548u
#define STATEFUL_MAX_LENGTH 4615u

static shrincs_reference_vector reference_vectors[SHRINCS_TEST_MAX_VECTORS];
static size_t reference_vector_count;

/* Loads the vectors once; the suite runs single-threaded. */
static size_t loaded_reference_vectors(void) {
    if (reference_vector_count == 0) {
        reference_vector_count = shrincs_test_reference_vectors(reference_vectors);
    }
    return reference_vector_count;
}

static shrincs_status verify_vector(shrincs_engine engine, const shrincs_reference_vector *vector,
                                    shrincs_verified *verified, shrincs_error_detail *detail) {
    return shrincs_verify(engine, vector->message, vector->message_length, vector->signature, vector->signature_length,
                          vector->context, vector->context_length, vector->public_key, vector->public_key_length,
                          verified, detail);
}

/* The first vector of a path whose context can still grow and whose authentication path
 * has more than one node, so that every mutation below stays in range (copied out, so that
 * a test may change it). */
static int first_vector(shrincs_reference_vector *copy, const char *label_prefix) {
    size_t count = loaded_reference_vectors();
    for (size_t i = 0; i < count; i++) {
        const shrincs_reference_vector *vector = &reference_vectors[i];
        int has_short_context = vector->context_length < 255u;
        int has_long_path = vector->signature[0] != 254u;
        if (strncmp(vector->label, label_prefix, strlen(label_prefix)) == 0 && has_short_context && has_long_path) {
            *copy = *vector;
            return 1;
        }
    }
    return 0;
}

/* Every reference signature is accepted, on the path its label names, on every engine. */
static void test_passing_every_reference_signature_is_accepted(test_context *context) {
    size_t count = loaded_reference_vectors();
    CHECK(context, count >= 100u);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t i = 0; i < count; i++) {
        const shrincs_reference_vector *vector = &reference_vectors[i];
        CHECK(context, vector->expected_accepted);
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_verified verified = {.leaf_height = 9u};
            shrincs_error_detail detail;
            CHECK_INTEGER(context, verify_vector(engines[engine], vector, &verified, &detail), SHRINCS_OK);
            int is_stateless_label = strncmp(vector->label, "stateless", 9u) == 0;
            CHECK_INTEGER(context, verified.kind, is_stateless_label ? SHRINCS_KIND_STATELESS : SHRINCS_KIND_STATEFUL);
            /* No leaf signs without a state: its height is then 0. */
            CHECK_INTEGER(context, verified.leaf_height, is_stateless_label ? 0 : vector->signature[0]);
        }
    }
}

/* The BIP's bounds, from the model: 255 and 509 stateful, 467 and 2,792 stateless. */
static void test_derived_cost_model_gives_the_bip_bounds(test_context *context) {
    CHECK_INTEGER(context, shrincs_test_stateful_model(32u, 0, 1u), 255);
    CHECK_INTEGER(context, shrincs_test_stateful_model(32u, 0, 255u), 509);
    CHECK_INTEGER(context, shrincs_test_stateless_model_without_chains(32u, 0) + 5u * 45u, 467);
    CHECK_INTEGER(context, shrincs_test_stateless_model_without_chains(32u, 0) + 5u * 510u, 2792);
}

/* Every reference signature costs exactly the model's count (stateful), or the fixed part
 * plus a chain count within the BIP's range (stateless), on every engine. */
static void test_derived_every_verification_costs_what_the_bip_model_says(test_context *context) {
    size_t count = loaded_reference_vectors();
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t i = 0; i < count; i++) {
        const shrincs_reference_vector *vector = &reference_vectors[i];
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_verified verified = {0};
            shrincs_error_detail detail;
            CHECK_INTEGER(context, verify_vector(engines[engine], vector, &verified, &detail), SHRINCS_OK);
            uint64_t counted = verified.compressions - SEED_ABSORPTION;
            if (verified.kind == SHRINCS_KIND_STATEFUL) {
                uint64_t depth = 255u - (uint64_t)verified.leaf_height;
                CHECK_INTEGER(context, counted,
                              shrincs_test_stateful_model(vector->message_length, vector->context_length, depth));
                continue;
            }
            uint64_t fixed =
                shrincs_test_stateless_model_without_chains(vector->message_length, vector->context_length);
            uint64_t chain_steps = counted - fixed;
            CHECK(context, chain_steps >= 5u * 45u && chain_steps <= 5u * 510u);
        }
    }
}

/* The engine changes neither the verdict nor the cost. */
static void test_neutral_engine_changes_neither_verdict_nor_cost(test_context *context) {
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    size_t count = loaded_reference_vectors();
    for (size_t i = 0; i < count; i++) {
        shrincs_verified first = {0};
        shrincs_error_detail detail;
        CHECK_INTEGER(context, verify_vector(engines[0], &reference_vectors[i], &first, &detail), SHRINCS_OK);
        shrincs_verified last = {0};
        CHECK_INTEGER(context, verify_vector(engines[engine_count - 1u], &reference_vectors[i], &last, &detail),
                      SHRINCS_OK);
        CHECK_INTEGER(context, last.compressions, first.compressions);
        CHECK_INTEGER(context, last.kind, first.kind);
    }
}

/* On Windows, Git may end the lines of a vector file with CR LF. */
static void test_neutral_the_line_ends_of_windows_change_nothing(test_context *context) {
    char text[] = "# a comment\r\nname 0011\r\n\r\nlast";
    keep_line_feeds_only(text);
    CHECK(context, strcmp(text, "# a comment\nname 0011\n\nlast") == 0);
}

/* A null `verified` and a null `detail` are accepted, and change neither verdict. */
static void test_neutral_null_outputs_change_nothing(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateful-"));
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, NULL), SHRINCS_OK);
    vector.signature[vector.signature_length - 1u] ^= 1u;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, NULL), SHRINCS_STATEFUL_ROOT_MISMATCH);
}

/* Whatever the caller had there: an empty signature has no value to give. */
static void test_neutral_the_fields_that_a_refusal_does_not_name_are_zero(test_context *context) {
    static const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES] = {0};
    shrincs_error_detail detail;
    memset(&detail, 0xa7, sizeof(detail));
    CHECK_INTEGER(context,
                  shrincs_verify(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, NULL, 0, public_key, sizeof(public_key),
                                 NULL, &detail),
                  SHRINCS_MALFORMED_EMPTY);
    CHECK_INTEGER(context, detail.length_bytes, 0);
    CHECK_INTEGER(context, detail.expected_length_bytes, 0);
    CHECK_INTEGER(context, detail.counter, 0);
    CHECK_INTEGER(context, detail.budget, 0);
    CHECK_INTEGER(context, detail.leaf_index, 0);
    CHECK_INTEGER(context, detail.leaf_depth, 0);
    CHECK_INTEGER(context, detail.shape_byte, 0);
    CHECK_INTEGER(context, detail.depth, 0);
}

#if SIZE_MAX >= UINT64_MAX
/* The longest message has 2^61 - 384 bytes (BIP 363, "Maximum Message Length"). Its length is judged before any byte is
 * read, and the message is nowhere: at the limit, the next check answers, that of an empty signature. */
static void test_breaking_a_message_one_byte_too_long_is_refused_by_the_verifier(test_context *context) {
    static const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES] = {0};
    shrincs_error_detail detail;
    CHECK_INTEGER(context,
                  shrincs_verify(SHRINCS_ENGINE_PORTABLE, NULL, BIP_LONGEST_MESSAGE_BYTES + 1u, NULL, 0, NULL, 0,
                                 public_key, sizeof(public_key), NULL, &detail),
                  SHRINCS_MESSAGE_TOO_LONG);
    CHECK_INTEGER(context, detail.length_bytes, BIP_LONGEST_MESSAGE_BYTES + 1u);
    CHECK_INTEGER(context,
                  shrincs_verify(SHRINCS_ENGINE_PORTABLE, NULL, BIP_LONGEST_MESSAGE_BYTES, NULL, 0, NULL, 0, public_key,
                                 sizeof(public_key), NULL, &detail),
                  SHRINCS_MALFORMED_EMPTY);
}
#endif

static void test_breaking_context_of_256_bytes_is_refused(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateless-"));
    memset(vector.context, 0, 256u);
    vector.context_length = 256u;
    shrincs_error_detail detail;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail), SHRINCS_CONTEXT_TOO_LONG);
    CHECK_INTEGER(context, detail.length_bytes, 256);
}

static void test_breaking_public_key_of_wrong_length_is_refused(test_context *context) {
    static const size_t lengths[3] = {0, 47u, 49u};
    for (size_t i = 0; i < 3u; i++) {
        static shrincs_reference_vector vector;
        CHECK(context, first_vector(&vector, "stateful-"));
        vector.public_key_length = lengths[i];
        shrincs_error_detail detail;
        CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail),
                      SHRINCS_PUBLIC_KEY_LENGTH);
        CHECK_INTEGER(context, detail.length_bytes, lengths[i]);
    }
}

static void test_breaking_empty_signature_is_refused(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateful-"));
    vector.signature_length = 0;
    shrincs_error_detail detail;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail), SHRINCS_MALFORMED_EMPTY);
}

/* Resizes a signature: new bytes are zero. */
static void resize_signature(shrincs_reference_vector *vector, size_t length_bytes) {
    if (length_bytes > vector->signature_length) {
        memset(&vector->signature[vector->signature_length], 0, length_bytes - vector->signature_length);
    }
    vector->signature_length = length_bytes;
}

static void test_breaking_stateless_signature_of_wrong_length_is_refused(test_context *context) {
    static const size_t lengths[3] = {1u, STATELESS_LENGTH - 1u, STATELESS_LENGTH + 1u};
    for (size_t i = 0; i < 3u; i++) {
        static shrincs_reference_vector vector;
        CHECK(context, first_vector(&vector, "stateless-"));
        resize_signature(&vector, lengths[i]);
        shrincs_error_detail detail;
        CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail),
                      SHRINCS_MALFORMED_STATELESS_LENGTH);
        CHECK_INTEGER(context, detail.length_bytes, lengths[i]);
    }
}

static void test_breaking_stateful_signature_outside_the_length_range_is_refused(test_context *context) {
    static const size_t lengths[4] = {1u, STATEFUL_MIN_LENGTH - 1u, STATEFUL_MAX_LENGTH + 1u, STATELESS_LENGTH};
    for (size_t i = 0; i < 4u; i++) {
        static shrincs_reference_vector vector;
        CHECK(context, first_vector(&vector, "stateful-"));
        resize_signature(&vector, lengths[i]);
        shrincs_error_detail detail;
        CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail),
                      SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE);
        CHECK_INTEGER(context, detail.length_bytes, lengths[i]);
    }
}

/* At depth 1 the only indexes are 0 and 1; at depth 9, below 512. */
static void test_breaking_leaf_index_beyond_the_depth_is_refused(test_context *context) {
    static const unsigned indicators[4] = {254u, 254u, 246u, 246u};
    static const size_t index_sizes[4] = {1u, 1u, 2u, 2u};
    static const uint32_t leaf_indexes[4] = {2u, 255u, 512u, 65535u};
    for (size_t i = 0; i < 4u; i++) {
        static shrincs_reference_vector vector;
        CHECK(context, first_vector(&vector, "stateful-"));
        memset(vector.signature, 0, STATEFUL_MIN_LENGTH + 16u * 8u + 1u);
        vector.signature_length = STATEFUL_MIN_LENGTH + 16u * 8u + 1u;
        vector.signature[0] = (unsigned char)indicators[i];
        for (size_t byte = 0; byte < index_sizes[i]; byte++) {
            unsigned shift = (unsigned)(8u * (index_sizes[i] - 1u - byte));
            vector.signature[17u + byte] = (unsigned char)(leaf_indexes[i] >> shift);
        }
        shrincs_error_detail detail;
        CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail),
                      SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE);
        CHECK_INTEGER(context, detail.leaf_depth, 255u - indicators[i]);
        CHECK_INTEGER(context, detail.leaf_index, leaf_indexes[i]);
    }
}

/* One node too many or too few for the depth the indicator gives. */
static void test_breaking_authentication_path_of_wrong_length_is_refused(test_context *context) {
    static shrincs_reference_vector original;
    CHECK(context, first_vector(&original, "stateful-"));
    size_t valid_length = original.signature_length;
    size_t lengths[3] = {valid_length + 16u, valid_length - 16u, valid_length + 1u};
    for (size_t i = 0; i < 3u; i++) {
        static shrincs_reference_vector vector;
        vector = original;
        resize_signature(&vector, lengths[i]);
        shrincs_error_detail detail;
        CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail),
                      SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH);
        CHECK_INTEGER(context, detail.length_bytes, lengths[i]);
        CHECK_INTEGER(context, detail.expected_length_bytes, valid_length);
    }
}

/* Replacing the WOTS+C counter by the first one that misses the constant sum: refused with
 * that counter. */
static void test_breaking_counter_that_misses_the_constant_sum_is_refused(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateful-"));
    size_t counter_offset = vector.signature_length - 16u * (255u - vector.signature[0]) - 514u;
    unsigned valid_counter = ((unsigned)vector.signature[counter_offset] << 8) | vector.signature[counter_offset + 1u];
    int found_rejected = 0;
    for (unsigned counter = 0; counter <= 0xffffu && !found_rejected; counter++) {
        if (counter == valid_counter) {
            continue;
        }
        vector.signature[counter_offset] = (unsigned char)(counter >> 8);
        vector.signature[counter_offset + 1u] = (unsigned char)counter;
        shrincs_error_detail detail;
        shrincs_status status = verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, &detail);
        if (status == SHRINCS_WOTS_C_COUNTER_REJECTED) {
            CHECK_INTEGER(context, detail.counter, counter);
            found_rejected = 1;
        }
    }
    CHECK(context, found_rejected);
}

static void test_breaking_changed_authentication_node_is_refused_by_the_stateful_root(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateful-"));
    vector.signature[vector.signature_length - 1u] ^= 0x01u;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, NULL), SHRINCS_STATEFUL_ROOT_MISMATCH);
}

static void test_breaking_changed_fors_preimage_is_refused_by_the_stateless_root(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateless-"));
    vector.signature[1u + 16u] ^= 0x80u;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, NULL),
                  SHRINCS_STATELESS_ROOT_MISMATCH);
}

/* The context is bound on both paths, and the stateless path also binds sf_root. */
static void test_breaking_other_context_or_other_stateful_root_is_refused_on_the_stateless_path(test_context *context) {
    static shrincs_reference_vector vector;
    CHECK(context, first_vector(&vector, "stateless-"));
    vector.context[vector.context_length] = 0;
    vector.context_length++;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, NULL),
                  SHRINCS_STATELESS_ROOT_MISMATCH);
    CHECK(context, first_vector(&vector, "stateless-"));
    vector.public_key[47] ^= 1u;
    CHECK_INTEGER(context, verify_vector(SHRINCS_ENGINE_PORTABLE, &vector, NULL, NULL),
                  SHRINCS_STATELESS_ROOT_MISMATCH);
}

#endif
