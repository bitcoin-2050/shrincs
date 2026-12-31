/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What protects a signer from its own mistakes: a reservation signs once, a refusal changes
 * nothing it should not, a secret is erased, an engine this build does not know is refused.
 */
#ifndef TEST_RESERVATION_H
#define TEST_RESERVATION_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_support.h"

/* The byte the untouched outputs are filled with. */
#define UNTOUCHED_BYTE 0xa7u

/* A key with a small tree, and its record. */
typedef struct small_signer {
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
} small_signer;

static void make_small_signer(test_context *context, small_signer *signer, unsigned char shape, unsigned char depth) {
    unsigned char seed[SHRINCS_SEED_BYTES];
    memset(seed, 0x2a, sizeof(seed));
    const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {shape, depth};
    CHECK_INTEGER(context,
                  shrincs_generate_keys(shrincs_engine_fastest(), seed, structure, signer->secret_key,
                                        signer->public_key, NULL, NULL),
                  SHRINCS_OK);
    CHECK_INTEGER(context,
                  shrincs_state_record_create(shrincs_engine_fastest(), signer->secret_key, SHRINCS_SECRET_KEY_BYTES,
                                              signer->record, NULL),
                  SHRINCS_OK);
}

static void reserve_next(test_context *context, small_signer *signer, shrincs_reservation *reservation) {
    CHECK_INTEGER(
        context, shrincs_state_reserve(signer->record, signer->secret_key, SHRINCS_SECRET_KEY_BYTES, reservation, NULL),
        SHRINCS_OK);
}

static int every_byte_is(const unsigned char *bytes, size_t length, unsigned char value) {
    for (size_t i = 0; i < length; i++) {
        if (bytes[i] != value) {
            return 0;
        }
    }
    return 1;
}

/* The second signature with one reservation is refused, whatever the message, and gives no
 * byte of a signature. */
static void test_breaking_a_reservation_signs_only_once(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    shrincs_reservation reservation;
    reserve_next(context, &signer, &reservation);
    static const unsigned char messages[2][3] = {{'o', 'n', 'e'}, {'t', 'w', 'o'}};
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(shrincs_engine_fastest(), messages[0], sizeof(messages[0]), NULL, 0,
                                        signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, signature,
                                        sizeof(signature), &signature_length, NULL),
                  SHRINCS_OK);
    CHECK(context, signature_length > 0);
    for (size_t i = 0; i < 2u; i++) {
        memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
        CHECK_INTEGER(context,
                      shrincs_sign_stateful(shrincs_engine_fastest(), messages[i], sizeof(messages[i]), NULL, 0,
                                            signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, signature,
                                            sizeof(signature), &signature_length, NULL),
                      SHRINCS_RESERVATION_ALREADY_USED);
        CHECK_INTEGER(context, signature_length, 0);
        CHECK(context, every_byte_is(signature, sizeof(signature), UNTOUCHED_BYTE));
    }
}

/* A refused context, key length or buffer signs nothing: the same reservation still signs
 * afterwards, and the record has not moved. */
static void test_neutral_refused_inputs_leave_the_reservation_usable(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    shrincs_reservation reservation;
    reserve_next(context, &signer, &reservation);
    shrincs_reservation before = reservation;
    static const unsigned char long_context[256] = {0};
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, 0, long_context, sizeof(long_context),
                                        signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, signature,
                                        sizeof(signature), &signature_length, NULL),
                  SHRINCS_CONTEXT_TOO_LONG);
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, signer.secret_key,
                                        SHRINCS_SECRET_KEY_BYTES - 1u, &reservation, signature, sizeof(signature),
                                        &signature_length, NULL),
                  SHRINCS_SECRET_KEY_LENGTH);
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, signer.secret_key,
                                        SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature) - 1u,
                                        &signature_length, NULL),
                  SHRINCS_BUFFER_TOO_SMALL);
    CHECK_INTEGER(context, reservation.counter, before.counter);
    CHECK_BYTES(context, reservation.public_key, before.public_key, SHRINCS_PUBLIC_KEY_BYTES);
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, signer.secret_key,
                                        SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                        &signature_length, NULL),
                  SHRINCS_OK);
}

/* After a refusal the outputs hold what they held, but the detail and the signature length. */
static void test_neutral_refusals_write_nothing_but_the_detail_and_the_length(test_context *context) {
    unsigned char seed[SHRINCS_SEED_BYTES] = {0};
    static const unsigned char unknown_shape[SHRINCS_STRUCTURE_BYTES] = {9u, 1u};
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    uint64_t compressions = 12u;
    memset(secret_key, (int)UNTOUCHED_BYTE, sizeof(secret_key));
    memset(public_key, (int)UNTOUCHED_BYTE, sizeof(public_key));
    CHECK_INTEGER(context,
                  shrincs_generate_keys(SHRINCS_ENGINE_PORTABLE, seed, unknown_shape, secret_key, public_key,
                                        &compressions, NULL),
                  SHRINCS_INVALID_FXMSS_STRUCTURE);
    CHECK(context, every_byte_is(secret_key, sizeof(secret_key), UNTOUCHED_BYTE));
    CHECK(context, every_byte_is(public_key, sizeof(public_key), UNTOUCHED_BYTE));
    CHECK_INTEGER(context, compressions, 12);
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 34u;
    memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
    /* The key's structure bytes are UNTOUCHED_BYTE too: an unknown shape. */
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, secret_key, sizeof(secret_key),
                                         NULL, signature, sizeof(signature), &signature_length, NULL),
                  SHRINCS_INVALID_FXMSS_STRUCTURE);
    CHECK_INTEGER(context, signature_length, 0);
    CHECK(context, every_byte_is(signature, sizeof(signature), UNTOUCHED_BYTE));
    shrincs_verified verified = {SHRINCS_KIND_STATELESS, 56u, 78u};
    CHECK_INTEGER(context,
                  shrincs_verify(SHRINCS_ENGINE_PORTABLE, NULL, 0, signature, 10u, NULL, 0, public_key,
                                 sizeof(public_key), &verified, NULL),
                  SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE);
    CHECK_INTEGER(context, verified.kind, SHRINCS_KIND_STATELESS);
    CHECK_INTEGER(context, verified.leaf_height, 56);
    CHECK_INTEGER(context, verified.compressions, 78);
}

/* A value that names no engine is refused by each function that takes one. */
static void test_breaking_an_unknown_engine_is_refused_by_every_function(test_context *context) {
    shrincs_engine unknown_engine = (shrincs_engine)7;
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    shrincs_reservation reservation;
    reserve_next(context, &signer, &reservation);
    unsigned char seed[SHRINCS_SEED_BYTES] = {0};
    static const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {0, 1u};
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    int is_consistent = 0;
    CHECK_INTEGER(context, shrincs_generate_keys(unknown_engine, seed, structure, secret_key, public_key, NULL, NULL),
                  SHRINCS_ENGINE_UNAVAILABLE);
    CHECK_INTEGER(context,
                  shrincs_secret_key_is_consistent(unknown_engine, signer.secret_key, SHRINCS_SECRET_KEY_BYTES,
                                                   &is_consistent, NULL),
                  SHRINCS_ENGINE_UNAVAILABLE);
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(unknown_engine, NULL, 0, NULL, 0, signer.secret_key, SHRINCS_SECRET_KEY_BYTES,
                                         NULL, signature, sizeof(signature), &signature_length, NULL),
                  SHRINCS_ENGINE_UNAVAILABLE);
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(unknown_engine, NULL, 0, NULL, 0, signer.secret_key, SHRINCS_SECRET_KEY_BYTES,
                                        &reservation, signature, sizeof(signature), &signature_length, NULL),
                  SHRINCS_ENGINE_UNAVAILABLE);
    CHECK_INTEGER(context,
                  shrincs_verify(unknown_engine, NULL, 0, signature, sizeof(signature), NULL, 0, signer.public_key,
                                 SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL),
                  SHRINCS_ENGINE_UNAVAILABLE);
}

/* From the record to the verifier, on every leaf of a tree of each shape: reserve, sign,
 * verify, and the signature names the leaf of its counter. */
static void test_inverse_every_reserved_leaf_signs_and_verifies(test_context *context) {
    static const unsigned char shapes[2] = {SHRINCS_SHAPE_UNBALANCED, SHRINCS_SHAPE_BALANCED};
    static const unsigned char depths[2] = {3u, 2u};
    /* The heights of the leaves of counters 0 to 3: depths 1, 2, 3 and 3, then 2 everywhere. */
    static const unsigned leaf_heights[2][4] = {{254u, 253u, 252u, 252u}, {253u, 253u, 253u, 253u}};
    for (size_t tree = 0; tree < 2u; tree++) {
        small_signer signer;
        make_small_signer(context, &signer, shapes[tree], depths[tree]);
        for (unsigned char leaf = 0; leaf < 4u; leaf++) {
            shrincs_reservation reservation;
            reserve_next(context, &signer, &reservation);
            CHECK_INTEGER(context, reservation.counter, leaf);
            unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
            size_t signature_length = 0;
            CHECK_INTEGER(context,
                          shrincs_sign_stateful(shrincs_engine_fastest(), &leaf, 1u, NULL, 0, signer.secret_key,
                                                SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                                &signature_length, NULL),
                          SHRINCS_OK);
            shrincs_verified verified;
            CHECK_INTEGER(context,
                          shrincs_verify(shrincs_engine_fastest(), &leaf, 1u, signature, signature_length, NULL, 0,
                                         signer.public_key, SHRINCS_PUBLIC_KEY_BYTES, &verified, NULL),
                          SHRINCS_OK);
            CHECK_INTEGER(context, verified.kind, SHRINCS_KIND_STATEFUL);
            CHECK_INTEGER(context, verified.leaf_height, leaf_heights[tree][leaf]);
        }
        shrincs_reservation past_the_end;
        CHECK_INTEGER(
            context,
            shrincs_state_reserve(signer.record, signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &past_the_end, NULL),
            SHRINCS_STATE_EXHAUSTED);
    }
}

static void test_derived_wiping_zeroes_every_byte_and_no_other(test_context *context) {
    unsigned char bytes[64];
    memset(bytes, (int)UNTOUCHED_BYTE, sizeof(bytes));
    shrincs_wipe(&bytes[8], 48u);
    CHECK(context, every_byte_is(bytes, 8u, UNTOUCHED_BYTE));
    CHECK(context, every_byte_is(&bytes[8], 48u, 0u));
    CHECK(context, every_byte_is(&bytes[56], 8u, UNTOUCHED_BYTE));
}

/* The build defines SHRINCS_TEST_BUILD_VERSION, the version CMake installs. */
static void test_derived_the_header_and_the_build_give_the_same_version(test_context *context) {
    char header_version[32];
    snprintf(header_version, sizeof(header_version), "%d.%d.%d", SHRINCS_VERSION_MAJOR, SHRINCS_VERSION_MINOR,
             SHRINCS_VERSION_PATCH);
    CHECK(context, strcmp(header_version, SHRINCS_TEST_BUILD_VERSION) == 0);
}

/* What a program written in another language needs to make room for a reservation: its size, and an address that
 * suits its counter. */
static void test_derived_a_reservation_has_the_size_and_the_alignment_of_the_header(test_context *context) {
    typedef struct reservation_after_a_byte {
        char byte;
        shrincs_reservation reservation;
    } reservation_after_a_byte;
    CHECK_INTEGER(context, sizeof(shrincs_reservation), SHRINCS_RESERVATION_BYTES);
    CHECK_INTEGER(context, SHRINCS_RESERVATION_ALIGNMENT % offsetof(reservation_after_a_byte, reservation), 0);
}

#endif
