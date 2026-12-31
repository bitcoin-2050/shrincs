/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Keys, signatures and the state record: the reference's keys and signatures reproduced
 * byte for byte, key generation at the cost of the BIP's table, every refusal with its
 * exact status.
 */
#ifndef TEST_SHRINCS_SIGN_H
#define TEST_SHRINCS_SIGN_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_hashing.h"
#include "test_support.h"

static shrincs_signing_vector signing_vectors[SHRINCS_TEST_MAX_VECTORS];
static size_t signing_vector_count;

static size_t loaded_signing_vectors(void) {
    if (signing_vector_count == 0) {
        signing_vector_count = shrincs_test_signing_vectors(signing_vectors);
    }
    return signing_vector_count;
}

/* The budget of a structure: depth + 1 unbalanced, 2^depth balanced. */
static uint64_t structure_budget(const unsigned char structure[2]) {
    if (structure[0] == SHRINCS_SHAPE_UNBALANCED) {
        return (uint64_t)structure[1] + 1u;
    }
    return (uint64_t)1 << structure[1];
}

/* The same seed and structure give the reference's secret and public keys, on every
 * engine. */
static void test_passing_key_generation_equals_the_reference(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK_INTEGER(context, count, 15);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t i = 0; i < count; i++) {
        for (size_t engine = 0; engine < engine_count; engine++) {
            unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
            unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
            CHECK_INTEGER(context,
                          shrincs_generate_keys(engines[engine], signing_vectors[i].seed, signing_vectors[i].structure,
                                                secret_key, public_key, NULL, NULL),
                          SHRINCS_OK);
            CHECK_BYTES(context, secret_key, signing_vectors[i].secret_key, SHRINCS_SECRET_KEY_BYTES);
            CHECK_BYTES(context, public_key, signing_vectors[i].public_key, SHRINCS_PUBLIC_KEY_BYTES);
        }
    }
}

/* Signs one vector the way shrincs_sign does: stateful on a counter within the budget, else
 * stateless (a counter past the budget falls back). */
static shrincs_status sign_vector(shrincs_engine engine, const shrincs_signing_vector *vector,
                                  unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES], size_t *signature_length) {
    int is_stateful = vector->has_counter && vector->counter < structure_budget(vector->structure);
    if (is_stateful) {
        shrincs_reservation reservation = reservation_at(vector->counter, vector->public_key);
        return shrincs_sign_stateful(engine, vector->message, vector->message_length, vector->context,
                                     vector->context_length, vector->secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation,
                                     signature, SHRINCS_SIGNATURE_MAX_BYTES, signature_length, NULL);
    }
    const unsigned char *randomness = vector->has_optional_randomness ? vector->optional_randomness : NULL;
    return shrincs_sign_stateless(engine, vector->message, vector->message_length, vector->context,
                                  vector->context_length, vector->secret_key, SHRINCS_SECRET_KEY_BYTES, randomness,
                                  signature, SHRINCS_SIGNATURE_MAX_BYTES, signature_length, NULL);
}

/* The same inputs give the reference's signature, byte for byte, on both paths and every
 * engine, and the signature verifies. */
static void test_inverse_our_signatures_equal_the_reference_and_verify(test_context *context) {
    size_t count = loaded_signing_vectors();
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t i = 0; i < count; i++) {
        const shrincs_signing_vector *vector = &signing_vectors[i];
        for (size_t engine = 0; engine < engine_count; engine++) {
            unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
            size_t signature_length = 0;
            CHECK_INTEGER(context, sign_vector(engines[engine], vector, signature, &signature_length), SHRINCS_OK);
            CHECK_INTEGER(context, signature_length, vector->signature_length);
            CHECK_BYTES(context, signature, vector->signature, vector->signature_length);
            CHECK_INTEGER(context,
                          shrincs_verify(engines[engine], vector->message, vector->message_length, signature,
                                         signature_length, vector->context, vector->context_length, vector->public_key,
                                         SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL),
                          SHRINCS_OK);
        }
    }
}

/* Key generation costs what the BIP's "Key Generation" table says, in compressions. */
static void test_derived_key_generation_costs_the_bip_table(test_context *context) {
    static const unsigned char structures[6][2] = {{0, 31}, {0, 255}, {1, 5}, {1, 8}, {1, 10}, {1, 12}};
    static const uint64_t bip_compressions[6] = {309054u, 425982u, 309054u, 425982u, 826878u, 2430462u};
    unsigned char seed[SHRINCS_SEED_BYTES];
    memset(seed, 7, sizeof(seed));
    for (size_t i = 0; i < 6u; i++) {
        unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
        unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
        uint64_t compressions = 0;
        CHECK_INTEGER(context,
                      shrincs_generate_keys(shrincs_engine_fastest(), seed, structures[i], secret_key, public_key,
                                            &compressions, NULL),
                      SHRINCS_OK);
        CHECK_INTEGER(context, compressions - 1u, bip_compressions[i]);
    }
}

/* An unknown shape, a depth of zero, and a balanced depth above 32 are refused with their
 * bytes. */
static void test_breaking_invalid_structures_are_refused(test_context *context) {
    static const unsigned char structures[4][2] = {{2, 5}, {0, 0}, {1, 0}, {1, 33}};
    unsigned char seed[SHRINCS_SEED_BYTES];
    memset(seed, 3, sizeof(seed));
    for (size_t i = 0; i < 4u; i++) {
        unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
        unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
        shrincs_error_detail detail;
        CHECK_INTEGER(
            context,
            shrincs_generate_keys(SHRINCS_ENGINE_PORTABLE, seed, structures[i], secret_key, public_key, NULL, &detail),
            SHRINCS_INVALID_FXMSS_STRUCTURE);
        CHECK_INTEGER(context, detail.shape_byte, structures[i][0]);
        CHECK_INTEGER(context, detail.depth, structures[i][1]);
    }
}

/* The deepest supported trees of each shape are accepted. */
static void test_neutral_extreme_supported_structures_are_accepted(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 0);
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    memcpy(secret_key, signing_vectors[0].secret_key, SHRINCS_SECRET_KEY_BYTES);
    static const unsigned char structures[3][2] = {{0, 255}, {1, 32}, {1, 1}};
    for (size_t i = 0; i < 3u; i++) {
        secret_key[64] = structures[i][0];
        secret_key[65] = structures[i][1];
        unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
        CHECK_INTEGER(context,
                      shrincs_public_key_from_secret_key(secret_key, SHRINCS_SECRET_KEY_BYTES, public_key, NULL),
                      SHRINCS_OK);
    }
}

static void test_breaking_secret_key_of_wrong_length_is_refused(test_context *context) {
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES + 1u];
    memset(secret_key, 0, sizeof(secret_key));
    static const size_t lengths[3] = {0, 81u, 83u};
    for (size_t i = 0; i < 3u; i++) {
        unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
        shrincs_error_detail detail;
        CHECK_INTEGER(context, shrincs_public_key_from_secret_key(secret_key, lengths[i], public_key, &detail),
                      SHRINCS_SECRET_KEY_LENGTH);
        CHECK_INTEGER(context, detail.length_bytes, lengths[i]);
    }
}

/* A key read then written is the same 82 bytes, and it is consistent with its own seed; a
 * changed root is not. */
static void test_inverse_secret_key_read_then_written_is_consistent(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 0);
    const shrincs_signing_vector *vector = &signing_vectors[0];
    shrincs_secret_key key;
    /* Read below even when the key is refused. */
    memset(&key, 0, sizeof(key));
    shrincs_error_detail detail;
    CHECK_INTEGER(context, shrincs_secret_key_read(&key, vector->secret_key, SHRINCS_SECRET_KEY_BYTES, &detail),
                  SHRINCS_OK);
    unsigned char written[SHRINCS_SECRET_KEY_BYTES];
    shrincs_secret_key_write(written, &key);
    CHECK_BYTES(context, written, vector->secret_key, SHRINCS_SECRET_KEY_BYTES);
    int is_consistent = 0;
    CHECK_INTEGER(
        context,
        shrincs_secret_key_is_consistent(SHRINCS_ENGINE_PORTABLE, written, sizeof(written), &is_consistent, NULL),
        SHRINCS_OK);
    CHECK(context, is_consistent);
    written[SHRINCS_SECRET_KEY_BYTES - 1u] ^= 1u;
    CHECK_INTEGER(
        context,
        shrincs_secret_key_is_consistent(SHRINCS_ENGINE_PORTABLE, written, sizeof(written), &is_consistent, NULL),
        SHRINCS_OK);
    CHECK(context, !is_consistent);
}

/* Any bit changed in the two bytes of the structure. One of them makes 2^26 leaves of 2^10, whose check
 * would take minutes, and none is computed: the structure is not the one of our keys. */
static void test_breaking_a_key_of_another_structure_is_refused_without_its_work(test_context *context) {
    const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_BALANCED, 10};
    const unsigned char seed[SHRINCS_SEED_BYTES] = {7};
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    const shrincs_engine engine = shrincs_engine_fastest();
    CHECK_INTEGER(context, shrincs_generate_keys(engine, seed, structure, secret_key, public_key, NULL, NULL),
                  SHRINCS_OK);
    int is_consistent = 0;
    CHECK_INTEGER(
        context,
        shrincs_secret_key_is_consistent_with(engine, structure, secret_key, sizeof(secret_key), &is_consistent, NULL),
        SHRINCS_OK);
    CHECK(context, is_consistent);
    int other_structures = 0;
    for (unsigned bit = 0; bit < 8u * SHRINCS_STRUCTURE_BYTES; ++bit) {
        unsigned char *changed_byte = &secret_key[SHRINCS_STRUCTURE_OFFSET + bit / 8u];
        const unsigned char change = (unsigned char)(1u << (bit % 8u));
        *changed_byte ^= change;
        is_consistent = 1;
        const shrincs_status status = shrincs_secret_key_is_consistent_with(engine, structure, secret_key,
                                                                            sizeof(secret_key), &is_consistent, NULL);
        if (status == SHRINCS_OK) {
            CHECK(context, !is_consistent);
            other_structures += 1;
        } else {
            CHECK_INTEGER(context, status, SHRINCS_INVALID_FXMSS_STRUCTURE);
        }
        *changed_byte ^= change;
    }
    CHECK(context, other_structures > 1);
}

/* A key that nothing has changed, with the depth that is wanted and the other shape. */
static void test_breaking_a_good_key_of_the_other_shape_is_not_the_one_wanted(test_context *context) {
    static const unsigned char structures[2][SHRINCS_STRUCTURE_BYTES] = {{SHRINCS_SHAPE_UNBALANCED, 3},
                                                                         {SHRINCS_SHAPE_BALANCED, 3}};
    const unsigned char seed[SHRINCS_SEED_BYTES] = {7};
    const shrincs_engine engine = shrincs_engine_fastest();
    for (size_t shape = 0; shape < 2u; ++shape) {
        unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
        unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
        CHECK_INTEGER(context,
                      shrincs_generate_keys(engine, seed, structures[shape], secret_key, public_key, NULL, NULL),
                      SHRINCS_OK);
        for (size_t wanted = 0; wanted < 2u; ++wanted) {
            int is_consistent = wanted != shape;
            CHECK_INTEGER(context,
                          shrincs_secret_key_is_consistent_with(engine, structures[wanted], secret_key,
                                                                sizeof(secret_key), &is_consistent, NULL),
                          SHRINCS_OK);
            CHECK_INTEGER(context, is_consistent, wanted == shape);
        }
    }
}

/* The signing refusals: a context of 256 bytes on both paths, a reservation of another key,
 * a counter past the budget, a buffer too small. */
static void test_breaking_signing_refusals_name_their_cause(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 0);
    const shrincs_signing_vector *vector = &signing_vectors[0];
    static unsigned char long_context[256];
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    shrincs_error_detail detail;
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(SHRINCS_ENGINE_PORTABLE, NULL, 0, long_context, 256u, vector->secret_key,
                                         SHRINCS_SECRET_KEY_BYTES, NULL, signature, sizeof(signature),
                                         &signature_length, &detail),
                  SHRINCS_CONTEXT_TOO_LONG);
    CHECK_INTEGER(context, detail.length_bytes, 256);
    shrincs_reservation reservation = reservation_at(0, vector->public_key);
    reservation.public_key[0] ^= 1u;
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, vector->secret_key,
                                        SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                        &signature_length, &detail),
                  SHRINCS_RESERVATION_FOR_ANOTHER_KEY);
    uint64_t budget = structure_budget(vector->structure);
    reservation = reservation_at(budget, vector->public_key);
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, vector->secret_key,
                                        SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                        &signature_length, &detail),
                  SHRINCS_STATEFUL_BUDGET_SPENT);
    CHECK_INTEGER(context, detail.counter, budget);
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(SHRINCS_ENGINE_PORTABLE, NULL, 0, NULL, 0, vector->secret_key,
                                         SHRINCS_SECRET_KEY_BYTES, NULL, signature, sizeof(signature) - 1u,
                                         &signature_length, &detail),
                  SHRINCS_BUFFER_TOO_SMALL);
}

#if SIZE_MAX >= UINT64_MAX
/* The same limit as the verifier (test_verify.h), on both ways of signing. One byte less is refused for its buffer, the
 * next check, and the reservation is left. */
static void test_breaking_a_message_one_byte_too_long_is_refused_by_the_signer(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 0);
    const shrincs_signing_vector *vector = &signing_vectors[0];
    static const struct {
        uint64_t message_length;
        shrincs_status status;
        uint64_t length_bytes;
    } cases[2] = {
        {BIP_LONGEST_MESSAGE_BYTES + 1u, SHRINCS_MESSAGE_TOO_LONG, BIP_LONGEST_MESSAGE_BYTES + 1u},
        {BIP_LONGEST_MESSAGE_BYTES, SHRINCS_BUFFER_TOO_SMALL, 0},
    };
    shrincs_reservation reservation = reservation_at(0, vector->public_key);
    for (size_t i = 0; i < 2u; i++) {
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t signature_length = 0;
        shrincs_error_detail detail;
        CHECK_INTEGER(context,
                      shrincs_sign_stateless(SHRINCS_ENGINE_PORTABLE, NULL, cases[i].message_length, NULL, 0,
                                             vector->secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, signature, 0,
                                             &signature_length, &detail),
                      cases[i].status);
        CHECK_INTEGER(context, detail.length_bytes, cases[i].length_bytes);
        CHECK_INTEGER(context,
                      shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, NULL, cases[i].message_length, NULL, 0,
                                            vector->secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, signature, 0,
                                            &signature_length, &detail),
                      cases[i].status);
        CHECK_INTEGER(context, detail.length_bytes, cases[i].length_bytes);
    }
    CHECK_INTEGER(context, reservation.counter, 0);
}
#endif

/* The record reserves 0, 1, ..., budget - 1, then refuses; its bytes are magic, key, next
 * counter, checksum. */
static void test_passing_state_record_reserves_every_counter_once(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 0);
    const shrincs_signing_vector *vector = &signing_vectors[0];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    CHECK_INTEGER(context,
                  shrincs_state_record_create(shrincs_engine_fastest(), vector->secret_key, SHRINCS_SECRET_KEY_BYTES,
                                              record, NULL),
                  SHRINCS_OK);
    uint64_t budget = structure_budget(vector->structure);
    for (uint64_t expected = 0; expected < budget; expected++) {
        shrincs_reservation reservation;
        CHECK_INTEGER(context,
                      shrincs_state_reserve(record, vector->secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, NULL),
                      SHRINCS_OK);
        CHECK_INTEGER(context, reservation.counter, expected);
        CHECK_BYTES(context, reservation.public_key, vector->public_key, SHRINCS_PUBLIC_KEY_BYTES);
    }
    shrincs_reservation spent;
    shrincs_error_detail detail;
    CHECK_INTEGER(context, shrincs_state_reserve(record, vector->secret_key, SHRINCS_SECRET_KEY_BYTES, &spent, &detail),
                  SHRINCS_STATE_EXHAUSTED);
    CHECK_INTEGER(context, detail.budget, budget);
}

/* The record's layout, byte for byte: SHRSTAT1, the public key, the next counter
 * big-endian, and the SHA-256 of the 64 bytes before it. */
static void test_derived_state_record_layout(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 0);
    const shrincs_signing_vector *vector = &signing_vectors[0];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    CHECK_INTEGER(context,
                  shrincs_state_record_create(shrincs_engine_fastest(), vector->secret_key, SHRINCS_SECRET_KEY_BYTES,
                                              record, NULL),
                  SHRINCS_OK);
    CHECK_BYTES(context, record, (const unsigned char *)"SHRSTAT1", 8u);
    CHECK_BYTES(context, &record[8], vector->public_key, SHRINCS_PUBLIC_KEY_BYTES);
    static const unsigned char zero_counter[8] = {0};
    CHECK_BYTES(context, &record[56], zero_counter, 8u);
    unsigned char checksum[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    digest_with(SHRINCS_ENGINE_PORTABLE, record, 64u, checksum);
    CHECK_BYTES(context, &record[64], checksum, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
}

/* A damaged record, or the record of another key, is refused and left unchanged. */
static void test_breaking_damaged_or_foreign_records_are_refused(test_context *context) {
    size_t count = loaded_signing_vectors();
    CHECK(context, count > 1u);
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    CHECK_INTEGER(context,
                  shrincs_state_record_create(shrincs_engine_fastest(), signing_vectors[0].secret_key,
                                              SHRINCS_SECRET_KEY_BYTES, record, NULL),
                  SHRINCS_OK);
    for (size_t byte = 0; byte < SHRINCS_STATE_RECORD_BYTES; byte += 7u) {
        unsigned char damaged[SHRINCS_STATE_RECORD_BYTES];
        memcpy(damaged, record, sizeof(damaged));
        damaged[byte] ^= 0x10u;
        unsigned char before[SHRINCS_STATE_RECORD_BYTES];
        memcpy(before, damaged, sizeof(before));
        shrincs_reservation reservation;
        CHECK_INTEGER(
            context,
            shrincs_state_reserve(damaged, signing_vectors[0].secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, NULL),
            SHRINCS_STATE_CORRUPT);
        CHECK_BYTES(context, damaged, before, SHRINCS_STATE_RECORD_BYTES);
    }
    shrincs_reservation reservation;
    CHECK_INTEGER(
        context,
        shrincs_state_reserve(record, signing_vectors[1].secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, NULL),
        SHRINCS_STATE_ANOTHER_KEY);
}

/* What the library answers when an engine is asked for. An empty signature stops the call before any
 * hash, so that no instruction of the engine runs. */
static shrincs_status status_with_engine(shrincs_engine engine) {
    static const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES] = {0};
    return shrincs_verify(engine, NULL, 0, NULL, 0, NULL, 0, public_key, sizeof(public_key), NULL, NULL);
}

/* The name of an engine, as SHRINCS_TEST_EXPECTED_ENGINE gives it. */
static const char *engine_name(shrincs_engine engine) {
    switch (engine) {
    case SHRINCS_ENGINE_ARM_SHA2:
        return "arm";
    case SHRINCS_ENGINE_X86_SHA_NI:
        return "x86";
    case SHRINCS_ENGINE_X86_AVX2:
        return "avx2";
    case SHRINCS_ENGINE_PORTABLE:
        break;
    }
    return "portable";
}

/* A detection that never finds the instructions gives the right signatures, slowly. Whoever runs the
 * tests on a processor they know says so in SHRINCS_TEST_EXPECTED_ENGINE: `arm`, `x86`, `avx2` or `portable`.
 * Without it, the test asks for the same answer twice and no more. */
static void test_passing_the_engine_of_a_known_processor_is_detected(test_context *context) {
    const char *expected = getenv("SHRINCS_TEST_EXPECTED_ENGINE");
    const char *detected = engine_name(shrincs_engine_fastest());
    CHECK(context, strcmp(detected, engine_name(shrincs_engine_fastest())) == 0);
    if (expected != NULL) {
        CHECK(context, strcmp(detected, expected) == 0);
    }
}

/* An engine on instructions exists exactly in the builds that compile it, and is the fastest one
 * exactly on a processor that has them; a build without it refuses the engine instead of running
 * unknown instructions. */
static void test_derived_engine_availability_follows_the_build(test_context *context) {
    CHECK_INTEGER(context, status_with_engine(SHRINCS_ENGINE_PORTABLE), SHRINCS_MALFORMED_EMPTY);
    CHECK_INTEGER(context, status_with_engine(SHRINCS_ENGINE_ARM_SHA2),
                  SHRINCS_HAS_ARM_LANES ? SHRINCS_MALFORMED_EMPTY : SHRINCS_ENGINE_UNAVAILABLE);
    CHECK_INTEGER(context, status_with_engine(SHRINCS_ENGINE_X86_SHA_NI),
                  SHRINCS_HAS_X86_LANES ? SHRINCS_MALFORMED_EMPTY : SHRINCS_ENGINE_UNAVAILABLE);
    CHECK_INTEGER(context, status_with_engine(SHRINCS_ENGINE_X86_AVX2),
                  SHRINCS_HAS_AVX2_LANES ? SHRINCS_MALFORMED_EMPTY : SHRINCS_ENGINE_UNAVAILABLE);
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    shrincs_engine without_sha2 = SHRINCS_ENGINE_PORTABLE;
#if SHRINCS_HAS_AVX2_LANES
    without_sha2 = shrincs_avx2_lanes_detected() ? SHRINCS_ENGINE_X86_AVX2 : SHRINCS_ENGINE_PORTABLE;
#endif
    CHECK_INTEGER(context, shrincs_engine_fastest(),
                  shrincs_instruction_engine_detected() ? SHRINCS_INSTRUCTION_ENGINE : without_sha2);
#else
    CHECK_INTEGER(context, shrincs_engine_fastest(), SHRINCS_ENGINE_PORTABLE);
#endif
}

#endif
