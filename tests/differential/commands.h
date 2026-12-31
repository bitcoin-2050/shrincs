/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the oracle. Each answers with what the library computes, or with the name of
 * the refusal and its values. The signing commands put `sign-` before the refusals of a message
 * or a context that is too long.
 *
 *   shrincs-verify <engine> <message> <signature> <context> <public key>
 *       ok stateful <leaf_height> <compressions> | ok stateless <compressions>
 *   shrincs-keygen <engine> <seed> <structure>              ok <secret key> <public key> <compressions>
 *   shrincs-sign-stateless <engine> <message> <context> <secret key> <opt_rand|->   ok <signature>
 *   shrincs-sign-stateful <engine> <message> <context> <secret key> <counter> <public key>   ok <signature>
 *   shrincs-secret-key-consistent <engine> <secret key>      ok 1|0
 *   shrincs-public-key <secret key>                          ok <public key>
 *   shrincs-state-create <engine> <secret key>               ok <record>
 *   shrincs-state-reserve <record> <secret key>              ok <record> <counter>
 *   shrincs-sha256 <engine> <message>                        ok <digest>
 *   shrincs-hmac <engine> <key of at most 64 bytes> <message>   ok <tag>
 *   shrincs-compress <engine> <lanes> <states> <blocks>     ok <states>
 *   shrincs-compress-sequence <engine> <state> <blocks>     ok <state>
 *
 * Engines: `portable`, `arm` or `x86` (refused with `error engine-unavailable` when this build or
 * this processor does not offer it). States are 32 bytes (eight big-endian words).
 */
#ifndef DIFFERENTIAL_COMMANDS_H
#define DIFFERENTIAL_COMMANDS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protocol.h"

/* The longest message the oracle accepts in one field. */
#define SHRINCS_ORACLE_MAX_FIELD_BYTES (1024u * 1024u)
/* Bytes of a SHA-256 state in the oracle's fields. */
#define SHRINCS_ORACLE_STATE_BYTES 32u
/* The most blocks of one shrincs-compress-sequence request. */
#define SHRINCS_ORACLE_MAX_SEQUENCE_BLOCKS 64u

/* The name of a status in the protocol. */
static const char *shrincs_status_name(shrincs_status status) {
    switch (status) {
    case SHRINCS_OK:
        return "ok";
    case SHRINCS_MESSAGE_TOO_LONG:
        return "message-too-long";
    case SHRINCS_CONTEXT_TOO_LONG:
        return "context-too-long";
    case SHRINCS_PUBLIC_KEY_LENGTH:
        return "public-key-length";
    case SHRINCS_MALFORMED_EMPTY:
        return "malformed-empty";
    case SHRINCS_MALFORMED_STATELESS_LENGTH:
        return "malformed-stateless-length";
    case SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE:
        return "malformed-stateful-length-out-of-range";
    case SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE:
        return "malformed-leaf-index-out-of-range";
    case SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH:
        return "malformed-stateful-length-mismatch";
    case SHRINCS_WOTS_C_COUNTER_REJECTED:
        return "wots-c-counter-rejected";
    case SHRINCS_STATEFUL_ROOT_MISMATCH:
        return "stateful-root-mismatch";
    case SHRINCS_STATELESS_ROOT_MISMATCH:
        return "stateless-root-mismatch";
    case SHRINCS_INVALID_FXMSS_STRUCTURE:
        return "invalid-fxmss-structure";
    case SHRINCS_SECRET_KEY_LENGTH:
        return "secret-key-length";
    case SHRINCS_RESERVATION_FOR_ANOTHER_KEY:
        return "reservation-for-another-key";
    case SHRINCS_RESERVATION_ALREADY_USED:
        return "reservation-already-used";
    case SHRINCS_STATEFUL_BUDGET_SPENT:
        return "stateful-budget-spent";
    case SHRINCS_WOTS_C_GRIND_EXHAUSTED:
        return "wots-c-grind-exhausted";
    case SHRINCS_STATE_CORRUPT:
        return "state-corrupt";
    case SHRINCS_STATE_ANOTHER_KEY:
        return "state-another-key";
    case SHRINCS_STATE_EXHAUSTED:
        return "state-exhausted";
    case SHRINCS_KEPT_TREES_LENGTH:
        return "kept-trees-length";
    case SHRINCS_KEPT_TREES_OF_ANOTHER_KEY:
        return "kept-trees-of-another-key";
    case SHRINCS_JOB_NOT_RUN:
        return "job-not-run";
    case SHRINCS_BUFFER_TOO_SMALL:
        return "buffer-too-small";
    case SHRINCS_ENGINE_UNAVAILABLE:
        return "engine-unavailable";
    case SHRINCS_COMPUTATION_FAULT:
        return "computation-fault";
    case SHRINCS_INCONSISTENT_SECRET_KEY:
        return "inconsistent-secret-key";
    }
    return "unknown-status";
}

/* Writes the values a status carries. */
static void shrincs_write_status_values(shrincs_status status, const shrincs_error_detail *detail) {
    switch (status) {
    case SHRINCS_MESSAGE_TOO_LONG:
    case SHRINCS_CONTEXT_TOO_LONG:
    case SHRINCS_PUBLIC_KEY_LENGTH:
    case SHRINCS_MALFORMED_STATELESS_LENGTH:
    case SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE:
    case SHRINCS_SECRET_KEY_LENGTH:
        printf(" length_bytes=%llu", (unsigned long long)detail->length_bytes);
        return;
    case SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE:
        printf(" leaf_depth=%u leaf_index=%lu", (unsigned)detail->leaf_depth, (unsigned long)detail->leaf_index);
        return;
    case SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH:
    case SHRINCS_KEPT_TREES_LENGTH:
        printf(" length_bytes=%llu expected_length_bytes=%llu", (unsigned long long)detail->length_bytes,
               (unsigned long long)detail->expected_length_bytes);
        return;
    case SHRINCS_WOTS_C_COUNTER_REJECTED:
    case SHRINCS_STATEFUL_BUDGET_SPENT:
        printf(" counter=%llu", (unsigned long long)detail->counter);
        return;
    case SHRINCS_INVALID_FXMSS_STRUCTURE:
        printf(" shape_byte=%u depth=%u", (unsigned)detail->shape_byte, (unsigned)detail->depth);
        return;
    case SHRINCS_STATE_EXHAUSTED:
        printf(" budget=%llu", (unsigned long long)detail->budget);
        return;
    default:
        return;
    }
}

/* Answers a refused call with its name and its values. */
static void shrincs_answer_error(shrincs_status status, const shrincs_error_detail *detail) {
    printf("error %s", shrincs_status_name(status));
    shrincs_write_status_values(status, detail);
    printf("\n");
}

/* Reads an engine name; answers when it is unknown or unavailable. */
static int shrincs_oracle_engine(shrincs_engine *engine, const oracle_request *request, size_t index) {
    const char *name = request->fields[index];
    if (strcmp(name, "portable") == 0) {
        *engine = SHRINCS_ENGINE_PORTABLE;
        return 1;
    }
    if (strcmp(name, "arm") == 0) {
        *engine = SHRINCS_ENGINE_ARM_SHA2;
    } else if (strcmp(name, "x86") == 0) {
        *engine = SHRINCS_ENGINE_X86_SHA_NI;
    } else if (strcmp(name, "avx2") == 0) {
        *engine = SHRINCS_ENGINE_X86_AVX2;
    } else {
        oracle_bad_request("engine-name");
        return 0;
    }
    if (shrincs_engine_fastest() != *engine) {
        printf("error engine-unavailable\n");
        return 0;
    }
    return 1;
}

/* Static storage for the variable-length fields of one request (single-threaded oracle). */
typedef struct shrincs_oracle_fields {
    unsigned char message[SHRINCS_ORACLE_MAX_FIELD_BYTES];
    size_t message_length;
    unsigned char signature[SHRINCS_ORACLE_MAX_FIELD_BYTES];
    size_t signature_length;
    unsigned char context[SHRINCS_ORACLE_MAX_FIELD_BYTES];
    size_t context_length;
    unsigned char key[SHRINCS_ORACLE_MAX_FIELD_BYTES];
    size_t key_length;
} shrincs_oracle_fields;

static shrincs_oracle_fields shrincs_oracle_storage;

static void shrincs_command_verify(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    if (!oracle_expect_arguments(request, 5u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_bytes(fields->message, sizeof(fields->message), &fields->message_length, request, 2u) ||
        !oracle_field_bytes(fields->signature, sizeof(fields->signature), &fields->signature_length, request, 3u) ||
        !oracle_field_bytes(fields->context, sizeof(fields->context), &fields->context_length, request, 4u) ||
        !oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 5u)) {
        return;
    }
    shrincs_verified verified;
    shrincs_error_detail detail;
    shrincs_status status =
        shrincs_verify(engine, fields->message, fields->message_length, fields->signature, fields->signature_length,
                       fields->context, fields->context_length, fields->key, fields->key_length, &verified, &detail);
    if (status != SHRINCS_OK) {
        shrincs_answer_error(status, &detail);
        return;
    }
    if (verified.kind == SHRINCS_KIND_STATELESS) {
        printf("ok stateless %llu\n", (unsigned long long)verified.compressions);
        return;
    }
    printf("ok stateful %u %llu\n", (unsigned)verified.leaf_height, (unsigned long long)verified.compressions);
}

static void shrincs_command_keygen(const oracle_request *request) {
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    unsigned char seed[SHRINCS_SEED_BYTES];
    unsigned char structure[SHRINCS_STRUCTURE_BYTES];
    if (!oracle_expect_arguments(request, 3u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_exact_bytes(seed, SHRINCS_SEED_BYTES, request, 2u) ||
        !oracle_field_exact_bytes(structure, SHRINCS_STRUCTURE_BYTES, request, 3u)) {
        return;
    }
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    uint64_t compressions = 0;
    shrincs_error_detail detail;
    shrincs_status status =
        shrincs_generate_keys(engine, seed, structure, secret_key, public_key, &compressions, &detail);
    if (status != SHRINCS_OK) {
        shrincs_answer_error(status, &detail);
        return;
    }
    printf("ok");
    oracle_write_hex_field(secret_key, SHRINCS_SECRET_KEY_BYTES);
    oracle_write_hex_field(public_key, SHRINCS_PUBLIC_KEY_BYTES);
    printf(" %llu\n", (unsigned long long)compressions);
}

/* Reads the message, context and secret key fields shared by both signing commands. */
static int shrincs_oracle_signing_fields(shrincs_oracle_fields *fields, const oracle_request *request) {
    return oracle_field_bytes(fields->message, sizeof(fields->message), &fields->message_length, request, 2u) &&
           oracle_field_bytes(fields->context, sizeof(fields->context), &fields->context_length, request, 3u) &&
           oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 4u);
}

static void shrincs_answer_signature(shrincs_status status, const shrincs_error_detail *detail,
                                     const unsigned char *signature, size_t signature_length) {
    if (status != SHRINCS_OK) {
        int is_input_refusal = status == SHRINCS_MESSAGE_TOO_LONG || status == SHRINCS_CONTEXT_TOO_LONG;
        printf("error %s%s", is_input_refusal ? "sign-" : "", shrincs_status_name(status));
        shrincs_write_status_values(status, detail);
        printf("\n");
        return;
    }
    printf("ok");
    oracle_write_hex_field(signature, signature_length);
    printf("\n");
}

static void shrincs_command_sign_stateless(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    if (!oracle_expect_arguments(request, 5u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !shrincs_oracle_signing_fields(fields, request)) {
        return;
    }
    unsigned char optional_randomness[SHRINCS_OPTIONAL_RANDOMNESS_BYTES];
    const unsigned char *randomness = NULL;
    if (strcmp(request->fields[5], "-") != 0) {
        if (!oracle_field_exact_bytes(optional_randomness, SHRINCS_OPTIONAL_RANDOMNESS_BYTES, request, 5u)) {
            return;
        }
        randomness = optional_randomness;
    }
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    shrincs_error_detail detail;
    shrincs_status status = shrincs_sign_stateless(engine, fields->message, fields->message_length, fields->context,
                                                   fields->context_length, fields->key, fields->key_length, randomness,
                                                   signature, sizeof(signature), &signature_length, &detail);
    shrincs_answer_signature(status, &detail, signature, signature_length);
}

static void shrincs_command_sign_stateful(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    unsigned long long counter = 0;
    unsigned char reserved_public_key[SHRINCS_PUBLIC_KEY_BYTES];
    if (!oracle_expect_arguments(request, 6u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !shrincs_oracle_signing_fields(fields, request) || !oracle_field_number(&counter, request, 5u) ||
        !oracle_field_exact_bytes(reserved_public_key, SHRINCS_PUBLIC_KEY_BYTES, request, 6u)) {
        return;
    }
    /* A reservation no record gave: a comparison signs at the counters it is asked for. */
    shrincs_reservation reservation;
    reservation.counter = (uint64_t)counter;
    memcpy(reservation.public_key, reserved_public_key, SHRINCS_PUBLIC_KEY_BYTES);
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    shrincs_error_detail detail;
    shrincs_status status = shrincs_sign_stateful(engine, fields->message, fields->message_length, fields->context,
                                                  fields->context_length, fields->key, fields->key_length, &reservation,
                                                  signature, sizeof(signature), &signature_length, &detail);
    shrincs_answer_signature(status, &detail, signature, signature_length);
}

static void shrincs_command_secret_key_consistent(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    if (!oracle_expect_arguments(request, 2u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 2u)) {
        return;
    }
    int is_consistent = 0;
    shrincs_error_detail detail;
    shrincs_status status =
        shrincs_secret_key_is_consistent(engine, fields->key, fields->key_length, &is_consistent, &detail);
    if (status != SHRINCS_OK) {
        shrincs_answer_error(status, &detail);
        return;
    }
    printf("ok %d\n", is_consistent);
}

static void shrincs_command_public_key(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    if (!oracle_expect_arguments(request, 1u) ||
        !oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 1u)) {
        return;
    }
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    shrincs_error_detail detail;
    shrincs_status status = shrincs_public_key_from_secret_key(fields->key, fields->key_length, public_key, &detail);
    if (status != SHRINCS_OK) {
        shrincs_answer_error(status, &detail);
        return;
    }
    printf("ok");
    oracle_write_hex_field(public_key, SHRINCS_PUBLIC_KEY_BYTES);
    printf("\n");
}

static void shrincs_command_state_create(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    if (!oracle_expect_arguments(request, 2u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 2u)) {
        return;
    }
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    shrincs_error_detail detail;
    shrincs_status status = shrincs_state_record_create(engine, fields->key, fields->key_length, record, &detail);
    if (status != SHRINCS_OK) {
        shrincs_answer_error(status, &detail);
        return;
    }
    printf("ok");
    oracle_write_hex_field(record, SHRINCS_STATE_RECORD_BYTES);
    printf("\n");
}

static void shrincs_command_state_reserve(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    if (!oracle_expect_arguments(request, 2u) ||
        !oracle_field_exact_bytes(record, SHRINCS_STATE_RECORD_BYTES, request, 1u) ||
        !oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 2u)) {
        return;
    }
    shrincs_reservation reservation;
    shrincs_error_detail detail;
    shrincs_status status = shrincs_state_reserve(record, fields->key, fields->key_length, &reservation, &detail);
    if (status != SHRINCS_OK) {
        shrincs_answer_error(status, &detail);
        return;
    }
    printf("ok");
    oracle_write_hex_field(record, SHRINCS_STATE_RECORD_BYTES);
    printf(" %llu\n", (unsigned long long)reservation.counter);
}

static void shrincs_command_sha256(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    if (!oracle_expect_arguments(request, 2u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_bytes(fields->message, sizeof(fields->message), &fields->message_length, request, 2u)) {
        return;
    }
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, engine);
    shrincs_byte_span message = {fields->message, fields->message_length};
    shrincs_sha256_of_parts(&hashing, &message, 1u, digest);
    printf("ok");
    oracle_write_hex_field(digest, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
    printf("\n");
}

static void shrincs_command_hmac(const oracle_request *request) {
    shrincs_oracle_fields *fields = &shrincs_oracle_storage;
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    if (!oracle_expect_arguments(request, 3u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_bytes(fields->key, sizeof(fields->key), &fields->key_length, request, 2u) ||
        !oracle_field_bytes(fields->message, sizeof(fields->message), &fields->message_length, request, 3u)) {
        return;
    }
    if (fields->key_length > SHRINCS_SHA256_BLOCK_SIZE_BYTES) {
        oracle_bad_request("hmac-key-longer-than-a-block");
        return;
    }
    shrincs_block padded_key;
    memset(padded_key.bytes, 0, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    if (fields->key_length > 0) {
        memcpy(padded_key.bytes, fields->key, fields->key_length);
    }
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, engine);
    shrincs_byte_span message = {fields->message, fields->message_length};
    unsigned char tag[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_hmac_sha256(&hashing, &padded_key, &message, 1u, tag);
    printf("ok");
    oracle_write_hex_field(tag, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
    printf("\n");
}

/* Reads a 32-byte state field as eight big-endian words. */
static void shrincs_oracle_state_from_bytes(shrincs_sha256_state *state, const unsigned char *bytes) {
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        const unsigned char *word_bytes = &bytes[SHRINCS_WORD_SIZE_BYTES * word];
        state->words[word] = ((uint32_t)word_bytes[0] << 24) | ((uint32_t)word_bytes[1] << 16) |
                             ((uint32_t)word_bytes[2] << 8) | (uint32_t)word_bytes[3];
    }
}

static void shrincs_oracle_write_state(const shrincs_sha256_state *state) {
    unsigned char bytes[SHRINCS_ORACLE_STATE_BYTES];
    shrincs_state_to_digest(bytes, state);
    oracle_write_hex_field(bytes, SHRINCS_ORACLE_STATE_BYTES);
}

static void shrincs_command_compress(const oracle_request *request) {
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    unsigned long long lane_count = 0;
    unsigned char state_bytes[SHRINCS_MAX_LANES * SHRINCS_ORACLE_STATE_BYTES];
    unsigned char block_bytes[SHRINCS_MAX_LANES * SHRINCS_SHA256_BLOCK_SIZE_BYTES];
    shrincs_block blocks[SHRINCS_MAX_LANES];
    if (!oracle_expect_arguments(request, 4u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_number(&lane_count, request, 2u)) {
        return;
    }
    if (lane_count == 0 || lane_count > SHRINCS_MAX_LANES) {
        oracle_bad_request("lane-count");
        return;
    }
    size_t lanes = (size_t)lane_count;
    if (!oracle_field_exact_bytes(state_bytes, lanes * SHRINCS_ORACLE_STATE_BYTES, request, 3u) ||
        !oracle_field_exact_bytes(block_bytes, lanes * SHRINCS_SHA256_BLOCK_SIZE_BYTES, request, 4u)) {
        return;
    }
    shrincs_sha256_state states[SHRINCS_MAX_LANES];
    for (size_t lane = 0; lane < lanes; lane++) {
        shrincs_oracle_state_from_bytes(&states[lane], &state_bytes[lane * SHRINCS_ORACLE_STATE_BYTES]);
        memcpy(blocks[lane].bytes, &block_bytes[lane * SHRINCS_SHA256_BLOCK_SIZE_BYTES],
               SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    }
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, engine);
    shrincs_compress_lanes(&hashing, states, blocks, lanes);
    printf("ok");
    for (size_t lane = 0; lane < lanes; lane++) {
        shrincs_oracle_write_state(&states[lane]);
    }
    printf("\n");
}

static void shrincs_command_compress_sequence(const oracle_request *request) {
    static shrincs_block blocks[SHRINCS_ORACLE_MAX_SEQUENCE_BLOCKS];
    static unsigned char block_bytes[SHRINCS_ORACLE_MAX_SEQUENCE_BLOCKS * SHRINCS_SHA256_BLOCK_SIZE_BYTES];
    shrincs_engine engine = SHRINCS_ENGINE_PORTABLE;
    unsigned char state_bytes[SHRINCS_ORACLE_STATE_BYTES];
    size_t blocks_length = 0;
    if (!oracle_expect_arguments(request, 3u) || !shrincs_oracle_engine(&engine, request, 1u) ||
        !oracle_field_exact_bytes(state_bytes, SHRINCS_ORACLE_STATE_BYTES, request, 2u) ||
        !oracle_field_bytes(block_bytes, sizeof(block_bytes), &blocks_length, request, 3u)) {
        return;
    }
    if (blocks_length % SHRINCS_SHA256_BLOCK_SIZE_BYTES != 0) {
        oracle_bad_request("whole-blocks");
        return;
    }
    for (size_t block = 0; block < blocks_length / SHRINCS_SHA256_BLOCK_SIZE_BYTES; block++) {
        memcpy(blocks[block].bytes, &block_bytes[block * SHRINCS_SHA256_BLOCK_SIZE_BYTES],
               SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    }
    shrincs_sha256_state state;
    shrincs_oracle_state_from_bytes(&state, state_bytes);
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, engine);
    shrincs_compress_blocks_of(&hashing, &state, blocks, blocks_length / SHRINCS_SHA256_BLOCK_SIZE_BYTES,
                               SHRINCS_PUBLIC_VALUES);
    printf("ok");
    shrincs_oracle_write_state(&state);
    printf("\n");
}

/* One command name and its handler. */
typedef struct shrincs_oracle_command {
    const char *name;
    void (*handle)(const oracle_request *request);
} shrincs_oracle_command;

/* Answers a request; returns 0 when the command is unknown. */
static int shrincs_oracle_handle(const oracle_request *request) {
    static const shrincs_oracle_command commands[] = {
        {"shrincs-verify", shrincs_command_verify},
        {"shrincs-keygen", shrincs_command_keygen},
        {"shrincs-sign-stateless", shrincs_command_sign_stateless},
        {"shrincs-sign-stateful", shrincs_command_sign_stateful},
        {"shrincs-secret-key-consistent", shrincs_command_secret_key_consistent},
        {"shrincs-public-key", shrincs_command_public_key},
        {"shrincs-state-create", shrincs_command_state_create},
        {"shrincs-state-reserve", shrincs_command_state_reserve},
        {"shrincs-sha256", shrincs_command_sha256},
        {"shrincs-hmac", shrincs_command_hmac},
        {"shrincs-compress", shrincs_command_compress},
        {"shrincs-compress-sequence", shrincs_command_compress_sequence},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        if (strcmp(request->fields[0], commands[i].name) == 0) {
            commands[i].handle(request);
            return 1;
        }
    }
    return 0;
}

#endif
