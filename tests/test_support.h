/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Helpers of the tests: the vector files (made by the BIP 363 reference, tests/data/README.md),
 * a seeded generator, and the BIP's cost model.
 */
#ifndef TEST_SHRINCS_SUPPORT_H
#define TEST_SHRINCS_SUPPORT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "support/hex.h"

/* The vector files. The build defines SHRINCS_TEST_DATA_DIRECTORY. */
#define SHRINCS_TEST_REFERENCE_FILE SHRINCS_TEST_DATA_DIRECTORY "/reference-0e04c857.txt"
#define SHRINCS_TEST_SIGNING_FILE SHRINCS_TEST_DATA_DIRECTORY "/signing-0e04c857.txt"
/* Room for the vector files (386 and 82 KiB at 0e04c857). */
#define SHRINCS_TEST_FILE_CAPACITY (1024u * 1024u)
/* The most vectors and the longest fields of the files. */
#define SHRINCS_TEST_MAX_VECTORS 160u
#define SHRINCS_TEST_MAX_MESSAGE_BYTES 2048u
#define SHRINCS_TEST_MAX_FIELDS 9u
#define SHRINCS_TEST_LABEL_BYTES 64u

/* 2^61 - 384, the longest message of BIP 363, written out: a mistake in src/params.h would go unseen in a copy of its
 * formula. */
#define BIP_LONGEST_MESSAGE_BYTES UINT64_C(2305843009213693568)

/* One line of reference-0e04c857.txt: label expected message context public_key signature. */
typedef struct shrincs_reference_vector {
    char label[SHRINCS_TEST_LABEL_BYTES];
    int expected_accepted;
    unsigned char message[SHRINCS_TEST_MAX_MESSAGE_BYTES];
    size_t message_length;
    unsigned char context[SHRINCS_TEST_MAX_MESSAGE_BYTES];
    size_t context_length;
    unsigned char public_key[SHRINCS_TEST_MAX_MESSAGE_BYTES];
    size_t public_key_length;
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES + 64u];
    size_t signature_length;
} shrincs_reference_vector;

/* One line of signing-0e04c857.txt: seed structure counter opt_rand message context
 * secret_key public_key signature. */
typedef struct shrincs_signing_vector {
    unsigned char seed[SHRINCS_SEED_BYTES];
    unsigned char structure[SHRINCS_STRUCTURE_BYTES];
    int has_counter;
    uint64_t counter;
    int has_optional_randomness;
    unsigned char optional_randomness[SHRINCS_OPTIONAL_RANDOMNESS_BYTES];
    unsigned char message[SHRINCS_TEST_MAX_MESSAGE_BYTES];
    size_t message_length;
    unsigned char context[SHRINCS_TEST_MAX_MESSAGE_BYTES];
    size_t context_length;
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length;
} shrincs_signing_vector;

/* Splits one line in place into space-separated fields; returns the count. */
static size_t shrincs_test_split(char *line, char **fields, size_t capacity) {
    size_t count = 0;
    char *cursor = line;
    while (*cursor != '\0' && count < capacity) {
        fields[count] = cursor;
        count++;
        while (*cursor != ' ' && *cursor != '\0') {
            cursor++;
        }
        if (*cursor == ' ') {
            *cursor = '\0';
            cursor++;
        }
    }
    return count;
}

/* Calls `read_line` on every non-comment line of a file; returns the lines read. Without any, or when
 * one cannot be read, it says so and stops the program: a test has nothing to say without its vectors. */
static size_t shrincs_test_for_each_line(const char *path, void *destination,
                                         int (*read_line)(void *destination, size_t index, char **fields,
                                                          size_t field_count)) {
    static char contents[SHRINCS_TEST_FILE_CAPACITY];
    if (!read_text_file(contents, sizeof(contents), path)) {
        contents[0] = '\0';
    }
    size_t index = 0;
    char *line = contents;
    while (*line != '\0' && index < SHRINCS_TEST_MAX_VECTORS) {
        char *line_end = strchr(line, '\n');
        if (line_end != NULL) {
            *line_end = '\0';
        }
        if (line[0] != '#' && line[0] != '\0') {
            char *fields[SHRINCS_TEST_MAX_FIELDS];
            size_t field_count = shrincs_test_split(line, fields, SHRINCS_TEST_MAX_FIELDS);
            if (!read_line(destination, index, fields, field_count)) {
                index = 0;
                break;
            }
            index++;
        }
        if (line_end == NULL) {
            break;
        }
        line = line_end + 1;
    }
    if (index == 0) {
        fprintf(stderr, "no vector read from %s\n", path);
        exit(EXIT_FAILURE);
    }
    return index;
}

static int shrincs_test_read_reference_line(void *destination, size_t index, char **fields, size_t field_count) {
    shrincs_reference_vector *vector = &((shrincs_reference_vector *)destination)[index];
    if (field_count != 6u || strlen(fields[0]) >= SHRINCS_TEST_LABEL_BYTES) {
        return 0;
    }
    strcpy(vector->label, fields[0]);
    vector->expected_accepted = strcmp(fields[1], "1") == 0;
    return hex_decode_string(vector->message, sizeof(vector->message), &vector->message_length, fields[2]) &&
           hex_decode_string(vector->context, sizeof(vector->context), &vector->context_length, fields[3]) &&
           hex_decode_string(vector->public_key, sizeof(vector->public_key), &vector->public_key_length, fields[4]) &&
           hex_decode_string(vector->signature, sizeof(vector->signature), &vector->signature_length, fields[5]);
}

/* Every vector of reference-0e04c857.txt; returns the count. */
static size_t shrincs_test_reference_vectors(shrincs_reference_vector *vectors) {
    return shrincs_test_for_each_line(SHRINCS_TEST_REFERENCE_FILE, vectors, shrincs_test_read_reference_line);
}

/* Decodes a field of an exact length. */
static int shrincs_test_exact_field(unsigned char *bytes, size_t length, const char *field) {
    size_t decoded_length = 0;
    return hex_decode_string(bytes, length, &decoded_length, field) && decoded_length == length;
}

static int shrincs_test_read_signing_line(void *destination, size_t index, char **fields, size_t field_count) {
    shrincs_signing_vector *vector = &((shrincs_signing_vector *)destination)[index];
    if (field_count != 9u) {
        return 0;
    }
    vector->has_counter = strcmp(fields[2], "-") != 0;
    vector->counter = vector->has_counter ? (uint64_t)strtoull(fields[2], NULL, 10) : 0u;
    vector->has_optional_randomness = strcmp(fields[3], "-") != 0;
    if (vector->has_optional_randomness &&
        !shrincs_test_exact_field(vector->optional_randomness, SHRINCS_OPTIONAL_RANDOMNESS_BYTES, fields[3])) {
        return 0;
    }
    return shrincs_test_exact_field(vector->seed, SHRINCS_SEED_BYTES, fields[0]) &&
           shrincs_test_exact_field(vector->structure, SHRINCS_STRUCTURE_BYTES, fields[1]) &&
           hex_decode_string(vector->message, sizeof(vector->message), &vector->message_length, fields[4]) &&
           hex_decode_string(vector->context, sizeof(vector->context), &vector->context_length, fields[5]) &&
           shrincs_test_exact_field(vector->secret_key, SHRINCS_SECRET_KEY_BYTES, fields[6]) &&
           shrincs_test_exact_field(vector->public_key, SHRINCS_PUBLIC_KEY_BYTES, fields[7]) &&
           hex_decode_string(vector->signature, sizeof(vector->signature), &vector->signature_length, fields[8]);
}

/* Every vector of signing-0e04c857.txt. */
static size_t shrincs_test_signing_vectors(shrincs_signing_vector *vectors) {
    return shrincs_test_for_each_line(SHRINCS_TEST_SIGNING_FILE, vectors, shrincs_test_read_signing_line);
}

/* SplitMix64 (Steele, Lea and Flood, OOPSLA 2014): repeatable test randomness. */
static uint64_t shrincs_test_next_random(uint64_t *state) {
    *state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t mixed = *state;
    mixed = (mixed ^ (mixed >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    mixed = (mixed ^ (mixed >> 27)) * UINT64_C(0x94d049bb133111eb);
    return mixed ^ (mixed >> 31);
}

static void shrincs_test_fill_random(unsigned char *bytes, size_t length, uint64_t *state) {
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (unsigned char)shrincs_test_next_random(state);
    }
}

/* Blocks of a SHA-256 message of `length_bytes` bytes, padding included. */
static uint64_t shrincs_test_padded_blocks(size_t length_bytes) {
    return (uint64_t)((length_bytes + 9u + 63u) / 64u);
}

/* The BIP's stateful cost: H_msg_sf inner and outer, H_grind, 240 chain steps, T_sf (9
 * blocks after pk_seed), one H per level ("Performance", "Verification"). */
static uint64_t shrincs_test_stateful_model(size_t message_length, size_t context_length, uint64_t leaf_depth) {
    uint64_t inner = shrincs_test_padded_blocks(16u + 16u + 16u + 9u + 2u + context_length + 16u + message_length);
    uint64_t outer = shrincs_test_padded_blocks(16u + 16u + 32u + 9u);
    uint64_t chain_steps = 32u * 15u - 240u;
    uint64_t t_sf = shrincs_test_padded_blocks(64u + 22u + 512u) - 1u;
    return inner + outer + 1u + chain_steps + t_sf + leaf_depth;
}

/* The BIP's stateless cost without the chain steps (which depend on the digest). */
static uint64_t shrincs_test_stateless_model_without_chains(size_t message_length, size_t context_length) {
    uint64_t inner = shrincs_test_padded_blocks(16u + 16u + 16u + 2u + context_length + 16u + message_length);
    uint64_t outer = shrincs_test_padded_blocks(16u + 16u + 32u + 4u);
    uint64_t fors = 10u * (1u + 13u);
    uint64_t t_k = shrincs_test_padded_blocks(64u + 22u + 160u) - 1u;
    uint64_t per_layer = (shrincs_test_padded_blocks(64u + 22u + 560u) - 1u) + 9u;
    return inner + outer + fors + t_k + 5u * per_layer;
}

/* The reservation of a counter that no record gave, to sign at the counters of the vectors.
 * A signer must never do this: it could use a leaf twice. */
static shrincs_reservation reservation_at(uint64_t counter, const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES]) {
    shrincs_reservation reservation;
    reservation.counter = counter;
    memcpy(reservation.public_key, public_key, SHRINCS_PUBLIC_KEY_BYTES);
    return reservation;
}

/* The engines this build and processor offer: the portable one, then the one on instructions. */
static size_t shrincs_test_engines(shrincs_engine engines[2]) {
    engines[0] = SHRINCS_ENGINE_PORTABLE;
    engines[1] = shrincs_engine_fastest();
    return engines[1] == SHRINCS_ENGINE_PORTABLE ? 1u : 2u;
}

#endif
