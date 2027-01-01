/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Can someone without the key change a signature into another one that is accepted too? This program takes the 15
 * signatures that the reference of BIP 363 made (tests/data), and changes what can be changed in each:
 *
 *   - every bit;
 *   - the first byte, to every other value: the height of the leaf, or the mark of a signature without a state;
 *   - with a state, the counter, to its 65,535 other values, and the index of the leaf, to every other value of one byte, or
 *     to the first 65,536 of two bytes or more;
 *   - the length: up to 64 bytes less, and one byte more.
 *
 * Each changed signature is verified by the portable engine, then by the fastest one of this processor. None may be
 * accepted, and the two must agree. This proves nothing about the changes that are not tried.
 *
 *   cmake -B build && cmake --build build --target changed_signatures && build/tests/changed_signatures
 *
 * Usage: changed_signatures             every change, in a few minutes
 *        changed_signatures <number>    one change out of this number, for the tests of every day
 *        changed_signatures control     with verifiers that forget some bytes, which must be noticed
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shrincs.h"
#include "test_support.h"

/* A signature with a state, in the order of its bytes: the height of the leaf, 16 random bytes, the index of the leaf on
 * as many bytes as its depth needs, then the counter on two. */
#define STATELESS_MARK 255u
#define INDEX_OFFSET 17u
#define LONGEST_INDEX_BITS 32u
#define VALUES_OF_TWO_BYTES 65536u
#define VALUES_OF_A_BYTE 256u
#define MOST_BYTES_LESS 64u

#define COUNTER_BYTES 2u

/* For the controls: bytes that a verifier forgets to look at. It takes those of the true signature in their place. */
typedef struct forgotten_bytes {
    size_t offset;
    size_t length;
    /* The engines from this one on forget them; those before it do not. */
    size_t first_engine;
} forgotten_bytes;

typedef struct trial {
    forgotten_bytes forgotten;
    shrincs_engine engines[2];
    size_t engine_count;
    /* One change out of this number is tried. */
    uint64_t one_in;
    uint64_t change_count;
    uint64_t tried_count;
    uint64_t accepted_count;
    uint64_t disagreement_count;
    const shrincs_signing_vector *vector;
    /* The signature of the vector, where the changes are made and undone; one byte more than the longest. */
    unsigned char changed[SHRINCS_SIGNATURE_MAX_BYTES + 1u];
} trial;

static int is_accepted(const trial *current, size_t engine, const unsigned char *signature, size_t signature_length) {
    const shrincs_signing_vector *vector = current->vector;
    const forgotten_bytes *forgotten = &current->forgotten;
    unsigned char verified[SHRINCS_SIGNATURE_MAX_BYTES + 1u];
    memcpy(verified, signature, signature_length);
    if (engine >= forgotten->first_engine && signature_length == vector->signature_length) {
        memcpy(&verified[forgotten->offset], &vector->signature[forgotten->offset], forgotten->length);
    }
    return shrincs_verify(current->engines[engine], vector->message, vector->message_length, verified, signature_length,
                          vector->context, vector->context_length, vector->public_key, sizeof(vector->public_key), NULL,
                          NULL) == SHRINCS_OK;
}

/* Verifies what the trial holds now, unless it is the signature itself. */
static void try_change(trial *current, size_t length) {
    const shrincs_signing_vector *vector = current->vector;
    if (length == vector->signature_length && memcmp(current->changed, vector->signature, length) == 0) {
        return;
    }
    current->change_count++;
    if (current->change_count % current->one_in != 0) {
        return;
    }
    size_t accepting_engines = 0;
    for (size_t i = 0; i < current->engine_count; i++) {
        accepting_engines += is_accepted(current, i, current->changed, length) ? 1u : 0u;
    }
    current->tried_count++;
    current->accepted_count += accepting_engines > 0 ? 1u : 0u;
    current->disagreement_count += accepting_engines % current->engine_count != 0 ? 1u : 0u;
}

static void change_every_bit(trial *current) {
    for (size_t bit = 0; bit < 8u * current->vector->signature_length; bit++) {
        unsigned char mask = (unsigned char)(1u << (bit % 8u));
        current->changed[bit / 8u] ^= mask;
        try_change(current, current->vector->signature_length);
        current->changed[bit / 8u] ^= mask;
    }
}

/* Gives `value_count` values, from zero, to a number of `size` bytes in the signature, the first byte weighing the most. */
static void change_number(trial *current, size_t offset, size_t size, uint32_t value_count) {
    for (uint32_t value = 0; value < value_count; value++) {
        for (size_t i = 0; i < size; i++) {
            size_t weight = size - 1u - i;
            current->changed[offset + i] = weight < sizeof(value) ? (unsigned char)(value >> (8u * weight)) : 0u;
        }
        try_change(current, current->vector->signature_length);
    }
    memcpy(&current->changed[offset], &current->vector->signature[offset], size);
}

/* The bytes of the index of the leaf, or 0 without a state. */
static size_t index_bytes(const shrincs_signing_vector *vector) {
    unsigned depth = STATELESS_MARK - vector->signature[0];
    unsigned index_bits = depth < LONGEST_INDEX_BITS ? depth : LONGEST_INDEX_BITS;
    return (index_bits + 7u) / 8u;
}

static uint32_t index_value_count(const shrincs_signing_vector *vector) {
    return index_bytes(vector) == 1u ? VALUES_OF_A_BYTE : VALUES_OF_TWO_BYTES;
}

static void change_index(trial *current) {
    size_t size = index_bytes(current->vector);
    if (size > 0) {
        change_number(current, INDEX_OFFSET, size, index_value_count(current->vector));
    }
}

static void change_counter(trial *current) {
    size_t size = index_bytes(current->vector);
    if (size > 0) {
        change_number(current, INDEX_OFFSET + size, COUNTER_BYTES, VALUES_OF_TWO_BYTES);
    }
}

static void change_first_byte(trial *current) {
    change_number(current, 0, 1u, VALUES_OF_A_BYTE);
}

static void change_length(trial *current) {
    size_t length = current->vector->signature_length;
    for (size_t missing = 1; missing <= MOST_BYTES_LESS; missing++) {
        try_change(current, length - missing);
    }
    current->changed[length] = 0;
    try_change(current, length + 1u);
    current->changed[length] = UINT8_MAX;
    try_change(current, length + 1u);
}

/* How many changes a signature has, from its length and its depth alone: a kind of change that was left out would be
 * missing here. The values of a number are one less when its own is among them. */
static uint64_t expected_change_count(const shrincs_signing_vector *vector) {
    uint64_t count = 8u * (uint64_t)vector->signature_length + (VALUES_OF_A_BYTE - 1u) + MOST_BYTES_LESS + 2u;
    size_t size = index_bytes(vector);
    if (size == 0) {
        return count;
    }
    uint32_t index = 0;
    for (size_t i = 0; i < size; i++) {
        index = (index << 8u) | vector->signature[INDEX_OFFSET + i];
    }
    count += index_value_count(vector) - (index < index_value_count(vector) ? 1u : 0u);
    return count + (VALUES_OF_TWO_BYTES - 1u);
}

/* Every change of one signature. Returns 0, and says why, if one was left out, or not undone before the next kind. */
static int change_signature(trial *current, const shrincs_signing_vector *vector) {
    static void (*const KINDS_OF_CHANGES[])(trial *) = {change_every_bit, change_first_byte, change_index,
                                                        change_counter, change_length};
    uint64_t count_before = current->change_count;
    current->vector = vector;
    memcpy(current->changed, vector->signature, vector->signature_length);
    for (size_t i = 0; i < current->engine_count; i++) {
        if (!is_accepted(current, i, vector->signature, vector->signature_length)) {
            fprintf(stderr, "changed_signatures: a signature of the reference is refused\n");
            return 0;
        }
    }
    for (size_t i = 0; i < sizeof(KINDS_OF_CHANGES) / sizeof(KINDS_OF_CHANGES[0]); i++) {
        KINDS_OF_CHANGES[i](current);
        if (memcmp(current->changed, vector->signature, vector->signature_length) != 0) {
            fprintf(stderr, "changed_signatures: a change was not undone\n");
            return 0;
        }
    }
    if (current->change_count - count_before != expected_change_count(vector)) {
        fprintf(stderr, "changed_signatures: %llu changes instead of %llu\n",
                (unsigned long long)(current->change_count - count_before),
                (unsigned long long)expected_change_count(vector));
        return 0;
    }
    return 1;
}

static int try_every_vector(trial *current, const shrincs_signing_vector *vectors, size_t vector_count) {
    for (size_t i = 0; i < vector_count; i++) {
        uint64_t tried_before = current->tried_count;
        uint64_t accepted_before = current->accepted_count;
        if (!change_signature(current, &vectors[i])) {
            return EXIT_FAILURE;
        }
        printf("a signature of %4u bytes, %s a state: %7llu changes tried, %llu accepted\n",
               (unsigned)vectors[i].signature_length, index_bytes(&vectors[i]) == 0 ? "without" : "with",
               (unsigned long long)(current->tried_count - tried_before),
               (unsigned long long)(current->accepted_count - accepted_before));
        fflush(stdout);
    }
    printf("%llu changed signatures verified by %u engines: %llu accepted, %llu disagreements\n",
           (unsigned long long)current->tried_count, (unsigned)current->engine_count,
           (unsigned long long)current->accepted_count, (unsigned long long)current->disagreement_count);
    return current->tried_count > 0 && current->accepted_count == 0 && current->disagreement_count == 0 ? EXIT_SUCCESS
                                                                                                        : EXIT_FAILURE;
}

/* One control: the changes that a verifier with this fault accepts are all seen, and no other. */
static int notices(const char *fault, forgotten_bytes forgotten, const shrincs_signing_vector *vector,
                   uint64_t expected_accepted, uint64_t expected_disagreements) {
    static trial current;
    memset(&current, 0, sizeof(current));
    current.forgotten = forgotten;
    /* Two engines on every processor, for the fault that only the second one has. */
    current.engine_count = 2u;
    current.engines[0] = SHRINCS_ENGINE_PORTABLE;
    current.engines[1] = shrincs_engine_fastest();
    current.one_in = 1u;
    if (!change_signature(&current, vector)) {
        return 0;
    }
    printf("%s: %llu accepted, %llu expected; %llu disagreements, %llu expected\n", fault,
           (unsigned long long)current.accepted_count, (unsigned long long)expected_accepted,
           (unsigned long long)current.disagreement_count, (unsigned long long)expected_disagreements);
    return current.accepted_count == expected_accepted && current.disagreement_count == expected_disagreements;
}

static int try_the_controls(const shrincs_signing_vector *vector) {
    const forgotten_bytes last_byte = {vector->signature_length - 1u, 1u, 0};
    const forgotten_bytes last_byte_of_one_engine = {vector->signature_length - 1u, 1u, 1u};
    const forgotten_bytes index = {INDEX_OFFSET, index_bytes(vector), 0};
    const forgotten_bytes counter = {INDEX_OFFSET + index_bytes(vector), COUNTER_BYTES, 0};
    const uint64_t index_changes = index_value_count(vector) - 1u + 8u * index_bytes(vector);
    /* Its 65,535 other values, and its 16 bits. */
    const uint64_t counter_changes = VALUES_OF_TWO_BYTES - 1u + 8u * COUNTER_BYTES;
    int are_noticed = notices("both engines forget the last byte", last_byte, vector, 8u, 0);
    are_noticed &= notices("one engine forgets the last byte", last_byte_of_one_engine, vector, 8u, 8u);
    are_noticed &= notices("both engines forget the index of the leaf", index, vector, index_changes, 0);
    are_noticed &= notices("both engines forget the counter", counter, vector, counter_changes, 0);
    return are_noticed ? EXIT_SUCCESS : EXIT_FAILURE;
}

/* A whole number from 1, or 0 for anything else. */
static uint64_t parse_one_in(const char *text) {
    char *end = NULL;
    unsigned long long number = strtoull(text, &end, 10);
    return text[0] >= '0' && text[0] <= '9' && *end == '\0' ? (uint64_t)number : 0u;
}

int main(int argument_count, char **arguments) {
    static shrincs_signing_vector vectors[SHRINCS_TEST_MAX_VECTORS];
    static trial current;
    size_t vector_count = shrincs_test_signing_vectors(vectors);
    if (vector_count == 0) {
        fprintf(stderr, "changed_signatures: %s cannot be read\n", SHRINCS_TEST_SIGNING_FILE);
        return EXIT_FAILURE;
    }
    current.engine_count = shrincs_test_engines(current.engines);
    current.one_in = 1u;
    if (argument_count == 2 && strcmp(arguments[1], "control") == 0) {
        return try_the_controls(&vectors[0]);
    }
    if (argument_count == 2) {
        current.one_in = parse_one_in(arguments[1]);
    }
    if (argument_count > 2 || current.one_in == 0) {
        fprintf(stderr, "usage: changed_signatures [one change out of this number | control]\n");
        return EXIT_FAILURE;
    }
    return try_every_vector(&current, vectors, vector_count);
}
