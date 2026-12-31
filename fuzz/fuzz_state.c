/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Fuzzes the state record with libFuzzer. The first byte chooses how the record is made, the
 * others change it. What must hold for any record:
 * - a refused record is left as it was, and gives no reservation;
 * - an accepted one gives its counter, below the budget, and its counter moves by exactly one.
 */
#include "../src/shrincs.c"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* The budget of the key below: depth 200, unbalanced. */
#define FUZZ_TREE_DEPTH 200u
#define FUZZ_BUDGET (FUZZ_TREE_DEPTH + 1u)

static void fuzz_require(int holds) {
    if (!holds) {
        abort();
    }
}

/* A key with made-up roots: the record functions read them and never recompute them. */
static void fuzz_secret_key(unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES]) {
    memset(secret_key, 0x5c, SHRINCS_SECRET_KEY_BYTES);
    secret_key[SHRINCS_STRUCTURE_OFFSET] = SHRINCS_SHAPE_UNBALANCED;
    secret_key[SHRINCS_STRUCTURE_OFFSET + 1u] = FUZZ_TREE_DEPTH;
}

/* Even first byte: a valid record at a counter of the input, then bytes changed by pairs (position,
 * value). Odd: the bytes of the input as they are. */
static void fuzz_record(unsigned char record[SHRINCS_STATE_RECORD_BYTES], const uint8_t *data, size_t size,
                        const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES]) {
    memset(record, 0, SHRINCS_STATE_RECORD_BYTES);
    if ((data[0] & 1u) != 0) {
        size_t copied = size - 1u < SHRINCS_STATE_RECORD_BYTES ? size - 1u : SHRINCS_STATE_RECORD_BYTES;
        memcpy(record, &data[1], copied);
        return;
    }
    uint64_t counter = size > 1u ? data[1] : 0u;
    shrincs_encode_record(record, public_key, counter);
    for (size_t position = 2; position + 1u < size; position += 2u) {
        record[data[position] % SHRINCS_STATE_RECORD_BYTES] ^= data[position + 1u];
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    fuzz_secret_key(secret_key);
    fuzz_require(shrincs_public_key_from_secret_key(secret_key, sizeof(secret_key), public_key, NULL) == SHRINCS_OK);
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    fuzz_record(record, data, size, public_key);
    unsigned char before[SHRINCS_STATE_RECORD_BYTES];
    memcpy(before, record, sizeof(before));
    shrincs_reservation reservation;
    memset(&reservation, 0xee, sizeof(reservation));
    shrincs_reservation untouched = reservation;
    if (shrincs_state_reserve(record, secret_key, sizeof(secret_key), &reservation, NULL) != SHRINCS_OK) {
        fuzz_require(memcmp(record, before, sizeof(record)) == 0);
        fuzz_require(memcmp(&reservation, &untouched, sizeof(reservation)) == 0);
        return 0;
    }
    uint64_t counter_before = 0;
    uint64_t counter_after = 0;
    fuzz_require(shrincs_decode_record(&counter_before, before, public_key) == SHRINCS_OK);
    fuzz_require(shrincs_decode_record(&counter_after, record, public_key) == SHRINCS_OK);
    fuzz_require(reservation.counter == counter_before && counter_before < FUZZ_BUDGET);
    fuzz_require(counter_after == counter_before + 1u);
    return 0;
}
