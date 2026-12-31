/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The state record of the stateful path, and the rule that protects it: store, then sign
 * (BIP 363, "On Managing State"; docs/state.md, "Store-then-Sign").
 *
 * The record is 96 bytes: the magic SHRSTAT1, the public key, the next counter big-endian, and
 * the SHA-256 of the three as a checksum. The BIP does not define a record: this format is this
 * library's own.
 *
 * This file does no input/output: the record lives in the caller's buffer, and the caller
 * stores it durably between shrincs_state_reserve and the signature.
 */
#ifndef SHRINCS_STATE_H
#define SHRINCS_STATE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "engine.h"
#include "params.h"
#include "sha256_stream.h"

/* The record's first bytes: its format and version. */
#define SHRINCS_RECORD_MAGIC_SIZE_BYTES 8u
static const unsigned char SHRINCS_RECORD_MAGIC[SHRINCS_RECORD_MAGIC_SIZE_BYTES] = {'S', 'H', 'R', 'S',
                                                                                    'T', 'A', 'T', '1'};
/* Offsets of the record's fields. */
#define SHRINCS_RECORD_PUBLIC_KEY_OFFSET SHRINCS_RECORD_MAGIC_SIZE_BYTES
#define SHRINCS_RECORD_COUNTER_OFFSET (SHRINCS_RECORD_PUBLIC_KEY_OFFSET + SHRINCS_PUBLIC_KEY_SIZE_BYTES)
#define SHRINCS_RECORD_COUNTER_SIZE_BYTES 8u
#define SHRINCS_RECORD_CHECKSUM_OFFSET (SHRINCS_RECORD_COUNTER_OFFSET + SHRINCS_RECORD_COUNTER_SIZE_BYTES)
#define SHRINCS_RECORD_SIZE_BYTES (SHRINCS_RECORD_CHECKSUM_OFFSET + SHRINCS_SHA256_DIGEST_SIZE_BYTES)

SHRINCS_STATIC_ASSERT(SHRINCS_RECORD_SIZE_BYTES == SHRINCS_STATE_RECORD_BYTES, record_size_matches_header);

/* Magic, public key, next counter, and the SHA-256 of the three. The checksum always runs
 * on the portable engine, so that reading a record asks nothing of the processor. */
static void shrincs_encode_record(unsigned char record[SHRINCS_RECORD_SIZE_BYTES],
                                  const unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES],
                                  uint64_t next_counter) {
    memcpy(record, SHRINCS_RECORD_MAGIC, SHRINCS_RECORD_MAGIC_SIZE_BYTES);
    memcpy(&record[SHRINCS_RECORD_PUBLIC_KEY_OFFSET], public_key, SHRINCS_PUBLIC_KEY_SIZE_BYTES);
    shrincs_write_be64(&record[SHRINCS_RECORD_COUNTER_OFFSET], next_counter);
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, SHRINCS_ENGINE_PORTABLE);
    shrincs_byte_span checksummed = {record, SHRINCS_RECORD_CHECKSUM_OFFSET};
    shrincs_sha256_of_parts(&hashing, &checksummed, 1u, &record[SHRINCS_RECORD_CHECKSUM_OFFSET]);
}

/* Reads a record's next counter after checking it: re-encoding writes the magic and recomputes the
 * checksum, so one comparison checks every field. Returns SHRINCS_STATE_CORRUPT or
 * SHRINCS_STATE_ANOTHER_KEY on failure. */
static shrincs_status shrincs_decode_record(uint64_t *next_counter,
                                            const unsigned char record[SHRINCS_RECORD_SIZE_BYTES],
                                            const unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES]) {
    uint64_t counter = 0;
    for (size_t i = 0; i < SHRINCS_RECORD_COUNTER_SIZE_BYTES; i++) {
        counter = (counter << 8) | record[SHRINCS_RECORD_COUNTER_OFFSET + i];
    }
    unsigned char expected[SHRINCS_RECORD_SIZE_BYTES];
    shrincs_encode_record(expected, &record[SHRINCS_RECORD_PUBLIC_KEY_OFFSET], counter);
    if (memcmp(expected, record, SHRINCS_RECORD_SIZE_BYTES) != 0) {
        return SHRINCS_STATE_CORRUPT;
    }
    if (memcmp(&record[SHRINCS_RECORD_PUBLIC_KEY_OFFSET], public_key, SHRINCS_PUBLIC_KEY_SIZE_BYTES) != 0) {
        return SHRINCS_STATE_ANOTHER_KEY;
    }
    *next_counter = counter;
    return SHRINCS_OK;
}

#endif
