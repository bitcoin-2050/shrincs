/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * From hashes to chain and leaf indexes: base_2b, the WOTS-TW checksum, and the WOTS+C
 * constant sum (BIP 363, "base_2b(...)", "WOTS-TW", "WOTS+C").
 */
#ifndef SHRINCS_INDEXES_H
#define SHRINCS_INDEXES_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

#define SHRINCS_INDEX_BITS_PER_BYTE 8u

/* base_2b(x, b, out_len): the leading out_count * bits_per_value bits of `bytes`, as
 * out_count integers of bits_per_value bits (1 to 16), most significant first; missing
 * trailing bits count as zero. */
static void shrincs_base_2b(uint16_t *values, size_t out_count, const unsigned char *bytes, size_t byte_count,
                            unsigned bits_per_value) {
    size_t next_byte = 0;
    uint32_t accumulator = 0;
    unsigned accumulated_bits = 0;
    uint32_t value_mask = (1u << bits_per_value) - 1u;
    for (size_t i = 0; i < out_count; i++) {
        while (accumulated_bits < bits_per_value) {
            uint32_t byte = next_byte < byte_count ? bytes[next_byte] : 0u;
            next_byte++;
            accumulator = (accumulator << SHRINCS_INDEX_BITS_PER_BYTE) | byte;
            accumulated_bits += SHRINCS_INDEX_BITS_PER_BYTE;
        }
        accumulated_bits -= bits_per_value;
        values[i] = (uint16_t)((accumulator >> accumulated_bits) & value_mask);
        accumulator &= (1u << accumulated_bits) - 1u;
    }
}

/* wots_tw_message_to_indexes: the 32 message indexes of a 16-byte message, then the three
 * checksum indexes, most significant first (FIPS 205, Algorithm 7, lines 1-9). */
static void shrincs_wots_tw_message_to_indexes(uint8_t indexes[SHRINCS_WOTS_TW_CHAIN_COUNT],
                                               const unsigned char message[SHRINCS_HASH_SIZE_BYTES]) {
    uint16_t message_indexes[SHRINCS_WOTS_TW_CHAIN_COUNT1];
    shrincs_base_2b(message_indexes, SHRINCS_WOTS_TW_CHAIN_COUNT1, message, SHRINCS_HASH_SIZE_BYTES,
                    SHRINCS_WOTS_TW_CHAIN_BITS);
    uint32_t index_sum = 0;
    for (size_t i = 0; i < SHRINCS_WOTS_TW_CHAIN_COUNT1; i++) {
        index_sum += message_indexes[i];
        indexes[i] = (uint8_t)message_indexes[i];
    }
    /* At most 32 * 15 = 480: never above WOTS_TW_CHECKSUM_MAX. */
    uint32_t checksum = SHRINCS_WOTS_TW_CHECKSUM_MAX - index_sum;
    uint32_t checksum_mask = (1u << SHRINCS_WOTS_TW_CHAIN_BITS) - 1u;
    for (size_t position_from_end = 0; position_from_end < SHRINCS_WOTS_TW_CHAIN_COUNT2; position_from_end++) {
        unsigned shift_bits = (unsigned)(SHRINCS_WOTS_TW_CHAIN_BITS * position_from_end);
        indexes[SHRINCS_WOTS_TW_CHAIN_COUNT - 1u - position_from_end] =
            (uint8_t)((checksum >> shift_bits) & checksum_mask);
    }
}

/* The WOTS+C index set of a grinding hash, if its sum is the constant sum
 * (wots_c_map_digest, after H_grind). Returns 1 and the indexes, or 0. */
static int shrincs_wots_c_constant_sum_indexes(uint8_t indexes[SHRINCS_WOTS_C_CHAIN_COUNT],
                                               const unsigned char grind_hash[SHRINCS_HASH_SIZE_BYTES]) {
    uint16_t values[SHRINCS_WOTS_C_CHAIN_COUNT];
    shrincs_base_2b(values, SHRINCS_WOTS_C_CHAIN_COUNT, grind_hash, SHRINCS_HASH_SIZE_BYTES, SHRINCS_WOTS_C_CHAIN_BITS);
    uint32_t index_sum = 0;
    for (size_t i = 0; i < SHRINCS_WOTS_C_CHAIN_COUNT; i++) {
        index_sum += values[i];
        indexes[i] = (uint8_t)values[i];
    }
    return index_sum == SHRINCS_WOTS_C_CONSTANT_SUM;
}

#endif
