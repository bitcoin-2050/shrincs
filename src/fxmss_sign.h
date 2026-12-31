/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The grinding of the stateful path of the signer (wots_c_grind_to_constant_sum): the counter that a WOTS+C
 * signature carries.
 *
 * Which leaf signs is decided by the state counter, never here: this file grinds for the
 * leaf it is given.
 */
#ifndef SHRINCS_FXMSS_SIGN_H
#define SHRINCS_FXMSS_SIGN_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "engine.h"
#include "indexes.h"
#include "params.h"
#include "tweakable.h"

/* Every grinding counter: 2^16 (the counter is two bytes). */
#define SHRINCS_GRIND_COUNTER_COUNT 65536u

SHRINCS_STATIC_ASSERT(SHRINCS_GRIND_COUNTER_COUNT % SHRINCS_MAX_LANES == 0u, grind_groups_tile_counters);

/*
 * The smallest counter that maps `message_digest` to a constant-sum index set, with that
 * set (wots_c_grind_to_constant_sum). Four counters are hashed at once and checked in
 * increasing order, so the smallest valid one is always the one returned. Returns 0 once
 * all 2^16 counters fail, which the BIP shows practically impossible.
 */
static int shrincs_grind_counter(shrincs_tweakable_hash *hashes, uint16_t *counter,
                                 uint8_t indexes[SHRINCS_WOTS_C_CHAIN_COUNT],
                                 const unsigned char message_digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES],
                                 shrincs_address_prefix leaf) {
    shrincs_address grind_address = shrincs_address_wots_c_grind(leaf);
    shrincs_block blocks[SHRINCS_MAX_LANES];
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_grind_block(&blocks[0], &grind_address, message_digest, 0);
        uint32_t found = 0;
        unsigned char grind_hash[SHRINCS_HASH_SIZE_BYTES] = {0};
        hashes->hashing.compressions +=
            SHRINCS_SIDE_BY_SIDE(hashes, grind)(&hashes->seeded_state, &blocks[0], SHRINCS_WOTS_C_CONSTANT_SUM,
                                                SHRINCS_GRIND_COUNTER_COUNT, &found, grind_hash);
        *counter = (uint16_t)found;
        return shrincs_wots_c_constant_sum_indexes(indexes, grind_hash);
    }
#endif
    shrincs_hash_value grind_hashes[SHRINCS_MAX_LANES];
    for (uint32_t first_counter = 0; first_counter < SHRINCS_GRIND_COUNTER_COUNT; first_counter += SHRINCS_MAX_LANES) {
        for (uint32_t lane = 0; lane < SHRINCS_MAX_LANES; lane++) {
            shrincs_grind_block(&blocks[lane], &grind_address, message_digest, (uint16_t)(first_counter + lane));
        }
        shrincs_hash_blocks(hashes, blocks, SHRINCS_MAX_LANES, grind_hashes);
        for (uint32_t lane = 0; lane < SHRINCS_MAX_LANES; lane++) {
            if (shrincs_wots_c_constant_sum_indexes(indexes, grind_hashes[lane].bytes)) {
                *counter = (uint16_t)(first_counter + lane);
                return 1;
            }
        }
    }
    return 0;
}

#endif
