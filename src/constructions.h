/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What the constructions on instructions have in common, whatever the processor (arm_tweakable.h, x86_tweakable.h):
 * the addresses that they are given, and the order in which the chains of a key are walked. Nothing here is compiled
 * without one of them.
 */
#ifndef SHRINCS_CONSTRUCTIONS_H
#define SHRINCS_CONSTRUCTIONS_H

#include "sha256_arm_lanes.h"
#include "sha256_x86_lanes.h"

#if SHRINCS_HAS_ARM_LANES || SHRINCS_HAS_X86_LANES

#include <stddef.h>
#include <stdint.h>

#include "address.h"
#include "params.h"
#include "sha256_stream.h"

/* A message is not aligned on words: an address ends in the middle of one, and what follows it goes on from
 * there. */
#define SHRINCS_HALF_WORD_BITS 16
/* The most chains of a key. */
#define SHRINCS_MAX_KEY_CHAINS SHRINCS_WOTS_TW_CHAIN_COUNT
/* The values of a chain: one more than the steps of its longest walk. */
#define SHRINCS_CHAIN_LENGTH (SHRINCS_WOTS_TW_CHAIN_LAST_INDEX + 1u)
/* The least padding of a message: the byte 0x80 and the length (FIPS 180-4, section 5.1.1). */
#define SHRINCS_LEAST_PADDING_BYTES (1u + SHRINCS_LENGTH_FIELD_SIZE_BYTES)
/* The values that a FORS signature holds of each tree: the secret of a leaf, then one node for each level. */
#define SHRINCS_FORS_LEVELS (SHRINCS_SPHX_FORS_HEIGHT + 1u)

/* The addresses of a key that the signer computes, each with chain 0. */
typedef struct shrincs_key_addresses {
    shrincs_address secrets;
    shrincs_address chains;
    shrincs_address public_key;
} shrincs_key_addresses;

/* The order of a walk: the chains sorted by the steps that they make, longest walks first, so that those still
 * walking at any step are always the first ones. */
typedef struct shrincs_walk_order {
    /* For each number of steps, how many chains make at least that many: also the place after the last of them. */
    size_t walking_counts[SHRINCS_CHAIN_LENGTH + 1u];
    uint8_t places[SHRINCS_MAX_KEY_CHAINS];
} shrincs_walk_order;

/* The place of each chain: after those that make more steps, and after those of its length that come before it. No
 * chain makes more steps than the last index. */
static void shrincs_order_walk(shrincs_walk_order *order, const uint8_t *step_counts, size_t chain_count) {
    for (size_t steps = 0; steps <= SHRINCS_CHAIN_LENGTH; steps++) {
        order->walking_counts[steps] = 0;
    }
    for (size_t chain = 0; chain < chain_count; chain++) {
        order->walking_counts[step_counts[chain] % SHRINCS_CHAIN_LENGTH]++;
    }
    for (size_t steps = SHRINCS_CHAIN_LENGTH; steps > 0; steps--) {
        order->walking_counts[steps - 1u] += order->walking_counts[steps];
    }
    size_t next_places[SHRINCS_CHAIN_LENGTH];
    for (size_t steps = 0; steps < SHRINCS_CHAIN_LENGTH; steps++) {
        next_places[steps] = order->walking_counts[steps + 1u];
    }
    for (size_t chain = 0; chain < chain_count; chain++) {
        size_t steps = step_counts[chain] % SHRINCS_CHAIN_LENGTH;
        order->places[chain] = (uint8_t)next_places[steps];
        next_places[steps]++;
    }
}

/* The steps from each start index to the end of its chain. */
static void shrincs_steps_to_the_end(uint8_t *step_counts, const uint8_t *start_indexes, size_t chain_count) {
    for (size_t chain = 0; chain < chain_count; chain++) {
        step_counts[chain] = (uint8_t)(SHRINCS_WOTS_TW_CHAIN_LAST_INDEX - start_indexes[chain]);
    }
}

/* The start index and the steps of the chains of a public key: whole chains. */
static const uint8_t shrincs_first_indexes[SHRINCS_MAX_KEY_CHAINS] = {0};

/* The blocks after pk_seed of a T input of `value_count` values. */
static size_t shrincs_t_blocks(size_t value_count) {
    size_t tail_bytes = SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * value_count;
    return SHRINCS_CEILDIV(tail_bytes + SHRINCS_LEAST_PADDING_BYTES, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
}

/* The length in bits of a message of `tail_bytes` after the block of pk_seed. */
static uint32_t shrincs_length_in_bits(size_t tail_bytes) {
    return (uint32_t)((SHRINCS_SHA256_BLOCK_SIZE_BYTES + tail_bytes) * SHRINCS_BITS_PER_BYTE);
}

#endif

#endif
