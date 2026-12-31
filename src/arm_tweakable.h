/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Whole constructions of BIP 363 on the SHA-2 instructions of ARMv8: the chains of a key, its public key, the
 * leaves and the nodes of a tree, a climb to a root. The values go from one hash to the next in registers
 * (arm_one_block.h), and the bytes are read and written once, at both ends.
 *
 * Each function gives what the portable C beside its call gives, and returns the compressions that it ran. The
 * secret start of a chain, or of a FORS leaf, is replaced in its place by what is computed from it. What the
 * working vectors leave on the stack is wiped with it, before a public function or a job returns (wipe.h).
 *
 * No branch and no address depends on a secret: the lengths of the walks are those of a signature, which
 * everyone sees.
 */
#ifndef SHRINCS_ARM_TWEAKABLE_H
#define SHRINCS_ARM_TWEAKABLE_H

#include "sha256_arm_lanes.h"

#if SHRINCS_HAS_ARM_LANES

#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>

#include "address.h"
#include "arm_one_block.h"
#include "constructions.h"
#include "engine.h"
#include "params.h"
#include "sha256_portable.h"
#include "sha256_stream.h"

/* The chains of a key in groups of four, the last one not full. */
#define SHRINCS_ARM_MAX_CHAIN_GROUPS SHRINCS_CEILDIV(SHRINCS_MAX_KEY_CHAINS, SHRINCS_ARM_MAX_LANES)
/* Groups of four hashes that go through the same work before the next one, when each work waits for the last. */
#define SHRINCS_ARM_GROUPS_TOGETHER 4u

/* ---- T: a message of several blocks. */

/* A list of values that T compresses, and what is read of it so far. */
typedef struct shrincs_arm_list {
    const shrincs_address *address;
    const uint32x4_t *values;
    size_t value_count;
    /* The last piece of 16 bytes that went into a block: its end begins the next words. */
    uint16x8_t last_piece;
} shrincs_arm_list;

/* The last three halves of an address. */
static SHRINCS_ARM_HELPER uint16x8_t shrincs_arm_end_of_address(const shrincs_address *address) {
    const unsigned char *end = &address->bytes[SHRINCS_VECTOR_SIZE_BYTES];
    uint32_t word_4 = ((uint32_t)end[0] << 24) | ((uint32_t)end[1] << 16) | ((uint32_t)end[2] << 8) | end[3];
    uint32_t index_word = ((uint32_t)end[4] << 24) | ((uint32_t)end[5] << 16);
    return shrincs_arm_end_of(word_4, index_word);
}

/* What follows the address in the message, 16 bytes at a time: the values, the padding. */
static SHRINCS_ARM_HELPER uint16x8_t shrincs_arm_piece_of_list(const shrincs_arm_list *list, size_t number) {
    if (number < list->value_count) {
        return shrincs_arm_halves_of(list->values[number]);
    }
    return number == list->value_count ? shrincs_arm_padding_start() : vdupq_n_u16(0);
}

/* The sixteen words of one block of the message, without its length. */
static SHRINCS_ARM_HELPER void shrincs_arm_load_list_block(shrincs_lane_vectors *lane, shrincs_arm_list *list,
                                                           size_t block) {
    for (size_t place = 0; place < SHRINCS_VECTORS_PER_BLOCK; place++) {
        size_t vector = SHRINCS_VECTORS_PER_BLOCK * block + place;
        if (vector == 0) {
            lane->schedule[place] = shrincs_arm_first_words(list->address);
            continue;
        }
        uint16x8_t piece = shrincs_arm_piece_of_list(list, vector - 1u);
        lane->schedule[place] = shrincs_arm_joined(list->last_piece, piece);
        list->last_piece = piece;
    }
}

/* Section 6.2.2, steps 2 to 4, on the block that each lane has loaded. */
static SHRINCS_ARM_HELPER void shrincs_arm_compress_list_blocks(shrincs_lane_vectors *lanes, size_t lane_count) {
    shrincs_lane_vectors before[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        before[lane].abcd = lanes[lane].abcd;
        before[lane].efgh = lanes[lane].efgh;
    }
    shrincs_arm_extending_group(lanes, lane_count, 0);
    shrincs_arm_extending_group(lanes, lane_count, 1u);
    shrincs_arm_extending_group(lanes, lane_count, 2u);
    shrincs_arm_rounds_12_to_59(lanes, lane_count);
    shrincs_arm_last_group(lanes, lane_count, SHRINCS_ROUND_GROUPS - 1u);
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abcd = vaddq_u32(lanes[lane].abcd, before[lane].abcd);
        lanes[lane].efgh = vaddq_u32(lanes[lane].efgh, before[lane].efgh);
    }
}

/* T on `lane_count` lists of as many values each, side by side. */
static SHRINCS_ARM_HELPER void shrincs_arm_compress_lists(const shrincs_arm_start *start, shrincs_arm_list *lists,
                                                          size_t lane_count, uint32x4_t *outputs) {
    size_t value_count = lists[0].value_count;
    size_t block_count = shrincs_t_blocks(value_count);
    uint32x4_t length = shrincs_arm_last_words(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * value_count);
    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abcd = start->abcd;
        lanes[lane].efgh = start->efgh;
        lists[lane].last_piece = shrincs_arm_end_of_address(lists[lane].address);
    }
    for (size_t block = 0; block < block_count; block++) {
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_arm_load_list_block(&lanes[lane], &lists[lane], block);
            if (block + 1u == block_count) {
                lanes[lane].schedule[3] = vaddq_u32(lanes[lane].schedule[3], length);
            }
        }
        shrincs_arm_compress_list_blocks(lanes, lane_count);
    }
    for (size_t lane = 0; lane < lane_count; lane++) {
        outputs[lane] = lanes[lane].abcd;
    }
}

/* T on one list. */
SHRINCS_SHA2_ATTRIBUTE static void shrincs_arm_compress_one_list(const shrincs_arm_start *start,
                                                                 const shrincs_address *address,
                                                                 const uint32x4_t *values, size_t value_count,
                                                                 unsigned char output[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_arm_list list = {address, values, value_count, vdupq_n_u16(0)};
    uint32x4_t hashed;
    shrincs_arm_compress_lists(start, &list, 1u, &hashed);
    shrincs_arm_store_value(output, hashed);
}

/* ---- The chains of a key. */

/* The chains of one key, sorted by the steps they make, longest walks first, and the ends of their addresses. */
typedef struct shrincs_arm_sorted_chains {
    uint32x4_t values[SHRINCS_ARM_MAX_CHAIN_GROUPS][SHRINCS_ARM_MAX_LANES];
    /* The word 4 of the hashes of each chain, and the half of its first hash index that follows it. */
    uint32_t chain_words[SHRINCS_ARM_MAX_CHAIN_GROUPS][SHRINCS_ARM_MAX_LANES];
    uint32_t index_words[SHRINCS_ARM_MAX_CHAIN_GROUPS][SHRINCS_ARM_MAX_LANES];
    shrincs_walk_order order;
} shrincs_arm_sorted_chains;

/* Puts each chain in its place. */
static SHRINCS_ARM_HELPER void shrincs_arm_sort_chains(shrincs_arm_sorted_chains *sorted, const uint8_t *start_indexes,
                                                       const uint8_t *step_counts, const uint32x4_t *values,
                                                       size_t chain_count) {
    shrincs_order_walk(&sorted->order, step_counts, chain_count);
    for (size_t chain = 0; chain < chain_count; chain++) {
        size_t group = sorted->order.places[chain] / SHRINCS_ARM_MAX_LANES;
        size_t lane = sorted->order.places[chain] % SHRINCS_ARM_MAX_LANES;
        sorted->values[group][lane] = values[chain];
        sorted->chain_words[group][lane] = (uint32_t)chain << SHRINCS_HALF_WORD_BITS;
        sorted->index_words[group][lane] = (uint32_t)start_indexes[chain] << SHRINCS_HALF_WORD_BITS;
    }
}

/* One step of the first `lane_count` chains of a group, one, two or three of them. */
static SHRINCS_ARM_HELPER void shrincs_arm_step_fewer(const shrincs_arm_start *start, const shrincs_arm_head *head,
                                                      const uint32_t *chain_words, const uint32_t *index_words,
                                                      uint32_t step_word, size_t lane_count, uint32x4_t *values) {
    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        uint16x8_t end = shrincs_arm_end_of(chain_words[lane], index_words[lane] + step_word);
        shrincs_arm_value_lane(&lanes[lane], head, end, values[lane]);
    }
    shrincs_arm_finish_from_round_4(start, lanes, lane_count, values);
}

/* One step of the chains of the last group, which is not full. */
SHRINCS_SHA2_ATTRIBUTE static void shrincs_arm_step_last_group(const shrincs_arm_start *start,
                                                               const shrincs_arm_head *head,
                                                               shrincs_arm_sorted_chains *sorted, size_t group,
                                                               size_t lane_count, uint32_t step_word) {
    const uint32_t *chain_words = sorted->chain_words[group];
    const uint32_t *index_words = sorted->index_words[group];
    uint32x4_t *values = sorted->values[group];
    if (lane_count == 1u) {
        shrincs_arm_step_fewer(start, head, chain_words, index_words, step_word, 1u, values);
    } else if (lane_count == 2u) {
        shrincs_arm_step_fewer(start, head, chain_words, index_words, step_word, 2u, values);
    } else {
        shrincs_arm_step_fewer(start, head, chain_words, index_words, step_word, 3u, values);
    }
}

/* Every step of the sorted chains: all take one before any takes the next, so that the hashes side by side never
 * wait for each other. Returns the hashes run. */
static SHRINCS_ARM_HELPER size_t shrincs_arm_walk_sorted(const shrincs_arm_start *start, const shrincs_arm_head *head,
                                                         shrincs_arm_sorted_chains *sorted) {
    shrincs_arm_group groups[SHRINCS_ARM_MAX_CHAIN_GROUPS];
    uint32x4_t next_index_words[SHRINCS_ARM_MAX_CHAIN_GROUPS];
    size_t full_groups = sorted->order.walking_counts[1] / SHRINCS_ARM_MAX_LANES;
    for (size_t group = 0; group < full_groups; group++) {
        groups[group] = shrincs_arm_group_of(head, vld1q_u32(sorted->chain_words[group]));
        next_index_words[group] = vld1q_u32(sorted->index_words[group]);
    }
    uint32x4_t one_step = vdupq_n_u32(UINT32_C(1) << SHRINCS_HALF_WORD_BITS);
    size_t hash_count = 0;
    for (uint32_t step = 0; step + 1u < SHRINCS_CHAIN_LENGTH; step++) {
        size_t walking_count = sorted->order.walking_counts[step + 1u];
        size_t whole_groups = walking_count / SHRINCS_ARM_MAX_LANES;
        size_t remainder = walking_count % SHRINCS_ARM_MAX_LANES;
        for (size_t group = 0; group < whole_groups; group++) {
            shrincs_arm_hash_four_values(start, head, &groups[group], next_index_words[group], sorted->values[group]);
            next_index_words[group] = vaddq_u32(next_index_words[group], one_step);
        }
        if (remainder > 0) {
            shrincs_arm_step_last_group(start, head, sorted, whole_groups, remainder, step << SHRINCS_HALF_WORD_BITS);
        }
        hash_count += walking_count;
    }
    return hash_count;
}

/* Walks each chain of a key from its start index for its number of steps, and leaves the value reached in its
 * place. `address` is that of the hashes of the key, with chain 0. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_walk(const shrincs_arm_start *start, const shrincs_address *address,
                                                      const uint8_t *start_indexes, const uint8_t *step_counts,
                                                      uint32x4_t *values, size_t chain_count) {
    shrincs_arm_head head = shrincs_arm_head_of(start, address);
    shrincs_arm_sorted_chains sorted;
    shrincs_arm_sort_chains(&sorted, start_indexes, step_counts, values, chain_count);
    size_t hash_count = shrincs_arm_walk_sorted(start, &head, &sorted);
    for (size_t chain = 0; chain < chain_count; chain++) {
        size_t place = sorted.order.places[chain];
        values[chain] = sorted.values[place / SHRINCS_ARM_MAX_LANES][place % SHRINCS_ARM_MAX_LANES];
    }
    return hash_count;
}

/* PRF for every chain of a key: the secret first values. Returns the chains of the key: the free lanes of a last
 * group that is not full compute a value that nothing reads, which is not counted. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_secret_values(const shrincs_arm_start *start,
                                                               const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                               const shrincs_address *address, uint32x4_t *values,
                                                               size_t chain_count) {
    static const uint32_t lane_words[SHRINCS_ARM_MAX_LANES] = {0, UINT32_C(1) << SHRINCS_HALF_WORD_BITS,
                                                               UINT32_C(2) << SHRINCS_HALF_WORD_BITS,
                                                               UINT32_C(3) << SHRINCS_HALF_WORD_BITS};
    shrincs_arm_head head = shrincs_arm_head_of(start, address);
    uint32x4_t seed = shrincs_arm_load_value(secret_seed);
    for (size_t first = 0; first < chain_count; first += SHRINCS_ARM_MAX_LANES) {
        uint32x4_t first_word = vdupq_n_u32((uint32_t)first << SHRINCS_HALF_WORD_BITS);
        shrincs_arm_group group = shrincs_arm_group_of(&head, vaddq_u32(first_word, vld1q_u32(lane_words)));
        uint32x4_t hashed[SHRINCS_ARM_MAX_LANES] = {seed, seed, seed, seed};
        shrincs_arm_hash_four_values(start, &head, &group, vdupq_n_u32(0), hashed);
        for (size_t lane = 0; lane < SHRINCS_ARM_MAX_LANES && first + lane < chain_count; lane++) {
            values[first + lane] = hashed[lane];
        }
    }
    return chain_count;
}

/* ---- What wots.h and wots_keys.h ask for. */

/* The public keys of up to four keys of `chain_count` chains. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_public_keys(const shrincs_sha256_state *start_state,
                                                             const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                             const shrincs_key_addresses *keys, size_t key_count,
                                                             size_t chain_count, shrincs_hash_value *public_keys) {
    uint8_t whole_chains[SHRINCS_MAX_KEY_CHAINS];
    shrincs_steps_to_the_end(whole_chains, shrincs_first_indexes, chain_count);
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    uint32x4_t tips[SHRINCS_ARM_MAX_LANES][SHRINCS_MAX_KEY_CHAINS];
    size_t compressions = 0;
    for (size_t key = 0; key < key_count; key++) {
        compressions += shrincs_arm_secret_values(&start, secret_seed, &keys[key].secrets, tips[key], chain_count);
        compressions +=
            shrincs_arm_walk(&start, &keys[key].chains, shrincs_first_indexes, whole_chains, tips[key], chain_count);
        compressions += shrincs_t_blocks(chain_count);
    }
    if (key_count < SHRINCS_ARM_MAX_LANES) {
        for (size_t key = 0; key < key_count; key++) {
            shrincs_arm_compress_one_list(&start, &keys[key].public_key, tips[key], chain_count,
                                          public_keys[key].bytes);
        }
        return compressions;
    }
    shrincs_arm_list lists[SHRINCS_ARM_MAX_LANES];
    for (size_t key = 0; key < SHRINCS_ARM_MAX_LANES; key++) {
        shrincs_arm_list list = {&keys[key].public_key, tips[key], chain_count, vdupq_n_u16(0)};
        lists[key] = list;
    }
    uint32x4_t outputs[SHRINCS_ARM_MAX_LANES];
    shrincs_arm_compress_lists(&start, lists, SHRINCS_ARM_MAX_LANES, outputs);
    for (size_t key = 0; key < SHRINCS_ARM_MAX_LANES; key++) {
        shrincs_arm_store_value(public_keys[key].bytes, outputs[key]);
    }
    return compressions;
}

/* The values of a signature: each chain of the key from its secret to its index. */
SHRINCS_SHA2_ATTRIBUTE static size_t
shrincs_arm_signature_values(const shrincs_sha256_state *start_state,
                             const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES], const shrincs_key_addresses *key,
                             const uint8_t *indexes, size_t chain_count, shrincs_hash_value *signature_values) {
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    uint32x4_t values[SHRINCS_MAX_KEY_CHAINS];
    size_t compressions = shrincs_arm_secret_values(&start, secret_seed, &key->secrets, values, chain_count);
    compressions += shrincs_arm_walk(&start, &key->chains, shrincs_first_indexes, indexes, values, chain_count);
    for (size_t chain = 0; chain < chain_count; chain++) {
        shrincs_arm_store_value(signature_values[chain].bytes, values[chain]);
    }
    return compressions;
}

/* The public key that the values of a signature lead to, each chain walked from its index to its end. */
SHRINCS_SHA2_ATTRIBUTE static size_t
shrincs_arm_public_key_from_signature(const shrincs_sha256_state *start_state, const shrincs_address *chains,
                                      const shrincs_address *public_key_address, const uint8_t *start_indexes,
                                      const unsigned char *chain_values, size_t chain_count,
                                      unsigned char public_key[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    uint32x4_t values[SHRINCS_MAX_KEY_CHAINS];
    uint8_t step_counts[SHRINCS_MAX_KEY_CHAINS];
    for (size_t chain = 0; chain < chain_count; chain++) {
        values[chain] = shrincs_arm_load_value(&chain_values[SHRINCS_HASH_SIZE_BYTES * chain]);
    }
    shrincs_steps_to_the_end(step_counts, start_indexes, chain_count);
    size_t compressions = shrincs_arm_walk(&start, chains, start_indexes, step_counts, values, chain_count);
    shrincs_arm_compress_one_list(&start, public_key_address, values, chain_count, public_key);
    return compressions + shrincs_t_blocks(chain_count);
}

/* ---- What fxmss_sign.h asks for: H_grind on one counter after the other. */

/* The digits of a hash are its halves of bytes. */
#define SHRINCS_ARM_DIGIT_BITS 4
#define SHRINCS_ARM_LOW_DIGIT_MASK 0x0fu

/* The lane of any counter as far as it goes without it: the rounds 0 to 11. The counter is the word 12 of the
 * block, which holds 0 there. */
static SHRINCS_ARM_HELPER shrincs_lane_vectors shrincs_arm_grind_before_counter(const shrincs_arm_start *start,
                                                                                const shrincs_block *block) {
    shrincs_lane_vectors lane;
    lane.abcd = start->abcd;
    lane.efgh = start->efgh;
    shrincs_arm_load_block(lane.schedule, block);
    shrincs_arm_last_group(&lane, 1u, 0);
    shrincs_arm_last_group(&lane, 1u, 1u);
    shrincs_arm_last_group(&lane, 1u, 2u);
    return lane;
}

/* The lane of one counter, up to the round 11, with the words of the rounds that follow. */
static SHRINCS_ARM_HELPER void shrincs_arm_give_counter(shrincs_lane_vectors *lane,
                                                        const shrincs_lane_vectors *before_counter, uint32_t counter) {
    *lane = *before_counter;
    lane->schedule[3] = vsetq_lane_u32(counter, lane->schedule[3], 0);
    shrincs_arm_extend_at(lane, 0);
    shrincs_arm_extend_at(lane, 1u);
    shrincs_arm_extend_at(lane, 2u);
}

/* The sum of the 32 digits of a hash. */
static SHRINCS_ARM_HELPER uint32_t shrincs_arm_digit_sum(uint32x4_t hash) {
    uint8x16_t bytes = vreinterpretq_u8_u32(hash);
    uint8x16_t low_digits = vandq_u8(bytes, vdupq_n_u8(SHRINCS_ARM_LOW_DIGIT_MASK));
    uint8x16_t high_digits = vshrq_n_u8(bytes, SHRINCS_ARM_DIGIT_BITS);
    return vaddlvq_u8(vaddq_u8(low_digits, high_digits));
}

/* Hashes `block` with the counters from 0 on, four at a time, until the digits of one of the hashes sum to
 * `wanted_sum`: writes this hash and gives its counter, the smallest one. When none does, `counter` receives
 * `counter_count` and `hash` is left as it was. Returns the hashes run. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_grind(const shrincs_sha256_state *start_state,
                                                       const shrincs_block *block, uint32_t wanted_sum,
                                                       uint32_t counter_count, uint32_t *counter,
                                                       unsigned char hash[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    shrincs_lane_vectors before_counter = shrincs_arm_grind_before_counter(&start, block);
    for (uint32_t first = 0; first < counter_count; first += SHRINCS_ARM_MAX_LANES) {
        shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
        for (uint32_t lane = 0; lane < SHRINCS_ARM_MAX_LANES; lane++) {
            shrincs_arm_give_counter(&lanes[lane], &before_counter, first + lane);
        }
        uint32x4_t hashes[SHRINCS_ARM_MAX_LANES];
        shrincs_arm_finish_from_round_12(&start, lanes, SHRINCS_ARM_MAX_LANES, hashes);
        for (uint32_t lane = 0; lane < SHRINCS_ARM_MAX_LANES; lane++) {
            if (shrincs_arm_digit_sum(hashes[lane]) == wanted_sum) {
                shrincs_arm_store_value(hash, hashes[lane]);
                *counter = first + lane;
                return (size_t)first + SHRINCS_ARM_MAX_LANES;
            }
        }
    }
    *counter = counter_count;
    return counter_count;
}

/* ---- What trees.h and treehash.h ask for: the nodes of a tree whose addresses differ only by the height and the
 * index that end them. */

/* The word 4 of four nodes at `height`. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_node_words(uint32_t height, uint32x4_t indexes) {
    return vorrq_u32(vdupq_n_u32(height << SHRINCS_HALF_WORD_BITS), vshrq_n_u32(indexes, SHRINCS_HALF_WORD_BITS));
}

/* Their index words: the low half of each index, in the high half of a word. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_node_index_words(uint32x4_t indexes) {
    return vshlq_n_u32(indexes, SHRINCS_HALF_WORD_BITS);
}

/* The end of the address of the ancestor at `height` of the leaf at `leaf_index`. */
static SHRINCS_ARM_HELPER uint16x8_t shrincs_arm_end_of_node(uint32_t height, uint32_t leaf_index) {
    uint32_t node_index = leaf_index >> height;
    return shrincs_arm_end_of((height << SHRINCS_HALF_WORD_BITS) | (node_index >> SHRINCS_HALF_WORD_BITS),
                              node_index << SHRINCS_HALF_WORD_BITS);
}

/* Four nodes at a time, by consecutive indexes, under one head and at one height. */
typedef struct shrincs_arm_numbered_nodes {
    shrincs_arm_head head;
    shrincs_arm_group group;
    uint32_t height;
    /* The high halves of the first and last indexes that `group` is for: they change once in 65,536. */
    uint32_t first_high_half;
    uint32_t last_high_half;
} shrincs_arm_numbered_nodes;

static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_four_indexes_from(uint32_t first_index) {
    static const uint32_t lane_numbers[SHRINCS_ARM_MAX_LANES] = {0, 1u, 2u, 3u};
    return vaddq_u32(vdupq_n_u32(first_index), vld1q_u32(lane_numbers));
}

/* Makes the group that of the four nodes from `first_index` on. */
static SHRINCS_ARM_HELPER void shrincs_arm_group_nodes(shrincs_arm_numbered_nodes *nodes, uint32_t first_index) {
    nodes->group = shrincs_arm_group_of(
        &nodes->head, shrincs_arm_node_words(nodes->height, shrincs_arm_four_indexes_from(first_index)));
    nodes->first_high_half = first_index >> SHRINCS_HALF_WORD_BITS;
    nodes->last_high_half = (first_index + SHRINCS_ARM_MAX_LANES - 1u) >> SHRINCS_HALF_WORD_BITS;
}

static SHRINCS_ARM_HELPER void shrincs_arm_number_nodes(shrincs_arm_numbered_nodes *nodes,
                                                        const shrincs_arm_start *start, const shrincs_address *address,
                                                        uint32_t height, uint32_t first_index) {
    nodes->head = shrincs_arm_head_of(start, address);
    nodes->height = height;
    shrincs_arm_group_nodes(nodes, first_index);
}

/* Moves to the four nodes from `first_index` on; returns their index words. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_move_to(shrincs_arm_numbered_nodes *nodes, uint32_t first_index) {
    uint32_t first_high_half = first_index >> SHRINCS_HALF_WORD_BITS;
    uint32_t last_high_half = (first_index + SHRINCS_ARM_MAX_LANES - 1u) >> SHRINCS_HALF_WORD_BITS;
    if (first_high_half != nodes->first_high_half || last_high_half != nodes->last_high_half) {
        shrincs_arm_group_nodes(nodes, first_index);
    }
    return shrincs_arm_node_index_words(shrincs_arm_four_indexes_from(first_index));
}

/* The next hash of four groups of values: PRF of a seed, or F of a secret. */
static SHRINCS_ARM_HELPER void
shrincs_arm_hash_groups(const shrincs_arm_start *start, shrincs_arm_numbered_nodes *nodes, uint32_t first_index,
                        uint32x4_t values[SHRINCS_ARM_GROUPS_TOGETHER][SHRINCS_ARM_MAX_LANES]) {
    for (uint32_t group = 0; group < SHRINCS_ARM_GROUPS_TOGETHER; group++) {
        uint32x4_t index_words = shrincs_arm_move_to(nodes, first_index + SHRINCS_ARM_MAX_LANES * group);
        shrincs_arm_hash_four_values(start, &nodes->head, &nodes->group, index_words, values[group]);
    }
}

/* The FORS leaves from `first_index` on. Their secrets come first, for four groups, then the leaves: a leaf waits
 * for its secret, not for another leaf. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_fors_leaves(const shrincs_sha256_state *start_state,
                                                             const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                             const shrincs_address *secrets_address,
                                                             const shrincs_address *nodes_address, uint32_t first_index,
                                                             shrincs_hash_value *leaves, size_t leaf_count) {
    const size_t leaves_together = SHRINCS_ARM_GROUPS_TOGETHER * SHRINCS_ARM_MAX_LANES;
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    shrincs_arm_numbered_nodes secrets;
    shrincs_arm_numbered_nodes nodes;
    shrincs_arm_number_nodes(&secrets, &start, secrets_address, 0, first_index);
    shrincs_arm_number_nodes(&nodes, &start, nodes_address, 0, first_index);
    uint32x4_t seed = shrincs_arm_load_value(secret_seed);
    for (size_t done = 0; done < leaf_count; done += leaves_together) {
        uint32x4_t values[SHRINCS_ARM_GROUPS_TOGETHER][SHRINCS_ARM_MAX_LANES];
        for (size_t place = 0; place < leaves_together; place++) {
            values[place / SHRINCS_ARM_MAX_LANES][place % SHRINCS_ARM_MAX_LANES] = seed;
        }
        shrincs_arm_hash_groups(&start, &secrets, first_index + (uint32_t)done, values);
        shrincs_arm_hash_groups(&start, &nodes, first_index + (uint32_t)done, values);
        for (size_t place = 0; place < leaves_together && done + place < leaf_count; place++) {
            shrincs_arm_store_value(leaves[done + place].bytes,
                                    values[place / SHRINCS_ARM_MAX_LANES][place % SHRINCS_ARM_MAX_LANES]);
        }
    }
    return 2u * leaf_count;
}

/* The `parent_count` parents at `height`, from `first_index` on, of the nodes of `children`, two for each.
 * `parents` may be `children` itself: a parent never takes the place of a child that is still to be read. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_parents(const shrincs_sha256_state *start_state,
                                                         const shrincs_address *nodes_address, uint32_t height,
                                                         uint32_t first_index, const shrincs_hash_value *children,
                                                         shrincs_hash_value *parents, size_t parent_count) {
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    shrincs_arm_numbered_nodes nodes;
    shrincs_arm_number_nodes(&nodes, &start, nodes_address, height, first_index);
    for (size_t done = 0; done < parent_count; done += SHRINCS_ARM_MAX_LANES) {
        uint32x4_t lefts[SHRINCS_ARM_MAX_LANES];
        uint32x4_t rights[SHRINCS_ARM_MAX_LANES];
        for (size_t lane = 0; lane < SHRINCS_ARM_MAX_LANES; lane++) {
            /* A last group that is not full computes its first parent again in the free lanes. */
            size_t parent = done + lane < parent_count ? done + lane : done;
            lefts[lane] = shrincs_arm_load_value(children[2u * parent].bytes);
            rights[lane] = shrincs_arm_load_value(children[2u * parent + 1u].bytes);
        }
        uint32x4_t index_words = shrincs_arm_move_to(&nodes, first_index + (uint32_t)done);
        uint32x4_t hashed[SHRINCS_ARM_MAX_LANES];
        shrincs_arm_hash_four_pairs(&start, &nodes.head, &nodes.group, index_words, lefts, rights, hashed);
        for (size_t lane = 0; lane < SHRINCS_ARM_MAX_LANES && done + lane < parent_count; lane++) {
            shrincs_arm_store_value(parents[done + lane].bytes, hashed[lane]);
        }
    }
    return parent_count;
}

/* A node and its sibling, left one first: the node is the right one when the lowest bit of `index` is 1. No
 * branch, which a processor would guess wrong every other time. */
static SHRINCS_ARM_HELPER void shrincs_arm_in_order(uint32x4_t *left, uint32x4_t *right, uint32x4_t node,
                                                    uint32x4_t sibling, uint32_t index) {
    uint32x4_t is_right = vdupq_n_u32(UINT32_C(0) - (index & 1u));
    *left = vbslq_u32(is_right, sibling, node);
    *right = vbslq_u32(is_right, node, sibling);
}

/* From the leaf at `leaf_index` to the root of its tree, one level for each node of the path. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_climb(const shrincs_sha256_state *start_state,
                                                       const shrincs_address *nodes_address, uint32_t leaf_index,
                                                       const unsigned char *authentication_path, uint32_t path_length,
                                                       const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES],
                                                       unsigned char root[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    shrincs_arm_head head = shrincs_arm_head_of(&start, nodes_address);
    uint32x4_t node = shrincs_arm_load_value(leaf);
    for (uint32_t level = 0; level < path_length; level++) {
        uint32x4_t sibling = shrincs_arm_load_value(&authentication_path[SHRINCS_HASH_SIZE_BYTES * level]);
        uint32x4_t left;
        uint32x4_t right;
        shrincs_arm_in_order(&left, &right, node, sibling, leaf_index >> level);
        shrincs_lane_vectors lane;
        shrincs_arm_pair_lane(&lane, &head, shrincs_arm_end_of_node(level + 1u, leaf_index), left, right);
        shrincs_arm_finish_from_round_4(&start, &lane, 1u, &node);
    }
    shrincs_arm_store_value(root, node);
    return path_length;
}

/* The same in the tree of the stateful signatures, from the leaf at `leaf_height` and `leaf_index`. The address of
 * each node begins with its height and its index, so that every hash has a head of its own; it does not wait for the
 * hash before it. */
SHRINCS_SHA2_ATTRIBUTE static size_t shrincs_arm_climb_fxmss(const shrincs_sha256_state *start_state,
                                                             uint8_t leaf_height, uint32_t leaf_index,
                                                             const unsigned char *authentication_path,
                                                             size_t path_length,
                                                             const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES],
                                                             unsigned char root[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_arm_start start = shrincs_arm_start_from(start_state);
    uint16x8_t end = vdupq_n_u16(0);
    uint32x4_t node = shrincs_arm_load_value(leaf);
    uint32_t node_index = leaf_index;
    for (size_t level = 0; level < path_length; level++) {
        uint32x4_t sibling = shrincs_arm_load_value(&authentication_path[SHRINCS_HASH_SIZE_BYTES * level]);
        uint32x4_t left;
        uint32x4_t right;
        shrincs_arm_in_order(&left, &right, node, sibling, node_index);
        node_index >>= 1;
        shrincs_address_prefix prefix = {(uint8_t)(leaf_height + level + 1u), node_index};
        shrincs_address address;
        shrincs_address_write_fxmss_tree(&address, &prefix);
        shrincs_arm_head head = shrincs_arm_head_of(&start, &address);
        shrincs_lane_vectors lane;
        shrincs_arm_pair_lane(&lane, &head, end, left, right);
        shrincs_arm_finish_from_round_4(&start, &lane, 1u, &node);
    }
    shrincs_arm_store_value(root, node);
    return path_length;
}

/* ---- The ten trees of a FORS signature, which climb together, one level at a time: eight on two groups of four,
 * the last two apart. */

/* The trees that fill groups of four. */
#define SHRINCS_ARM_GROUPED_FORS_TREES (SHRINCS_SPHX_FORS_COUNT / SHRINCS_ARM_MAX_LANES * SHRINCS_ARM_MAX_LANES)
#define SHRINCS_ARM_LAST_FORS_TREES (SHRINCS_SPHX_FORS_COUNT - SHRINCS_ARM_GROUPED_FORS_TREES)

SHRINCS_STATIC_ASSERT(SHRINCS_ARM_LAST_FORS_TREES == 2u, two_fors_trees_climb_apart);

/* A climb of the ten trees: the head of their nodes, where they start, the paths, and the node each has reached. */
typedef struct shrincs_arm_forest {
    shrincs_arm_start start;
    shrincs_arm_head head;
    const uint32_t *leaf_indexes;
    const unsigned char *const *authentication_paths;
    uint32x4_t nodes[SHRINCS_SPHX_FORS_COUNT];
} shrincs_arm_forest;

/* The two children of the ancestor of tree `tree` at `height`, at least 1. */
static SHRINCS_ARM_HELPER void shrincs_arm_fors_children(const shrincs_arm_forest *forest, size_t tree, uint32_t height,
                                                         uint32x4_t *left, uint32x4_t *right) {
    uint32_t child_height = height - 1u;
    const unsigned char *sibling = &forest->authentication_paths[tree][SHRINCS_HASH_SIZE_BYTES * child_height];
    shrincs_arm_in_order(left, right, forest->nodes[tree], shrincs_arm_load_value(sibling),
                         forest->leaf_indexes[tree] >> child_height);
}

/* Four trees from the nodes below `height` to those at `height`; at 0, from the revealed secrets to the leaves. */
static SHRINCS_ARM_HELPER void shrincs_arm_climb_four_trees(shrincs_arm_forest *forest, size_t first_tree,
                                                            uint32_t height) {
    uint32x4_t leaf_indexes = vld1q_u32(&forest->leaf_indexes[first_tree]);
    uint32x4_t node_indexes = vshlq_u32(leaf_indexes, vdupq_n_s32(-(int32_t)height));
    shrincs_arm_group group = shrincs_arm_group_of(&forest->head, shrincs_arm_node_words(height, node_indexes));
    uint32x4_t index_words = shrincs_arm_node_index_words(node_indexes);
    uint32x4_t *nodes = &forest->nodes[first_tree];
    if (height == 0) {
        shrincs_arm_hash_four_values(&forest->start, &forest->head, &group, index_words, nodes);
        return;
    }
    uint32x4_t lefts[SHRINCS_ARM_MAX_LANES];
    uint32x4_t rights[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < SHRINCS_ARM_MAX_LANES; lane++) {
        shrincs_arm_fors_children(forest, first_tree + lane, height, &lefts[lane], &rights[lane]);
    }
    shrincs_arm_hash_four_pairs(&forest->start, &forest->head, &group, index_words, lefts, rights, nodes);
}

/* The same for the last two trees. */
static SHRINCS_ARM_HELPER void shrincs_arm_climb_last_trees(shrincs_arm_forest *forest, uint32_t height) {
    shrincs_lane_vectors lanes[SHRINCS_ARM_LAST_FORS_TREES];
    for (size_t lane = 0; lane < SHRINCS_ARM_LAST_FORS_TREES; lane++) {
        size_t tree = SHRINCS_ARM_GROUPED_FORS_TREES + lane;
        uint16x8_t end = shrincs_arm_end_of_node(height, forest->leaf_indexes[tree]);
        if (height == 0) {
            shrincs_arm_value_lane(&lanes[lane], &forest->head, end, forest->nodes[tree]);
            continue;
        }
        uint32x4_t left;
        uint32x4_t right;
        shrincs_arm_fors_children(forest, tree, height, &left, &right);
        shrincs_arm_pair_lane(&lanes[lane], &forest->head, end, left, right);
    }
    shrincs_arm_finish_from_round_4(&forest->start, lanes, SHRINCS_ARM_LAST_FORS_TREES,
                                    &forest->nodes[SHRINCS_ARM_GROUPED_FORS_TREES]);
}

/* The FORS public key that a signature leads to: `preimages` and `authentication_paths` hold, for each tree, the
 * place of the revealed secret and of its path. */
SHRINCS_SHA2_ATTRIBUTE static size_t
shrincs_arm_fors_public_key(const shrincs_sha256_state *start_state, const shrincs_address *nodes_address,
                            const shrincs_address *roots_address, const uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT],
                            const unsigned char *const preimages[SHRINCS_SPHX_FORS_COUNT],
                            const unsigned char *const authentication_paths[SHRINCS_SPHX_FORS_COUNT],
                            unsigned char public_key[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_arm_forest forest;
    forest.start = shrincs_arm_start_from(start_state);
    forest.head = shrincs_arm_head_of(&forest.start, nodes_address);
    forest.leaf_indexes = leaf_indexes;
    forest.authentication_paths = authentication_paths;
    for (size_t tree = 0; tree < SHRINCS_SPHX_FORS_COUNT; tree++) {
        forest.nodes[tree] = shrincs_arm_load_value(preimages[tree]);
    }
    for (uint32_t height = 0; height <= SHRINCS_SPHX_FORS_HEIGHT; height++) {
        for (size_t tree = 0; tree < SHRINCS_ARM_GROUPED_FORS_TREES; tree += SHRINCS_ARM_MAX_LANES) {
            shrincs_arm_climb_four_trees(&forest, tree, height);
        }
        shrincs_arm_climb_last_trees(&forest, height);
    }
    shrincs_arm_compress_one_list(&forest.start, roots_address, forest.nodes, SHRINCS_SPHX_FORS_COUNT, public_key);
    return SHRINCS_SPHX_FORS_COUNT * SHRINCS_FORS_LEVELS + shrincs_t_blocks(SHRINCS_SPHX_FORS_COUNT);
}

#endif

#endif
