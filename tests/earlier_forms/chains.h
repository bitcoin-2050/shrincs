/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Walking many Winternitz chains at once (wots_tw_chain_iter, wots_c_chain_iter).
 *
 * A chain step is one F call whose input is the previous step's output, so the steps of
 * one chain are sequential, but the chains of a key, and of several keys, are independent.
 * All chains walk in lockstep: at relative step r, every chain that still has a step to
 * make hashes once, and these hashes run as engine lanes side by side. The chains are first
 * sorted by the number of steps they make, longest first (a stable counting sort), so that
 * the chains still walking at step r are always the first ones: their blocks stay
 * contiguous, and each step hashes one contiguous run without gathering.
 *
 * The buffers are not zeroed before use: a chain writes its block before reading it, and
 * zeroing them would cost a part of every verification.
 */
#ifndef SHRINCS_CHAINS_H
#define SHRINCS_CHAINS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "wipe.h"
#include "address.h"
#include "engine.h"
#include "params.h"
#include "tweakable.h"

/* The most steps a chain makes: both schemes have 16 values per chain. */
#define SHRINCS_MAX_CHAIN_STEPS SHRINCS_WOTS_TW_CHAIN_LAST_INDEX
/* The most chains of one walk: the chains of one key per engine lane. */
#define SHRINCS_MAX_WALKED_CHAINS (SHRINCS_MAX_LANES * SHRINCS_WOTS_TW_CHAIN_COUNT)

SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_C_CHAIN_LAST_INDEX == SHRINCS_WOTS_TW_CHAIN_LAST_INDEX, chains_same_length);

/* Which chains walk, from where, and how far. Chain i belongs to key i / chains_per_key,
 * whose chain index i % chains_per_key it takes. */
typedef struct shrincs_chain_walk {
    const shrincs_address *key_addresses;
    size_t chains_per_key;
    const uint8_t *start_indexes;
    const uint8_t *step_counts;
    size_t chain_count;
    shrincs_secrecy secrecy;
} shrincs_chain_walk;

/* The chains in walking order. */
typedef struct shrincs_sorted_chains {
    shrincs_block blocks[SHRINCS_MAX_WALKED_CHAINS];
    uint8_t start_indexes[SHRINCS_MAX_WALKED_CHAINS];
    uint8_t positions[SHRINCS_MAX_WALKED_CHAINS];
    shrincs_hash_value outputs[SHRINCS_MAX_WALKED_CHAINS];
    size_t count;
    shrincs_secrecy secrecy;
} shrincs_sorted_chains;

/* The address of chain `position`: its key's address with its chain index. */
static shrincs_address shrincs_chain_address(const shrincs_chain_walk *walk, size_t position) {
    size_t key_number = position / walk->chains_per_key;
    size_t chain_in_key = position % walk->chains_per_key;
    return shrincs_address_with_chain_index(walk->key_addresses[key_number], (uint32_t)chain_in_key);
}

/* The chains sorted by step count, longest first, ties in chain order, with their first
 * blocks. */
static void shrincs_sort_longest_walks_first(shrincs_sorted_chains *sorted, const shrincs_chain_walk *walk,
                                             const shrincs_hash_value *values) {
    sorted->count = 0;
    sorted->secrecy = walk->secrecy;
    for (unsigned step_count = SHRINCS_MAX_CHAIN_STEPS + 1u; step_count-- > 0;) {
        for (size_t position = 0; position < walk->chain_count; position++) {
            if (walk->step_counts[position] != step_count) {
                continue;
            }
            size_t slot = sorted->count;
            shrincs_address address = shrincs_chain_address(walk, position);
            shrincs_f_block(&sorted->blocks[slot], &address, values[position].bytes);
            shrincs_set_chain_step(&sorted->blocks[slot], walk->start_indexes[position], values[position].bytes);
            sorted->start_indexes[slot] = walk->start_indexes[position];
            sorted->positions[slot] = (uint8_t)position;
            sorted->count++;
        }
    }
}

/* One step of the first `walking_count` chains: hash their blocks, then write each output
 * back as the next input, with the next hash index. */
static void shrincs_sorted_step(shrincs_sorted_chains *sorted, shrincs_tweakable_hash *hashes, size_t walking_count,
                                uint32_t relative_step) {
    if (walking_count > sorted->count) {
        walking_count = sorted->count;
    }
    shrincs_hash_blocks_of(hashes, sorted->blocks, walking_count, sorted->outputs, sorted->secrecy);
    for (size_t i = 0; i < walking_count; i++) {
        uint32_t next_hash_index = (uint32_t)sorted->start_indexes[i] + relative_step + 1u;
        shrincs_set_chain_step(&sorted->blocks[i], next_hash_index, sorted->outputs[i].bytes);
    }
}

/* Walks every chain from its value in `values` for its number of steps, and leaves the
 * value reached in its place. */
static void shrincs_walk_chains(shrincs_tweakable_hash *hashes, const shrincs_chain_walk *walk,
                                shrincs_hash_value *values) {
    shrincs_sorted_chains sorted;
    shrincs_sort_longest_walks_first(&sorted, walk, values);
    size_t walking_counts[SHRINCS_MAX_CHAIN_STEPS];
    for (size_t step = 0; step < SHRINCS_MAX_CHAIN_STEPS; step++) {
        walking_counts[step] = 0;
    }
    for (size_t chain = 0; chain < walk->chain_count; chain++) {
        for (size_t step = 0; step < walk->step_counts[chain]; step++) {
            walking_counts[step]++;
        }
    }
    for (uint32_t relative_step = 0; relative_step < SHRINCS_MAX_CHAIN_STEPS; relative_step++) {
        shrincs_sorted_step(&sorted, hashes, walking_counts[relative_step], relative_step);
    }
    for (size_t i = 0; i < sorted.count; i++) {
        shrincs_chain_value(values[sorted.positions[i]].bytes, &sorted.blocks[i]);
    }
    if (walk->secrecy == SHRINCS_SECRET_VALUES) {
        shrincs_wipe_bytes(sorted.blocks, sorted.count * sizeof(shrincs_block));
        shrincs_wipe_bytes(sorted.outputs, sorted.count * sizeof(shrincs_hash_value));
    }
}

#endif
