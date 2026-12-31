/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The SHA-256 compression engines, and the counter of every compression they run.
 *
 * An engine compresses one block, or up to four independent blocks at once. Every call
 * goes through shrincs_hash_engine, which counts the compressions, so that a verification
 * can be checked against the compression counts of BIP 363 ("Performance"). The portable
 * engine runs the lanes two by two on the two-block compression, an odd last lane alone.
 */
#ifndef SHRINCS_ENGINE_H
#define SHRINCS_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "params.h"
#include "sha256_arm_lanes.h"
#include "sha256_portable.h"
#include "wipe.h"

/* The most independent compressions an engine runs in one call (four lanes fill the NEON
 * registers of the ARM engine). */
#define SHRINCS_MAX_LANES 4u

/* A 16-byte hash value: a chain value, a tree node, a root (n of FIPS 205). */
typedef struct shrincs_hash_value {
    unsigned char bytes[SHRINCS_HASH_SIZE_BYTES];
} shrincs_hash_value;

/* Whether values handle secrets: a signer's chain values below the signed index do, a verifier's
 * values from a published signature do not. What held a secret is wiped; what is public is not,
 * since wiping costs time on every hash of a verification. */
typedef enum shrincs_secrecy {
    SHRINCS_PUBLIC_VALUES,
    SHRINCS_SECRET_VALUES
} shrincs_secrecy;

/* An engine and the number of compressions it ran. */
typedef struct shrincs_hash_engine {
    shrincs_engine engine;
    uint64_t compressions;
} shrincs_hash_engine;

/* Whether this build offers the engine (the ARM one needs SHRINCS_ARM_SHA2=1 on AArch64). */
static int shrincs_engine_is_compiled(shrincs_engine engine) {
    if (engine == SHRINCS_ENGINE_PORTABLE) {
        return 1;
    }
    return engine == SHRINCS_ENGINE_ARM_SHA2 && SHRINCS_HAS_ARM_LANES;
}

static void shrincs_hash_engine_init(shrincs_hash_engine *hashing, shrincs_engine engine) {
    hashing->engine = engine;
    hashing->compressions = 0;
}

/* One group of 1 to 4 portable lanes: two by two, an odd last lane alone. */
static void shrincs_portable_lanes(shrincs_sha256_state *states, const shrincs_block *blocks, size_t lane_count) {
    size_t lane = 0;
    for (; lane + 1u < lane_count; lane += 2u) {
        shrincs_compress_two_blocks_portable(&states[lane], &states[lane + 1u], &blocks[lane], &blocks[lane + 1u]);
    }
    if (lane < lane_count) {
        shrincs_compress_block_portable(&states[lane], &blocks[lane]);
    }
}

/* For each lane i, compresses blocks[g * lane_count + i] for g = 0 .. group_count - 1 into
 * states[i], in order: lane_count messages of the same length, interleaved. */
static void shrincs_compress_lane_sequences_of(shrincs_hash_engine *hashing, shrincs_sha256_state *states,
                                               const shrincs_block *blocks, size_t lane_count, size_t group_count,
                                               shrincs_secrecy secrecy) {
    hashing->compressions += (uint64_t)(lane_count * group_count);
#if SHRINCS_HAS_ARM_LANES
    if (hashing->engine == SHRINCS_ENGINE_ARM_SHA2) {
        shrincs_arm_compress_lanes(states, blocks, lane_count, group_count, secrecy == SHRINCS_SECRET_VALUES);
        return;
    }
#else
    (void)secrecy;
#endif
    for (size_t group = 0; group < group_count; group++) {
        shrincs_portable_lanes(states, &blocks[group * lane_count], lane_count);
    }
}

/* The same, for values that are public. */
static void shrincs_compress_lane_sequences(shrincs_hash_engine *hashing, shrincs_sha256_state *states,
                                            const shrincs_block *blocks, size_t lane_count, size_t group_count) {
    shrincs_compress_lane_sequences_of(hashing, states, blocks, lane_count, group_count, SHRINCS_PUBLIC_VALUES);
}

/* Compresses blocks[i] into states[i] for each of the 1 to 4 lanes. */
static void shrincs_compress_lanes(shrincs_hash_engine *hashing, shrincs_sha256_state *states,
                                   const shrincs_block *blocks, size_t lane_count) {
    shrincs_compress_lane_sequences(hashing, states, blocks, lane_count, 1u);
}

/* Compresses `block_count` blocks into `state`, in order: one message, several blocks. */
static void shrincs_compress_blocks_of(shrincs_hash_engine *hashing, shrincs_sha256_state *state,
                                       const shrincs_block *blocks, size_t block_count, shrincs_secrecy secrecy) {
    shrincs_compress_lane_sequences_of(hashing, state, blocks, 1u, block_count, secrecy);
}

/* Compresses one block of public values into `state`. */
static void shrincs_compress_block(shrincs_hash_engine *hashing, shrincs_sha256_state *state,
                                   const shrincs_block *block) {
    shrincs_compress_blocks_of(hashing, state, block, 1u, SHRINCS_PUBLIC_VALUES);
}

/* The first 16 bytes of the digest a state gives: its first four words, big-endian
 * (FIPS 180-4, section 6.2.2, step 4; BIP 363 truncates every tweakable hash to them). */
static void shrincs_truncated_digest(unsigned char output[SHRINCS_HASH_SIZE_BYTES], const shrincs_sha256_state *state) {
    for (size_t word = 0; word < SHRINCS_HASH_SIZE_BYTES / SHRINCS_WORD_SIZE_BYTES; word++) {
        uint32_t value = state->words[word];
        output[SHRINCS_WORD_SIZE_BYTES * word] = (unsigned char)(value >> 24);
        output[SHRINCS_WORD_SIZE_BYTES * word + 1u] = (unsigned char)(value >> 16);
        output[SHRINCS_WORD_SIZE_BYTES * word + 2u] = (unsigned char)(value >> 8);
        output[SHRINCS_WORD_SIZE_BYTES * word + 3u] = (unsigned char)value;
    }
}

/* lane_count one-block hashes from the same state, interleaved. Its working copies are wiped when
 * the values are secret. */
static void shrincs_hash_lanes_from_state(shrincs_hash_engine *hashing, const shrincs_sha256_state *start_state,
                                          const shrincs_block *blocks, size_t lane_count, shrincs_hash_value *outputs,
                                          shrincs_secrecy secrecy) {
#if SHRINCS_HAS_ARM_LANES
    if (hashing->engine == SHRINCS_ENGINE_ARM_SHA2) {
        unsigned char lane_outputs[SHRINCS_MAX_LANES][SHRINCS_HASH_SIZE_BYTES];
        hashing->compressions += (uint64_t)lane_count;
        shrincs_arm_hash_lanes(start_state, blocks, lane_count, lane_outputs, secrecy == SHRINCS_SECRET_VALUES);
        for (size_t lane = 0; lane < lane_count; lane++) {
            memcpy(outputs[lane].bytes, lane_outputs[lane], SHRINCS_HASH_SIZE_BYTES);
        }
        if (secrecy == SHRINCS_SECRET_VALUES) {
            shrincs_wipe_bytes(lane_outputs, sizeof(lane_outputs));
        }
        return;
    }
#endif
    shrincs_sha256_state states[SHRINCS_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        states[lane] = *start_state;
    }
    shrincs_compress_lanes(hashing, states, blocks, lane_count);
    for (size_t lane = 0; lane < lane_count; lane++) {
        shrincs_truncated_digest(outputs[lane].bytes, &states[lane]);
    }
    if (secrecy == SHRINCS_SECRET_VALUES) {
        shrincs_wipe_bytes(states, sizeof(states));
    }
}

/* For each block, the first 16 bytes of the state that compressing it into `start_state`
 * gives: the output of every one-block tweakable hash (F, H, PRF, H_grind). The blocks are
 * independent: four at a time, then a group of the last three, two or one. */
static void shrincs_hash_from_state(shrincs_hash_engine *hashing, const shrincs_sha256_state *start_state,
                                    const shrincs_block *blocks, size_t block_count, shrincs_hash_value *outputs,
                                    shrincs_secrecy secrecy) {
    size_t done = 0;
    for (; done + SHRINCS_MAX_LANES <= block_count; done += SHRINCS_MAX_LANES) {
        shrincs_hash_lanes_from_state(hashing, start_state, &blocks[done], SHRINCS_MAX_LANES, &outputs[done], secrecy);
    }
    size_t remainder = block_count - done;
    if (remainder == 3u || remainder == 2u) {
        shrincs_hash_lanes_from_state(hashing, start_state, &blocks[done], remainder, &outputs[done], secrecy);
        return;
    }
    if (remainder == 1u) {
        shrincs_hash_lanes_from_state(hashing, start_state, &blocks[done], 1u, &outputs[done], secrecy);
    }
}

#endif
