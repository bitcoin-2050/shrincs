/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Several independent SHA-256 compressions at once, interleaved on the ARMv8 SHA-2
 * instructions.
 *
 * Compiled only with SHRINCS_ARM_SHA2=1 on little-endian AArch64: otherwise the library is
 * portable C only. Why interleave: one compression is a chain of 16
 * dependent SHA256H/SHA256H2 pairs, so a single compression waits on the latency of the SHA
 * unit; the chains, trees and layers of SHRINCS give many independent compressions, and
 * issuing the rounds of up to four of them side by side keeps the unit busy. Four lanes
 * fill the 32 NEON registers (eight vectors each: state, saved state, four schedule
 * vectors); a fifth would spill some of them to memory.
 *
 * The functions here may only run on a processor with the instructions: the caller gets the
 * engine that reaches them from shrincs_engine_fastest(), which asks the operating system
 * (shrincs_arm_lanes_detected). The portable compression (sha256_portable.h) stays the
 * reference: the tests compare both on arbitrary states and blocks.
 *
 * Little-endian only: a block's bytes are loaded as 32-bit lanes and byte-reversed, which
 * yields the big-endian words of FIPS 180-4 only on a little-endian target.
 */
#ifndef SHRINCS_SHA256_ARM_LANES_H
#define SHRINCS_SHA256_ARM_LANES_H

#if defined(SHRINCS_ARM_SHA2) && SHRINCS_ARM_SHA2 && defined(__aarch64__) && defined(__ORDER_LITTLE_ENDIAN__) &&       \
    defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__

#define SHRINCS_HAS_ARM_LANES 1

#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>

#include "params.h"
#include "sha256_portable.h"
#include "wipe.h"

#if defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#endif

#if defined(__clang__)
#define SHRINCS_SHA2_ATTRIBUTE __attribute__((target("sha2")))
#else
#define SHRINCS_SHA2_ATTRIBUTE __attribute__((target("+crypto"))) /* With "+sha2", GCC 11 and 12 refuse. */
#endif
/* The helpers are forced inline into the specialised entry points below. */
#define SHRINCS_TARGET_SHA2 SHRINCS_SHA2_ATTRIBUTE __attribute__((always_inline)) inline

/* The most lanes interleaved at once. */
#define SHRINCS_ARM_MAX_LANES 4u
/* Words of one NEON vector: one group of instructions runs four rounds. */
#define SHRINCS_WORDS_PER_VECTOR 4u
/* A block loads into four vectors. */
#define SHRINCS_VECTORS_PER_BLOCK 4u
/* Bytes of one NEON vector. */
#define SHRINCS_VECTOR_SIZE_BYTES 16u
/* Groups of four rounds that also extend the schedule (rounds 0 to 47); the last four
 * groups only read words already computed (FIPS 180-4, section 6.2.2, step 1). */
#define SHRINCS_SCHEDULE_EXTENSION_GROUPS 12u
#define SHRINCS_ROUND_GROUPS (SHRINCS_ROUNDS_PER_BLOCK / SHRINCS_WORDS_PER_VECTOR)
/* Linux's hardware-capability bit of the SHA-2 instructions (arch/arm64 uapi hwcap.h). */
#define SHRINCS_LINUX_HWCAP_SHA2 (1ul << 6)

/* Whether the running processor has the SHA-2 instructions, as the operating system
 * reports it. */
static int shrincs_arm_lanes_detected(void) {
#if defined(__APPLE__)
    int has_feature = 0;
    size_t feature_size = sizeof(has_feature);
    int status = sysctlbyname("hw.optional.arm.FEAT_SHA256", &has_feature, &feature_size, NULL, 0);
    return status == 0 && has_feature != 0;
#elif defined(__linux__)
    return (getauxval(AT_HWCAP) & SHRINCS_LINUX_HWCAP_SHA2) != 0;
#else
    return 0;
#endif
}

/* One lane's working vectors: a b c d, e f g h, and the four schedule vectors. */
typedef struct shrincs_lane_vectors {
    uint32x4_t abcd;
    uint32x4_t efgh;
    uint32x4_t schedule[SHRINCS_VECTORS_PER_BLOCK];
} shrincs_lane_vectors;

/* The 16 message words of a block, as four vectors of big-endian words. */
static SHRINCS_TARGET_SHA2 void shrincs_arm_load_block(uint32x4_t schedule[SHRINCS_VECTORS_PER_BLOCK],
                                                       const shrincs_block *block) {
    for (size_t i = 0; i < SHRINCS_VECTORS_PER_BLOCK; i++) {
        uint8x16_t little_endian_bytes = vld1q_u8(&block->bytes[SHRINCS_VECTOR_SIZE_BYTES * i]);
        schedule[i] = vreinterpretq_u32_u8(vrev32q_u8(little_endian_bytes));
    }
}

/* Four rounds on the first schedule vector, which then moves to the back. SHA256H needs
 * the abcd from before the rounds, kept aside for SHA256H2. */
static SHRINCS_TARGET_SHA2 void shrincs_arm_four_rounds(shrincs_lane_vectors *lane, uint32x4_t constants) {
    uint32x4_t current = lane->schedule[0];
    uint32x4_t round_input = vaddq_u32(current, constants);
    uint32x4_t abcd_after = vsha256hq_u32(lane->abcd, lane->efgh, round_input);
    lane->efgh = vsha256h2q_u32(lane->efgh, lane->abcd, round_input);
    lane->abcd = abcd_after;
    lane->schedule[0] = lane->schedule[1];
    lane->schedule[1] = lane->schedule[2];
    lane->schedule[2] = lane->schedule[3];
    lane->schedule[3] = current;
}

/* Four rounds, then the next four schedule words: SHA256SU0 adds sigma0, SHA256SU1 adds W_t-7
 * and sigma1. */
static SHRINCS_TARGET_SHA2 void shrincs_arm_four_rounds_extending(shrincs_lane_vectors *lane, uint32x4_t constants) {
    uint32x4_t current = lane->schedule[0];
    uint32x4_t second = lane->schedule[1];
    uint32x4_t third = lane->schedule[2];
    uint32x4_t fourth = lane->schedule[3];
    shrincs_arm_four_rounds(lane, constants);
    uint32x4_t with_sigma_zero = vsha256su0q_u32(current, second);
    lane->schedule[3] = vsha256su1q_u32(with_sigma_zero, third, fourth);
}

/* Section 6.2.2, steps 2 to 4, on every lane's loaded block, the lanes' rounds interleaved.
 * `lane_count` is a constant in each caller, so the compiler unrolls the lane loops. */
static SHRINCS_TARGET_SHA2 void shrincs_arm_compress_loaded(shrincs_lane_vectors *lanes, size_t lane_count) {
    uint32x4_t saved_abcd[SHRINCS_ARM_MAX_LANES];
    uint32x4_t saved_efgh[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        saved_abcd[lane] = lanes[lane].abcd;
        saved_efgh[lane] = lanes[lane].efgh;
    }
    for (size_t group = 0; group < SHRINCS_SCHEDULE_EXTENSION_GROUPS; group++) {
        uint32x4_t constants = vld1q_u32(&SHRINCS_ROUND_CONSTANTS[SHRINCS_WORDS_PER_VECTOR * group]);
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_arm_four_rounds_extending(&lanes[lane], constants);
        }
    }
    for (size_t group = SHRINCS_SCHEDULE_EXTENSION_GROUPS; group < SHRINCS_ROUND_GROUPS; group++) {
        uint32x4_t constants = vld1q_u32(&SHRINCS_ROUND_CONSTANTS[SHRINCS_WORDS_PER_VECTOR * group]);
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_arm_four_rounds(&lanes[lane], constants);
        }
    }
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abcd = vaddq_u32(lanes[lane].abcd, saved_abcd[lane]);
        lanes[lane].efgh = vaddq_u32(lanes[lane].efgh, saved_efgh[lane]);
    }
}

/* For every lane i, compresses the blocks blocks[g * lane_count + i], g = 0, 1, ..., into
 * states[i], in order, all lanes interleaved; the states stay in registers between groups. When
 * the values are secret, the working vectors the compiler may have put on the stack are wiped:
 * the public versions keep them in registers, which costs nothing. */
static SHRINCS_TARGET_SHA2 void shrincs_arm_compress_lanes_generic(shrincs_sha256_state *states,
                                                                   const shrincs_block *blocks, size_t lane_count,
                                                                   size_t group_count, int wipes_working_vectors) {
    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abcd = vld1q_u32(&states[lane].words[0]);
        lanes[lane].efgh = vld1q_u32(&states[lane].words[SHRINCS_WORDS_PER_VECTOR]);
    }
    for (size_t group = 0; group < group_count; group++) {
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_arm_load_block(lanes[lane].schedule, &blocks[group * lane_count + lane]);
        }
        shrincs_arm_compress_loaded(lanes, lane_count);
    }
    for (size_t lane = 0; lane < lane_count; lane++) {
        vst1q_u32(&states[lane].words[0], lanes[lane].abcd);
        vst1q_u32(&states[lane].words[SHRINCS_WORDS_PER_VECTOR], lanes[lane].efgh);
    }
    if (wipes_working_vectors) {
        shrincs_wipe_bytes(lanes, sizeof(lanes));
    }
}

/* For every lane i, the first 16 bytes of the digest state that compressing blocks[i] into
 * `start_state` gives: the one-block tweakable hashes, whose pk_seed block the start state
 * holds. The start state is loaded once, and each output goes from the registers to its 16
 * bytes. */
static SHRINCS_TARGET_SHA2 void shrincs_arm_hash_lanes_generic(const shrincs_sha256_state *start_state,
                                                               const shrincs_block *blocks, size_t lane_count,
                                                               unsigned char outputs[][SHRINCS_HASH_SIZE_BYTES],
                                                               int wipes_working_vectors) {
    uint32x4_t start_abcd = vld1q_u32(&start_state->words[0]);
    uint32x4_t start_efgh = vld1q_u32(&start_state->words[SHRINCS_WORDS_PER_VECTOR]);
    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abcd = start_abcd;
        lanes[lane].efgh = start_efgh;
        shrincs_arm_load_block(lanes[lane].schedule, &blocks[lane]);
    }
    shrincs_arm_compress_loaded(lanes, lane_count);
    for (size_t lane = 0; lane < lane_count; lane++) {
        uint8x16_t big_endian_bytes = vrev32q_u8(vreinterpretq_u8_u32(lanes[lane].abcd));
        vst1q_u8(outputs[lane], big_endian_bytes);
    }
    if (wipes_working_vectors) {
        shrincs_wipe_bytes(lanes, sizeof(lanes));
    }
}

/* The generic functions, specialised for each lane count so that every loop over the lanes has a
 * constant bound, in a public and a secret version. */
#define SHRINCS_ARM_SPECIALISE(lane_count, kind, wipes_working_vectors)                                                \
    SHRINCS_SHA2_ATTRIBUTE static void shrincs_arm_compress_##kind##lanes_##lane_count(                                \
        shrincs_sha256_state *states, const shrincs_block *blocks, size_t group_count) {                               \
        shrincs_arm_compress_lanes_generic(states, blocks, lane_count, group_count, wipes_working_vectors);            \
    }                                                                                                                  \
    SHRINCS_SHA2_ATTRIBUTE static void shrincs_arm_hash_##kind##lanes_##lane_count(                                    \
        const shrincs_sha256_state *start_state, const shrincs_block *blocks,                                          \
        unsigned char outputs[][SHRINCS_HASH_SIZE_BYTES]) {                                                            \
        shrincs_arm_hash_lanes_generic(start_state, blocks, lane_count, outputs, wipes_working_vectors);               \
    }

SHRINCS_ARM_SPECIALISE(1, , 0)
SHRINCS_ARM_SPECIALISE(2, , 0)
SHRINCS_ARM_SPECIALISE(3, , 0)
SHRINCS_ARM_SPECIALISE(4, , 0)
SHRINCS_ARM_SPECIALISE(1, secret_, 1)
SHRINCS_ARM_SPECIALISE(2, secret_, 1)
SHRINCS_ARM_SPECIALISE(3, secret_, 1)
SHRINCS_ARM_SPECIALISE(4, secret_, 1)

/* compress_lanes for 1 to 4 lanes and any number of block groups. Direct calls, which a table of
 * function pointers would turn into indirect ones on the hot path of a verification. */
static void shrincs_arm_compress_lanes(shrincs_sha256_state *states, const shrincs_block *blocks, size_t lane_count,
                                       size_t group_count, int wipes_working_vectors) {
    if (wipes_working_vectors) {
        switch (lane_count) {
        case 1u:
            shrincs_arm_compress_secret_lanes_1(states, blocks, group_count);
            return;
        case 2u:
            shrincs_arm_compress_secret_lanes_2(states, blocks, group_count);
            return;
        case 3u:
            shrincs_arm_compress_secret_lanes_3(states, blocks, group_count);
            return;
        default:
            shrincs_arm_compress_secret_lanes_4(states, blocks, group_count);
            return;
        }
    }
    switch (lane_count) {
    case 1u:
        shrincs_arm_compress_lanes_1(states, blocks, group_count);
        return;
    case 2u:
        shrincs_arm_compress_lanes_2(states, blocks, group_count);
        return;
    case 3u:
        shrincs_arm_compress_lanes_3(states, blocks, group_count);
        return;
    default:
        shrincs_arm_compress_lanes_4(states, blocks, group_count);
        return;
    }
}

/* hash_lanes_from_state for 1 to 4 lanes. */
static void shrincs_arm_hash_lanes(const shrincs_sha256_state *start_state, const shrincs_block *blocks,
                                   size_t lane_count, unsigned char outputs[][SHRINCS_HASH_SIZE_BYTES],
                                   int wipes_working_vectors) {
    if (wipes_working_vectors) {
        switch (lane_count) {
        case 1u:
            shrincs_arm_hash_secret_lanes_1(start_state, blocks, outputs);
            return;
        case 2u:
            shrincs_arm_hash_secret_lanes_2(start_state, blocks, outputs);
            return;
        case 3u:
            shrincs_arm_hash_secret_lanes_3(start_state, blocks, outputs);
            return;
        default:
            shrincs_arm_hash_secret_lanes_4(start_state, blocks, outputs);
            return;
        }
    }
    switch (lane_count) {
    case 1u:
        shrincs_arm_hash_lanes_1(start_state, blocks, outputs);
        return;
    case 2u:
        shrincs_arm_hash_lanes_2(start_state, blocks, outputs);
        return;
    case 3u:
        shrincs_arm_hash_lanes_3(start_state, blocks, outputs);
        return;
    default:
        shrincs_arm_hash_lanes_4(start_state, blocks, outputs);
        return;
    }
}

#else

#define SHRINCS_HAS_ARM_LANES 0

#endif

#endif
