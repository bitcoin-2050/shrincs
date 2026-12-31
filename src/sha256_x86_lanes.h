/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * One or two independent SHA-256 compressions at once, on the SHA instructions of x86-64
 * processors (SHA-NI).
 *
 * Compiled only with SHRINCS_X86_SHA_NI=1 for x86-64, by GCC or Clang, or with SHRINCS_X86_AVX2=1, which
 * adds the engine for the processors that lack them (sha256_avx2_lanes.h): otherwise the library is
 * portable C only. Why interleave: one compression is a chain of 32 dependent SHA256RNDS2, so a
 * single compression waits on the latency of the SHA unit; a second one, independent, runs in that
 * time. Two lanes and no more: each keeps six vectors (state and schedule), and x86-64 has sixteen.
 *
 * The functions here may only run on a processor with the instructions: the caller gets the
 * engine that reaches them from shrincs_engine_fastest(), which asks the processor
 * (shrincs_x86_lanes_detected). The portable compression (sha256_portable.h) stays the
 * reference: the tests compare both on arbitrary states and blocks.
 *
 * Written from FIPS 180-4 and the description of the instructions in Intel's Software Developer's
 * Manual, volume 2. A vector is named by its 32-bit words from the highest to the lowest, as that
 * manual does: `abef` holds a in its highest word and f in its lowest.
 */
#ifndef SHRINCS_SHA256_X86_LANES_H
#define SHRINCS_SHA256_X86_LANES_H

#if ((defined(SHRINCS_X86_SHA_NI) && SHRINCS_X86_SHA_NI) || (defined(SHRINCS_X86_AVX2) && SHRINCS_X86_AVX2)) &&        \
    defined(__x86_64__) && defined(__GNUC__)

#define SHRINCS_HAS_X86_LANES 1

#include <cpuid.h>
#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>

#include "params.h"
#include "sha256_portable.h"
#include "wipe.h"

/* SHA256RNDS2, SHA256MSG1 and SHA256MSG2; PSHUFB and PALIGNR (SSSE3); PBLENDW (SSE4.1). */
#define SHRINCS_SHA_NI_ATTRIBUTE __attribute__((target("sha,ssse3,sse4.1")))
/* The helpers are forced inline into the specialised entry points below. */
#define SHRINCS_TARGET_SHA_NI SHRINCS_SHA_NI_ATTRIBUTE __attribute__((always_inline)) inline

/* The most lanes interleaved at once. */
#define SHRINCS_X86_MAX_LANES 2u
/* Words of one vector: one group of instructions runs four rounds. */
#define SHRINCS_X86_WORDS_PER_VECTOR 4u
/* A block loads into four vectors. */
#define SHRINCS_X86_VECTORS_PER_BLOCK 4u
/* Bytes of one vector. */
#define SHRINCS_X86_VECTOR_SIZE_BYTES 16u
/* Groups of four rounds that also extend the schedule (rounds 0 to 47); the last four
 * groups only read words already computed (FIPS 180-4, section 6.2.2, step 1). */
#define SHRINCS_X86_SCHEDULE_EXTENSION_GROUPS 12u
#define SHRINCS_X86_ROUND_GROUPS (SHRINCS_ROUNDS_PER_BLOCK / SHRINCS_X86_WORDS_PER_VECTOR)

/* PSHUFD controls: the source word of each destination word, two bits each, highest first. */
#define SHRINCS_X86_SWAP_WORD_PAIRS 0xb1
#define SHRINCS_X86_REVERSE_WORDS 0x1b
#define SHRINCS_X86_HIGH_WORDS_TO_LOW 0x0e
/* PBLENDW mask: the two high words from the second operand. */
#define SHRINCS_X86_HIGH_WORDS_FROM_SECOND 0xf0
/* PALIGNR shifts, in bytes. */
#define SHRINCS_X86_ONE_WORD_BYTES 4
#define SHRINCS_X86_TWO_WORDS_BYTES 8

/* CPUID leaves and feature bits (Intel SDM, volume 2, "CPUID"). */
#define SHRINCS_CPUID_FEATURES_LEAF 1u
#define SHRINCS_CPUID_ECX_SSSE3 (1u << 9)
#define SHRINCS_CPUID_ECX_SSE41 (1u << 19)
#define SHRINCS_CPUID_EXTENDED_FEATURES_LEAF 7u
#define SHRINCS_CPUID_EBX_SHA (1u << 29)

/* Whether the running processor has the SHA instructions and the two SSE levels the code around
 * them uses. Every 64-bit operating system saves the registers they work on. */
static int shrincs_x86_lanes_detected(void) {
    unsigned int eax = 0;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    if ((unsigned int)__get_cpuid_max(0, NULL) < SHRINCS_CPUID_EXTENDED_FEATURES_LEAF) {
        return 0;
    }
    __cpuid(SHRINCS_CPUID_FEATURES_LEAF, eax, ebx, ecx, edx);
    int has_ssse3 = (ecx & SHRINCS_CPUID_ECX_SSSE3) != 0;
    int has_sse41 = (ecx & SHRINCS_CPUID_ECX_SSE41) != 0;
    __cpuid_count(SHRINCS_CPUID_EXTENDED_FEATURES_LEAF, 0, eax, ebx, ecx, edx);
    int has_sha = (ebx & SHRINCS_CPUID_EBX_SHA) != 0;
    return has_ssse3 && has_sse41 && has_sha;
}

/* One lane's working vectors: the state in the order the instructions want, and the four schedule
 * vectors. */
typedef struct shrincs_x86_lane {
    __m128i abef;
    __m128i cdgh;
    __m128i schedule[SHRINCS_X86_VECTORS_PER_BLOCK];
} shrincs_x86_lane;

/* Sixteen bytes or four words, from memory of any alignment. */
static SHRINCS_TARGET_SHA_NI __m128i shrincs_x86_load(const void *source) {
    return _mm_loadu_si128((const __m128i *)source);
}

static SHRINCS_TARGET_SHA_NI void shrincs_x86_store(void *destination, __m128i vector) {
    _mm_storeu_si128((__m128i *)destination, vector);
}

/* The bytes of each word in the opposite order: between memory and the big-endian words of
 * FIPS 180-4. */
static SHRINCS_TARGET_SHA_NI __m128i shrincs_x86_reverse_word_bytes(__m128i vector) {
    const __m128i source_bytes = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    return _mm_shuffle_epi8(vector, source_bytes);
}

/* The state a, b, ..., h into the two vectors of a lane. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_load_state(shrincs_x86_lane *lane, const shrincs_sha256_state *state) {
    __m128i dcba = shrincs_x86_load(&state->words[0]);
    __m128i hgfe = shrincs_x86_load(&state->words[SHRINCS_X86_WORDS_PER_VECTOR]);
    __m128i cdab = _mm_shuffle_epi32(dcba, SHRINCS_X86_SWAP_WORD_PAIRS);
    __m128i efgh = _mm_shuffle_epi32(hgfe, SHRINCS_X86_REVERSE_WORDS);
    lane->abef = _mm_alignr_epi8(cdab, efgh, SHRINCS_X86_TWO_WORDS_BYTES);
    lane->cdgh = _mm_blend_epi16(efgh, cdab, SHRINCS_X86_HIGH_WORDS_FROM_SECOND);
}

/* The first four words of the state, a in the lowest: what a truncated hash keeps. */
static SHRINCS_TARGET_SHA_NI __m128i shrincs_x86_first_words(const shrincs_x86_lane *lane) {
    __m128i feba = _mm_shuffle_epi32(lane->abef, SHRINCS_X86_REVERSE_WORDS);
    __m128i dchg = _mm_shuffle_epi32(lane->cdgh, SHRINCS_X86_SWAP_WORD_PAIRS);
    return _mm_blend_epi16(feba, dchg, SHRINCS_X86_HIGH_WORDS_FROM_SECOND);
}

/* The last four words of the state, e in the lowest. */
static SHRINCS_TARGET_SHA_NI __m128i shrincs_x86_last_words(const shrincs_x86_lane *lane) {
    __m128i feba = _mm_shuffle_epi32(lane->abef, SHRINCS_X86_REVERSE_WORDS);
    __m128i dchg = _mm_shuffle_epi32(lane->cdgh, SHRINCS_X86_SWAP_WORD_PAIRS);
    return _mm_alignr_epi8(dchg, feba, SHRINCS_X86_TWO_WORDS_BYTES);
}

/* The 16 message words of a block, as four vectors of big-endian words. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_load_block(__m128i schedule[SHRINCS_X86_VECTORS_PER_BLOCK],
                                                         const shrincs_block *block) {
    for (size_t i = 0; i < SHRINCS_X86_VECTORS_PER_BLOCK; i++) {
        __m128i little_endian_words = shrincs_x86_load(&block->bytes[SHRINCS_X86_VECTOR_SIZE_BYTES * i]);
        schedule[i] = shrincs_x86_reverse_word_bytes(little_endian_words);
    }
}

/* Four rounds on the first schedule vector, which then moves to the back. SHA256RNDS2 runs two
 * rounds on the two low words of its input, and gives the new abef; the old one is the new cdgh. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_four_rounds(shrincs_x86_lane *lane, __m128i constants) {
    __m128i current = lane->schedule[0];
    __m128i round_input = _mm_add_epi32(current, constants);
    __m128i abef_after_two = _mm_sha256rnds2_epu32(lane->cdgh, lane->abef, round_input);
    __m128i last_round_input = _mm_shuffle_epi32(round_input, SHRINCS_X86_HIGH_WORDS_TO_LOW);
    lane->abef = _mm_sha256rnds2_epu32(lane->abef, abef_after_two, last_round_input);
    lane->cdgh = abef_after_two;
    lane->schedule[0] = lane->schedule[1];
    lane->schedule[1] = lane->schedule[2];
    lane->schedule[2] = lane->schedule[3];
    lane->schedule[3] = current;
}

/* Four rounds, then the next four schedule words: SHA256MSG1 adds sigma0, the shifted vector is
 * W_t-7, SHA256MSG2 adds sigma1. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_four_rounds_extending(shrincs_x86_lane *lane, __m128i constants) {
    __m128i current = lane->schedule[0];
    __m128i second = lane->schedule[1];
    __m128i third = lane->schedule[2];
    __m128i fourth = lane->schedule[3];
    shrincs_x86_four_rounds(lane, constants);
    __m128i with_sigma_zero = _mm_sha256msg1_epu32(current, second);
    __m128i seven_back = _mm_alignr_epi8(fourth, third, SHRINCS_X86_ONE_WORD_BYTES);
    __m128i with_seven_back = _mm_add_epi32(with_sigma_zero, seven_back);
    lane->schedule[3] = _mm_sha256msg2_epu32(with_seven_back, fourth);
}

/* Section 6.2.2, steps 2 to 4, on every lane's loaded block, the lanes' rounds interleaved.
 * `lane_count` is a constant in each caller, so the compiler unrolls the lane loops. `saved` keeps
 * the state from before the block: the caller owns it, to wipe it with the rest. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_compress_loaded(shrincs_x86_lane *lanes, shrincs_x86_lane *saved,
                                                              size_t lane_count) {
    for (size_t lane = 0; lane < lane_count; lane++) {
        saved[lane].abef = lanes[lane].abef;
        saved[lane].cdgh = lanes[lane].cdgh;
    }
    for (size_t group = 0; group < SHRINCS_X86_SCHEDULE_EXTENSION_GROUPS; group++) {
        __m128i constants = shrincs_x86_load(&SHRINCS_ROUND_CONSTANTS[SHRINCS_X86_WORDS_PER_VECTOR * group]);
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_x86_four_rounds_extending(&lanes[lane], constants);
        }
    }
    for (size_t group = SHRINCS_X86_SCHEDULE_EXTENSION_GROUPS; group < SHRINCS_X86_ROUND_GROUPS; group++) {
        __m128i constants = shrincs_x86_load(&SHRINCS_ROUND_CONSTANTS[SHRINCS_X86_WORDS_PER_VECTOR * group]);
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_x86_four_rounds(&lanes[lane], constants);
        }
    }
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abef = _mm_add_epi32(lanes[lane].abef, saved[lane].abef);
        lanes[lane].cdgh = _mm_add_epi32(lanes[lane].cdgh, saved[lane].cdgh);
    }
}

/* For every lane i, compresses the blocks blocks[g * stride + i], g = 0, 1, ..., into states[i], in
 * order, the lanes interleaved; the states stay in registers between groups. When the values are
 * secret, the working vectors the compiler may have put on the stack are wiped. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_compress_lanes_generic(shrincs_sha256_state *states,
                                                                     const shrincs_block *blocks, size_t lane_count,
                                                                     size_t stride, size_t group_count,
                                                                     int wipes_working_vectors) {
    shrincs_x86_lane lanes[SHRINCS_X86_MAX_LANES];
    shrincs_x86_lane saved[SHRINCS_X86_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        shrincs_x86_load_state(&lanes[lane], &states[lane]);
    }
    for (size_t group = 0; group < group_count; group++) {
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_x86_load_block(lanes[lane].schedule, &blocks[group * stride + lane]);
        }
        shrincs_x86_compress_loaded(lanes, saved, lane_count);
    }
    for (size_t lane = 0; lane < lane_count; lane++) {
        shrincs_x86_store(&states[lane].words[0], shrincs_x86_first_words(&lanes[lane]));
        shrincs_x86_store(&states[lane].words[SHRINCS_X86_WORDS_PER_VECTOR], shrincs_x86_last_words(&lanes[lane]));
    }
    if (wipes_working_vectors) {
        shrincs_wipe_bytes(lanes, sizeof(lanes));
        shrincs_wipe_bytes(saved, sizeof(saved));
    }
}

/* For every lane i, the first 16 bytes of the digest state that compressing blocks[i] into
 * `start_state` gives: the one-block tweakable hashes, whose pk_seed block the start state holds. */
static SHRINCS_TARGET_SHA_NI void shrincs_x86_hash_lanes_generic(const shrincs_sha256_state *start_state,
                                                                 const shrincs_block *blocks, size_t lane_count,
                                                                 unsigned char outputs[][SHRINCS_HASH_SIZE_BYTES],
                                                                 int wipes_working_vectors) {
    shrincs_x86_lane lanes[SHRINCS_X86_MAX_LANES];
    shrincs_x86_lane saved[SHRINCS_X86_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        shrincs_x86_load_state(&lanes[lane], start_state);
        shrincs_x86_load_block(lanes[lane].schedule, &blocks[lane]);
    }
    shrincs_x86_compress_loaded(lanes, saved, lane_count);
    for (size_t lane = 0; lane < lane_count; lane++) {
        __m128i first_words = shrincs_x86_first_words(&lanes[lane]);
        shrincs_x86_store(outputs[lane], shrincs_x86_reverse_word_bytes(first_words));
    }
    if (wipes_working_vectors) {
        shrincs_wipe_bytes(lanes, sizeof(lanes));
        shrincs_wipe_bytes(saved, sizeof(saved));
    }
}

/* The generic functions, specialised for each lane count so that every loop over the lanes has a
 * constant bound, in a public and a secret version. */
#define SHRINCS_X86_SPECIALISE(lane_count, kind, wipes_working_vectors)                                                \
    SHRINCS_SHA_NI_ATTRIBUTE static void shrincs_x86_compress_##kind##lanes_##lane_count(                              \
        shrincs_sha256_state *states, const shrincs_block *blocks, size_t stride, size_t group_count) {                \
        shrincs_x86_compress_lanes_generic(states, blocks, lane_count, stride, group_count, wipes_working_vectors);    \
    }                                                                                                                  \
    SHRINCS_SHA_NI_ATTRIBUTE static void shrincs_x86_hash_##kind##lanes_##lane_count(                                  \
        const shrincs_sha256_state *start_state, const shrincs_block *blocks,                                          \
        unsigned char outputs[][SHRINCS_HASH_SIZE_BYTES]) {                                                            \
        shrincs_x86_hash_lanes_generic(start_state, blocks, lane_count, outputs, wipes_working_vectors);               \
    }

SHRINCS_X86_SPECIALISE(1, , 0)
SHRINCS_X86_SPECIALISE(2, , 0)
SHRINCS_X86_SPECIALISE(1, secret_, 1)
SHRINCS_X86_SPECIALISE(2, secret_, 1)

/* compress_lanes for any number of lanes and of block groups: two lanes at a time, an odd last one
 * alone. */
static void shrincs_x86_compress_lanes(shrincs_sha256_state *states, const shrincs_block *blocks, size_t lane_count,
                                       size_t group_count, int wipes_working_vectors) {
    size_t lane = 0;
    for (; lane + 1u < lane_count; lane += SHRINCS_X86_MAX_LANES) {
        if (wipes_working_vectors) {
            shrincs_x86_compress_secret_lanes_2(&states[lane], &blocks[lane], lane_count, group_count);
        } else {
            shrincs_x86_compress_lanes_2(&states[lane], &blocks[lane], lane_count, group_count);
        }
    }
    if (lane == lane_count) {
        return;
    }
    if (wipes_working_vectors) {
        shrincs_x86_compress_secret_lanes_1(&states[lane], &blocks[lane], lane_count, group_count);
    } else {
        shrincs_x86_compress_lanes_1(&states[lane], &blocks[lane], lane_count, group_count);
    }
}

/* hash_lanes_from_state for any number of lanes, in the same groups. */
static void shrincs_x86_hash_lanes(const shrincs_sha256_state *start_state, const shrincs_block *blocks,
                                   size_t lane_count, unsigned char outputs[][SHRINCS_HASH_SIZE_BYTES],
                                   int wipes_working_vectors) {
    size_t lane = 0;
    for (; lane + 1u < lane_count; lane += SHRINCS_X86_MAX_LANES) {
        if (wipes_working_vectors) {
            shrincs_x86_hash_secret_lanes_2(start_state, &blocks[lane], &outputs[lane]);
        } else {
            shrincs_x86_hash_lanes_2(start_state, &blocks[lane], &outputs[lane]);
        }
    }
    if (lane == lane_count) {
        return;
    }
    if (wipes_working_vectors) {
        shrincs_x86_hash_secret_lanes_1(start_state, &blocks[lane], &outputs[lane]);
    } else {
        shrincs_x86_hash_lanes_1(start_state, &blocks[lane], &outputs[lane]);
    }
}

#else

#define SHRINCS_HAS_X86_LANES 0

#endif

#endif
