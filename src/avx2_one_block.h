/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The one-block hashes of BIP 363, eight at once on AVX2, their values in vectors from one hash to the next: F, PRF, H
 * and H_grind.
 *
 * A step of a chain is one block, and most of it does not change from one step to the next:
 * - the rounds 0 to 4 take the address up to the number of the chain: they are done once for a group, and so is what
 *   the schedule makes of these five words;
 * - after the value come the padding and the length, the same for every hash: the compiler folds what the schedule
 *   makes of them;
 * - the output is half of the state: the last rounds give nothing else.
 */
#ifndef SHRINCS_AVX2_ONE_BLOCK_H
#define SHRINCS_AVX2_ONE_BLOCK_H

#include "sha256_avx2_lanes.h"

#if SHRINCS_HAS_AVX2_LANES

#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>

#include "constructions.h"
#include "params.h"
#include "sha256_portable.h"
#include "sha256_stream.h"

/* The words of an address that come whole before the value: its last 2 bytes begin the word 5. */
#define SHRINCS_AVX2_HEAD_WORDS (SHRINCS_ADDRESS_SIZE_BYTES / SHRINCS_WORD_SIZE_BYTES)
/* The byte 0x80 that ends a message (FIPS 180-4, section 5.1.1), then a zero, in the high half of a word. */
#define SHRINCS_AVX2_PADDING_START ((uint32_t)SHRINCS_PADDING_START_BYTE << 24)
/* The word of an H_grind block that holds the counter. */
#define SHRINCS_AVX2_COUNTER_WORD 12u

/* Eight hashes whose addresses are known up to the index that ends them. */
typedef struct shrincs_avx2_group {
    /* The state after the block of pk_seed. */
    const __m256i *start;
    __m256i after_round_4[SHRINCS_STATE_WORDS];
    __m256i word_4;
    /* W_t + sigma0(W_t+1), which the word t + 16 takes, for t from 0 to 3. */
    __m256i parts_of_words_16_to_19[SHRINCS_AVX2_HEAD_WORDS - 1u];
} shrincs_avx2_group;

/* The group of the hashes whose addresses begin with the words of `head`. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_group_init(shrincs_avx2_group *group,
                                                           const __m256i start[SHRINCS_STATE_WORDS],
                                                           const __m256i head[SHRINCS_AVX2_HEAD_WORDS]) {
    __m256i state[SHRINCS_STATE_WORDS];
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        state[word] = start[word];
    }
    shrincs_avx2_four_rounds(state, head, 0);
    shrincs_avx2_round(state, head[4], 4u);
    group->start = start;
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        group->after_round_4[word] = state[word];
    }
    group->word_4 = head[4];
    for (size_t word = 0; word + 1u < SHRINCS_AVX2_HEAD_WORDS; word++) {
        group->parts_of_words_16_to_19[word] =
            _mm256_add_epi32(head[word], shrincs_avx2_small_sigma_zero(head[word + 1u]));
    }
}

/* The rounds 5 to 63 of a group, and the outputs. `schedule` holds the words 5 to 15. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_finish_group(const shrincs_avx2_group *group,
                                                          __m256i schedule[SHRINCS_BLOCK_WORDS],
                                                          __m256i outputs[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i state[SHRINCS_STATE_WORDS];
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        state[word] = group->after_round_4[word];
    }
    shrincs_avx2_round(state, schedule[5], 5u);
    shrincs_avx2_round(state, schedule[6], 6u);
    shrincs_avx2_round(state, schedule[7], 7u);
    shrincs_avx2_four_rounds(state, &schedule[8], 8u);
    shrincs_avx2_four_rounds(state, &schedule[12], 12u);
    schedule[0] = shrincs_avx2_next_word(group->parts_of_words_16_to_19[0], schedule[9], schedule[14]);
    schedule[1] = shrincs_avx2_next_word(group->parts_of_words_16_to_19[1], schedule[10], schedule[15]);
    schedule[2] = shrincs_avx2_next_word(group->parts_of_words_16_to_19[2], schedule[11], schedule[0]);
    schedule[3] = shrincs_avx2_next_word(group->parts_of_words_16_to_19[3], schedule[12], schedule[1]);
    schedule[4] = group->word_4;
    shrincs_avx2_four_rounds(state, &schedule[0], 16u);
    shrincs_avx2_four_extended_rounds(state, schedule, 20u);
    shrincs_avx2_four_extended_rounds(state, schedule, 24u);
    shrincs_avx2_four_extended_rounds(state, schedule, 28u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 32u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 48u);
    shrincs_avx2_outputs(outputs, group->start, state);
}

/* The length that ends a message of `value_count` values. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_length_of(size_t value_count) {
    return shrincs_avx2_repeated(
        shrincs_length_in_bits(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * value_count));
}

/* F or PRF: each value is replaced by its hash. The high half of each word of `index_words` ends an address, and its
 * low half is zero. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_hash_values(const shrincs_avx2_group *group, __m256i index_words,
                                                            __m256i values[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i schedule[SHRINCS_BLOCK_WORDS];
    schedule[5] = _mm256_or_si256(index_words, shrincs_avx2_high_halves(values[0]));
    schedule[6] = shrincs_avx2_straddling(values[0], values[1]);
    schedule[7] = shrincs_avx2_straddling(values[1], values[2]);
    schedule[8] = shrincs_avx2_straddling(values[2], values[3]);
    schedule[9] = shrincs_avx2_straddling(values[3], shrincs_avx2_repeated(SHRINCS_AVX2_PADDING_START));
    for (size_t word = 10; word + 1u < SHRINCS_BLOCK_WORDS; word++) {
        schedule[word] = _mm256_setzero_si256();
    }
    schedule[SHRINCS_BLOCK_WORDS - 1u] = shrincs_avx2_length_of(1u);
    shrincs_avx2_finish_group(group, schedule, values);
}

/* H on eight pairs of children. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_hash_pairs(const shrincs_avx2_group *group, __m256i index_words,
                                                           const __m256i lefts[SHRINCS_AVX2_VALUE_WORDS],
                                                           const __m256i rights[SHRINCS_AVX2_VALUE_WORDS],
                                                           __m256i parents[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i schedule[SHRINCS_BLOCK_WORDS];
    schedule[5] = _mm256_or_si256(index_words, shrincs_avx2_high_halves(lefts[0]));
    schedule[6] = shrincs_avx2_straddling(lefts[0], lefts[1]);
    schedule[7] = shrincs_avx2_straddling(lefts[1], lefts[2]);
    schedule[8] = shrincs_avx2_straddling(lefts[2], lefts[3]);
    schedule[9] = shrincs_avx2_straddling(lefts[3], rights[0]);
    schedule[10] = shrincs_avx2_straddling(rights[0], rights[1]);
    schedule[11] = shrincs_avx2_straddling(rights[1], rights[2]);
    schedule[12] = shrincs_avx2_straddling(rights[2], rights[3]);
    schedule[13] = shrincs_avx2_straddling(rights[3], shrincs_avx2_repeated(SHRINCS_AVX2_PADDING_START));
    schedule[14] = _mm256_setzero_si256();
    schedule[SHRINCS_BLOCK_WORDS - 1u] = shrincs_avx2_length_of(2u);
    shrincs_avx2_finish_group(group, schedule, parents);
}

/* ---- H_grind. */

/* The state after the rounds 0 to 11 of a block whose counter comes after them. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_before_the_counter(__m256i state[SHRINCS_STATE_WORDS],
                                                                   const __m256i block[SHRINCS_BLOCK_WORDS]) {
    shrincs_avx2_four_rounds(state, block, 0);
    shrincs_avx2_four_rounds(state, &block[4], 4u);
    shrincs_avx2_four_rounds(state, &block[8], 8u);
}

/* The hashes of the eight counters from `first_counter` on, `block` being that of the counter 0. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_hash_counters(const __m256i start[SHRINCS_STATE_WORDS],
                                                              const __m256i after_round_11[SHRINCS_STATE_WORDS],
                                                              const __m256i block[SHRINCS_BLOCK_WORDS],
                                                              uint32_t first_counter,
                                                              __m256i hashes[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i state[SHRINCS_STATE_WORDS];
    __m256i schedule[SHRINCS_BLOCK_WORDS];
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        state[word] = after_round_11[word];
    }
    for (size_t word = 0; word < SHRINCS_BLOCK_WORDS; word++) {
        schedule[word] = block[word];
    }
    __m256i counters = _mm256_add_epi32(shrincs_avx2_repeated(first_counter), shrincs_avx2_lane_numbers());
    schedule[SHRINCS_AVX2_COUNTER_WORD] = _mm256_or_si256(schedule[SHRINCS_AVX2_COUNTER_WORD], counters);
    shrincs_avx2_four_rounds(state, &schedule[12], 12u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 16u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 32u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 48u);
    shrincs_avx2_outputs(hashes, start, state);
}

#endif

#endif
