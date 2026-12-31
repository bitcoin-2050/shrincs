/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Eight independent SHA-256 compressions at once, on the AVX2 instructions of x86-64 processors.
 *
 * Compiled only with SHRINCS_X86_AVX2=1 for x86-64, by GCC or Clang, beside the engine on the SHA instructions
 * (sha256_x86_lanes.h): that one is the faster of the two, and this one is for the processors that lack them. A vector
 * holds one word of eight hashes, the first hash in its lowest place: each line of FIPS 180-4 is written once, and done
 * for the eight.
 *
 * The functions here may only run on a processor with the instructions: the caller gets the engine that reaches them
 * from shrincs_engine_fastest(), which asks the processor, and the system whether it keeps the registers
 * (shrincs_avx2_lanes_detected). The portable compression (sha256_portable.h) stays the reference: the tests compare
 * both.
 *
 * Written from FIPS 180-4 and the description of the instructions in Intel's Software Developer's Manual, volume 2.
 */
#ifndef SHRINCS_SHA256_AVX2_LANES_H
#define SHRINCS_SHA256_AVX2_LANES_H

#include "sha256_x86_lanes.h"

/* GCC does not align a vector of 32 bytes on the stack of Windows, and the program would stop there: plain C then. */
#if SHRINCS_HAS_X86_LANES && defined(SHRINCS_X86_AVX2) && SHRINCS_X86_AVX2 && (!defined(_WIN32) || defined(__clang__))

#define SHRINCS_HAS_AVX2_LANES 1

#include <cpuid.h>
#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "params.h"
#include "sha256_portable.h"
#include "vector_registers.h"

#define SHRINCS_AVX2_ATTRIBUTE __attribute__((target("avx2")))
/* As in the other engines (arm_one_block.h): without optimisation, the helpers stay calls. */
#if defined(__OPTIMIZE__)
#define SHRINCS_AVX2_HELPER SHRINCS_AVX2_ATTRIBUTE __attribute__((always_inline)) inline
#else
#define SHRINCS_AVX2_HELPER SHRINCS_AVX2_ATTRIBUTE inline
#endif

/* Hashes side by side: one for each word of a vector. */
#define SHRINCS_AVX2_LANES 8u
/* Words of a 16-byte value: as many vectors hold eight values, their first words in the first one, and so on. */
#define SHRINCS_AVX2_VALUE_WORDS (SHRINCS_HASH_SIZE_BYTES / SHRINCS_WORD_SIZE_BYTES)

/* CPUID leaf 7: AVX2 (Intel SDM, volume 2, "CPUID"). */
#define SHRINCS_CPUID_EBX_AVX2 (1u << 5)

/* Whether the running processor has AVX2, and the system keeps the registers that it works on. */
static int shrincs_avx2_lanes_detected(void) {
    unsigned int eax = 0;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    if (shrincs_widest_registers() == SHRINCS_SSE_REGISTERS ||
        (unsigned int)__get_cpuid_max(0, NULL) < SHRINCS_CPUID_EXTENDED_FEATURES_LEAF) {
        return 0;
    }
    __cpuid_count(SHRINCS_CPUID_EXTENDED_FEATURES_LEAF, 0, eax, ebx, ecx, edx);
    return (ebx & SHRINCS_CPUID_EBX_AVX2) != 0;
}

/* ---- Vectors. */

/* `word` for the eight hashes. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_repeated(uint32_t word) {
    return _mm256_set1_epi32((int)word);
}

/* 0 for the first hash, 1 for the second one, up to 7. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_lane_numbers(void) {
    return _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
}

/* One word for each hash, from memory of any alignment. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_load_words(const uint32_t words[SHRINCS_AVX2_LANES]) {
    return _mm256_loadu_si256((const __m256i *)(const void *)words);
}

/* The low half of each word, in the place of its high half. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_low_halves_raised(__m256i words) {
    return _mm256_slli_epi32(words, 16);
}

/* The high half of each word, as a number. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_high_halves(__m256i words) {
    return _mm256_srli_epi32(words, 16);
}

/* The word of a message that begins in the middle of `first` and ends in the middle of `second`. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_straddling(__m256i first, __m256i second) {
    return _mm256_or_si256(shrincs_avx2_low_halves_raised(first), shrincs_avx2_high_halves(second));
}

/* Between the bytes of a message and its big-endian words (section 3.1). */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_reverse_word_bytes(__m256i words) {
    const __m256i source_bytes = _mm256_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15,
                                                 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    return _mm256_shuffle_epi8(words, source_bytes);
}

/* Exchanges rows and columns in each half of four vectors: the four words of a value on one side, the same word of the
 * eight values on the other. Its own inverse. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_transpose(__m256i vectors[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i low_of_the_first_two = _mm256_unpacklo_epi32(vectors[0], vectors[1]);
    __m256i high_of_the_first_two = _mm256_unpackhi_epi32(vectors[0], vectors[1]);
    __m256i low_of_the_last_two = _mm256_unpacklo_epi32(vectors[2], vectors[3]);
    __m256i high_of_the_last_two = _mm256_unpackhi_epi32(vectors[2], vectors[3]);
    vectors[0] = _mm256_unpacklo_epi64(low_of_the_first_two, low_of_the_last_two);
    vectors[1] = _mm256_unpackhi_epi64(low_of_the_first_two, low_of_the_last_two);
    vectors[2] = _mm256_unpacklo_epi64(high_of_the_first_two, high_of_the_last_two);
    vectors[3] = _mm256_unpackhi_epi64(high_of_the_first_two, high_of_the_last_two);
}

/* Eight 16-byte values, one for each hash, as big-endian words. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_load_values(__m256i values[SHRINCS_AVX2_VALUE_WORDS],
                                                         const unsigned char *const sources[SHRINCS_AVX2_LANES]) {
    for (size_t place = 0; place < SHRINCS_AVX2_VALUE_WORDS; place++) {
        __m128i low = _mm_loadu_si128((const __m128i *)(const void *)sources[place]);
        __m128i high = _mm_loadu_si128((const __m128i *)(const void *)sources[place + SHRINCS_AVX2_VALUE_WORDS]);
        __m256i both = _mm256_inserti128_si256(_mm256_castsi128_si256(low), high, 1);
        values[place] = shrincs_avx2_reverse_word_bytes(both);
    }
    shrincs_avx2_transpose(values);
}

/* The bytes of the value of each hash. */
static SHRINCS_AVX2_HELPER void
shrincs_avx2_store_values(unsigned char outputs[SHRINCS_AVX2_LANES][SHRINCS_HASH_SIZE_BYTES],
                          const __m256i values[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i rows[SHRINCS_AVX2_VALUE_WORDS] = {values[0], values[1], values[2], values[3]};
    shrincs_avx2_transpose(rows);
    for (size_t place = 0; place < SHRINCS_AVX2_VALUE_WORDS; place++) {
        __m256i both = shrincs_avx2_reverse_word_bytes(rows[place]);
        _mm_storeu_si128((__m128i *)(void *)outputs[place], _mm256_castsi256_si128(both));
        _mm_storeu_si128((__m128i *)(void *)outputs[place + SHRINCS_AVX2_VALUE_WORDS],
                         _mm256_extracti128_si256(both, 1));
    }
}

/* ---- The functions of section 4.1.2. */

/* `bits` is a constant in each call. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_rotate_right(__m256i words, int bits) {
    return _mm256_xor_si256(_mm256_srli_epi32(words, bits), _mm256_slli_epi32(words, (int)SHRINCS_WORD_BITS - bits));
}

/* (4.2): Ch. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_choose(__m256i word_e, __m256i word_f, __m256i word_g) {
    return _mm256_or_si256(_mm256_and_si256(word_e, word_f), _mm256_andnot_si256(word_e, word_g));
}

/* (4.3): Maj, that is b, but for the bits where it differs from both others. What a round makes of a and b is what the
 * next one needs of b and c: the compiler computes it once. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_majority(__m256i word_a, __m256i word_b, __m256i word_c) {
    __m256i differs_from_both = _mm256_and_si256(_mm256_xor_si256(word_a, word_b), _mm256_xor_si256(word_b, word_c));
    return _mm256_xor_si256(word_b, differs_from_both);
}

/* (4.4) to (4.7): Sigma0, Sigma1, sigma0, sigma1. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_big_sigma_zero(__m256i words) {
    __m256i by_2_and_13 = _mm256_xor_si256(shrincs_avx2_rotate_right(words, 2), shrincs_avx2_rotate_right(words, 13));
    return _mm256_xor_si256(by_2_and_13, shrincs_avx2_rotate_right(words, 22));
}

static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_big_sigma_one(__m256i words) {
    __m256i by_6_and_11 = _mm256_xor_si256(shrincs_avx2_rotate_right(words, 6), shrincs_avx2_rotate_right(words, 11));
    return _mm256_xor_si256(by_6_and_11, shrincs_avx2_rotate_right(words, 25));
}

static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_small_sigma_zero(__m256i words) {
    __m256i by_7_and_18 = _mm256_xor_si256(shrincs_avx2_rotate_right(words, 7), shrincs_avx2_rotate_right(words, 18));
    return _mm256_xor_si256(by_7_and_18, _mm256_srli_epi32(words, 3));
}

static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_small_sigma_one(__m256i words) {
    __m256i by_17_and_19 = _mm256_xor_si256(shrincs_avx2_rotate_right(words, 17), shrincs_avx2_rotate_right(words, 19));
    return _mm256_xor_si256(by_17_and_19, _mm256_srli_epi32(words, 10));
}

/* ---- The rounds and the schedule. `round` and `place` are constants in each call: the words of the state and of the
 * schedule stay where they are, and change name. */

/* The round `round` (section 6.2.2, step 3), on the word of the schedule that it takes. A round writes two words only,
 * d (the next e) and h (the next a). */
static SHRINCS_AVX2_HELPER void shrincs_avx2_round(__m256i state[SHRINCS_STATE_WORDS], __m256i schedule_word,
                                                   size_t round) {
    size_t place_of_a = (SHRINCS_ROUNDS_PER_BLOCK - round) % SHRINCS_STATE_WORDS;
    __m256i word_a = state[place_of_a];
    __m256i word_b = state[(place_of_a + 1u) % SHRINCS_STATE_WORDS];
    __m256i word_c = state[(place_of_a + 2u) % SHRINCS_STATE_WORDS];
    __m256i *word_d = &state[(place_of_a + 3u) % SHRINCS_STATE_WORDS];
    __m256i word_e = state[(place_of_a + 4u) % SHRINCS_STATE_WORDS];
    __m256i word_f = state[(place_of_a + 5u) % SHRINCS_STATE_WORDS];
    __m256i word_g = state[(place_of_a + 6u) % SHRINCS_STATE_WORDS];
    __m256i *word_h = &state[(place_of_a + 7u) % SHRINCS_STATE_WORDS];
    __m256i constant_plus_word = _mm256_add_epi32(schedule_word, shrincs_avx2_repeated(SHRINCS_ROUND_CONSTANTS[round]));
    __m256i temporary_one = _mm256_add_epi32(*word_h, constant_plus_word);
    temporary_one = _mm256_add_epi32(temporary_one, shrincs_avx2_choose(word_e, word_f, word_g));
    temporary_one = _mm256_add_epi32(temporary_one, shrincs_avx2_big_sigma_one(word_e));
    __m256i temporary_two =
        _mm256_add_epi32(shrincs_avx2_majority(word_a, word_b, word_c), shrincs_avx2_big_sigma_zero(word_a));
    *word_d = _mm256_add_epi32(*word_d, temporary_one);
    *word_h = _mm256_add_epi32(temporary_one, temporary_two);
}

/* Four rounds from `first_round`, on the four words from `words`. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_four_rounds(__m256i state[SHRINCS_STATE_WORDS], const __m256i *words,
                                                         size_t first_round) {
    shrincs_avx2_round(state, words[0], first_round);
    shrincs_avx2_round(state, words[1], first_round + 1u);
    shrincs_avx2_round(state, words[2], first_round + 2u);
    shrincs_avx2_round(state, words[3], first_round + 3u);
}

/* W_t from the words that it depends on (section 6.2.2, step 1), `sixteen_and_fifteen_back` being W_t-16 +
 * sigma0(W_t-15). */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_next_word(__m256i sixteen_and_fifteen_back, __m256i seven_back,
                                                          __m256i two_back) {
    return _mm256_add_epi32(_mm256_add_epi32(sixteen_and_fifteen_back, seven_back),
                            shrincs_avx2_small_sigma_one(two_back));
}

/* Replaces the word at `place` by the one that comes sixteen later. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_extend(__m256i schedule[SHRINCS_BLOCK_WORDS], size_t place) {
    __m256i fifteen_back = schedule[(place + 1u) % SHRINCS_BLOCK_WORDS];
    schedule[place] = shrincs_avx2_next_word(
        _mm256_add_epi32(schedule[place], shrincs_avx2_small_sigma_zero(fifteen_back)),
        schedule[(place + 9u) % SHRINCS_BLOCK_WORDS], schedule[(place + 14u) % SHRINCS_BLOCK_WORDS]);
}

static SHRINCS_AVX2_HELPER void shrincs_avx2_extend_four(__m256i schedule[SHRINCS_BLOCK_WORDS], size_t first_place) {
    shrincs_avx2_extend(schedule, first_place);
    shrincs_avx2_extend(schedule, first_place + 1u);
    shrincs_avx2_extend(schedule, first_place + 2u);
    shrincs_avx2_extend(schedule, first_place + 3u);
}

/* Four rounds of the last three quarters of a block, each on words that are made just before. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_four_extended_rounds(__m256i state[SHRINCS_STATE_WORDS],
                                                                  __m256i schedule[SHRINCS_BLOCK_WORDS],
                                                                  size_t first_round) {
    size_t first_place = first_round % SHRINCS_BLOCK_WORDS;
    shrincs_avx2_extend_four(schedule, first_place);
    shrincs_avx2_four_rounds(state, &schedule[first_place], first_round);
}

static SHRINCS_AVX2_HELPER void shrincs_avx2_sixteen_extended_rounds(__m256i state[SHRINCS_STATE_WORDS],
                                                                     __m256i schedule[SHRINCS_BLOCK_WORDS],
                                                                     size_t first_round) {
    shrincs_avx2_four_extended_rounds(state, schedule, first_round);
    shrincs_avx2_four_extended_rounds(state, schedule, first_round + 4u);
    shrincs_avx2_four_extended_rounds(state, schedule, first_round + 8u);
    shrincs_avx2_four_extended_rounds(state, schedule, first_round + 12u);
}

/* ---- Whole blocks. */

/* The same state for the eight hashes. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_load_state(__m256i state[SHRINCS_STATE_WORDS],
                                                        const shrincs_sha256_state *source) {
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        state[word] = shrincs_avx2_repeated(source->words[word]);
    }
}

/* The first half of the state added to that of the start (section 6.2.2, step 4): the 16 bytes that a hash of BIP 363
 * keeps. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_outputs(__m256i outputs[SHRINCS_AVX2_VALUE_WORDS],
                                                     const __m256i start[SHRINCS_STATE_WORDS],
                                                     const __m256i state[SHRINCS_STATE_WORDS]) {
    for (size_t word = 0; word < SHRINCS_AVX2_VALUE_WORDS; word++) {
        outputs[word] = _mm256_add_epi32(state[word], start[word]);
    }
}

/* Compresses one block of eight messages, given as words, into their states. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_compress(__m256i states[SHRINCS_STATE_WORDS],
                                                         const __m256i block[SHRINCS_BLOCK_WORDS]) {
    __m256i state[SHRINCS_STATE_WORDS];
    __m256i schedule[SHRINCS_BLOCK_WORDS];
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        state[word] = states[word];
    }
    for (size_t word = 0; word < SHRINCS_BLOCK_WORDS; word++) {
        schedule[word] = block[word];
    }
    shrincs_avx2_four_rounds(state, schedule, 0);
    shrincs_avx2_four_rounds(state, &schedule[4], 4u);
    shrincs_avx2_four_rounds(state, &schedule[8], 8u);
    shrincs_avx2_four_rounds(state, &schedule[12], 12u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 16u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 32u);
    shrincs_avx2_sixteen_extended_rounds(state, schedule, 48u);
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        states[word] = _mm256_add_epi32(states[word], state[word]);
    }
}

/* The words of one block of each of eight messages. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_load_blocks(__m256i words[SHRINCS_BLOCK_WORDS],
                                                         const shrincs_block *const blocks[SHRINCS_AVX2_LANES]) {
    for (size_t word = 0; word < SHRINCS_BLOCK_WORDS; word += SHRINCS_AVX2_VALUE_WORDS) {
        const unsigned char *sources[SHRINCS_AVX2_LANES];
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            sources[lane] = &blocks[lane]->bytes[SHRINCS_WORD_SIZE_BYTES * word];
        }
        shrincs_avx2_load_values(&words[word], sources);
    }
}

/* What the lane `lane` works on, in the group that begins at `first`: when fewer than eight are left, the last one
 * fills the other lanes, and what they give is dropped. */
static size_t shrincs_avx2_in_lane(size_t first, size_t lane, size_t count) {
    return first + lane < count ? first + lane : count - 1u;
}

/* The values of the lanes that work on something of their own, one after the other from `outputs` + 16 * `first`. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_store_group(unsigned char *outputs,
                                                         const __m256i values[SHRINCS_AVX2_VALUE_WORDS], size_t first,
                                                         size_t count) {
    unsigned char lanes[SHRINCS_AVX2_LANES][SHRINCS_HASH_SIZE_BYTES];
    size_t lane_count = count - first < SHRINCS_AVX2_LANES ? count - first : SHRINCS_AVX2_LANES;
    shrincs_avx2_store_values(lanes, values);
    memcpy(&outputs[SHRINCS_HASH_SIZE_BYTES * first], lanes, SHRINCS_HASH_SIZE_BYTES * lane_count);
}

/* For each block, the first 16 bytes of the state that compressing it into `start_state` gives. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_hash_blocks(const shrincs_sha256_state *start_state,
                                                            const shrincs_block *blocks, size_t block_count,
                                                            unsigned char *outputs) {
    for (size_t first = 0; first < block_count; first += SHRINCS_AVX2_LANES) {
        const shrincs_block *group[SHRINCS_AVX2_LANES];
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            group[lane] = &blocks[shrincs_avx2_in_lane(first, lane, block_count)];
        }
        __m256i words[SHRINCS_BLOCK_WORDS];
        shrincs_avx2_load_blocks(words, group);
        __m256i states[SHRINCS_STATE_WORDS];
        shrincs_avx2_load_state(states, start_state);
        shrincs_avx2_compress(states, words);
        shrincs_avx2_store_group(outputs, states, first, block_count);
    }
}

#else

#define SHRINCS_HAS_AVX2_LANES 0

#endif

#endif
