/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The SHA-256 compression function of FIPS 180-4 (August 2015), in plain C. Section numbers
 * refer to FIPS 180-4.
 *
 * It is the reference every faster engine is compared with, and the engine of every processor and of every
 * build without another one. The rounds go eight by eight, the working variables renamed
 * instead of moved, and the message schedule sixteen words at a time, in a ring of sixteen words. The
 * two-block form puts the rounds of two independent blocks side by side, so that a wide out-of-order
 * processor runs both at once.
 */
#ifndef SHRINCS_SHA256_PORTABLE_H
#define SHRINCS_SHA256_PORTABLE_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

/* Section 6.2: eight words in the hash value. */
#define SHRINCS_STATE_WORDS 8u
/* Section 3.1: SHA-256 works on 32-bit words. */
#define SHRINCS_WORD_SIZE_BYTES 4u
/* Section 6.2.2: 64 rounds per block. */
#define SHRINCS_ROUNDS_PER_BLOCK 64u
/* Section 6.2.2, step 1: a block gives the first 16 words of the schedule. */
#define SHRINCS_BLOCK_WORDS (SHRINCS_SHA256_BLOCK_SIZE_BYTES / SHRINCS_WORD_SIZE_BYTES)
/* Bits of a word. */
#define SHRINCS_WORD_BITS 32u

/* A compression is one straight line of code. A compiler left to itself calls the functions below,
 * and moves every word through the memory each time. */
#if defined(__GNUC__) || defined(__clang__)
#define SHRINCS_ALWAYS_INLINE static inline __attribute__((always_inline))
#elif defined(_MSC_VER)
#define SHRINCS_ALWAYS_INLINE static __forceinline
#else
#define SHRINCS_ALWAYS_INLINE static inline
#endif

/* Section 6.2: the hash value H, eight 32-bit words. */
typedef struct shrincs_sha256_state {
    uint32_t words[SHRINCS_STATE_WORDS];
} shrincs_sha256_state;

/* One SHA-256 block. */
typedef struct shrincs_block {
    unsigned char bytes[SHRINCS_SHA256_BLOCK_SIZE_BYTES];
} shrincs_block;

/* Section 5.3.3: the initial hash value. */
static const shrincs_sha256_state SHRINCS_INITIAL_STATE = {
    {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u}};

/* Section 4.2.2: the first 32 bits of the fractional parts of the cube roots of the first
 * 64 primes. */
static const uint32_t SHRINCS_ROUND_CONSTANTS[SHRINCS_ROUNDS_PER_BLOCK] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

/* The eight words of `source`, read then written one by one: the proofs follow words, not a struct
 * assigned whole. */
SHRINCS_ALWAYS_INLINE void shrincs_copy_state(shrincs_sha256_state *destination, const shrincs_sha256_state *source) {
    uint32_t a = source->words[0];
    uint32_t b = source->words[1];
    uint32_t c = source->words[2];
    uint32_t d = source->words[3];
    uint32_t e = source->words[4];
    uint32_t f = source->words[5];
    uint32_t g = source->words[6];
    uint32_t h = source->words[7];
    destination->words[0] = a;
    destination->words[1] = b;
    destination->words[2] = c;
    destination->words[3] = d;
    destination->words[4] = e;
    destination->words[5] = f;
    destination->words[6] = g;
    destination->words[7] = h;
}

static inline uint32_t shrincs_rotate_right(uint32_t word, unsigned rotation_bits) {
    return (word >> rotation_bits) | (word << (SHRINCS_WORD_BITS - rotation_bits));
}

/* Section 4.1.2, (4.2): Ch. */
static inline uint32_t shrincs_choose(uint32_t word_e, uint32_t word_f, uint32_t word_g) {
    return (word_e & word_f) ^ (~word_e & word_g);
}

/* Section 4.1.2, (4.3): Maj. */
static inline uint32_t shrincs_majority(uint32_t word_a, uint32_t word_b, uint32_t word_c) {
    return (word_a & word_b) ^ (word_a & word_c) ^ (word_b & word_c);
}

/* Section 4.1.2, (4.4) to (4.7): Sigma0, Sigma1, sigma0, sigma1. */
static inline uint32_t shrincs_big_sigma_zero(uint32_t word) {
    return shrincs_rotate_right(word, 2u) ^ shrincs_rotate_right(word, 13u) ^ shrincs_rotate_right(word, 22u);
}

static inline uint32_t shrincs_big_sigma_one(uint32_t word) {
    return shrincs_rotate_right(word, 6u) ^ shrincs_rotate_right(word, 11u) ^ shrincs_rotate_right(word, 25u);
}

static inline uint32_t shrincs_small_sigma_zero(uint32_t word) {
    return shrincs_rotate_right(word, 7u) ^ shrincs_rotate_right(word, 18u) ^ (word >> 3);
}

static inline uint32_t shrincs_small_sigma_one(uint32_t word) {
    return shrincs_rotate_right(word, 17u) ^ shrincs_rotate_right(word, 19u) ^ (word >> 10);
}

/* The big-endian word that starts at `first_byte` of a block (section 3.1, item 2). */
static inline uint32_t shrincs_block_word(const shrincs_block *block, size_t first_byte) {
    return ((uint32_t)block->bytes[first_byte] << 24) | ((uint32_t)block->bytes[first_byte + 1u] << 16) |
           ((uint32_t)block->bytes[first_byte + 2u] << 8) | (uint32_t)block->bytes[first_byte + 3u];
}

/* The 16 words of a block, the first of the schedule (section 6.2.2, step 1). */
SHRINCS_ALWAYS_INLINE void shrincs_block_words(uint32_t ring[SHRINCS_BLOCK_WORDS], const shrincs_block *block) {
    ring[0] = shrincs_block_word(block, 0u);
    ring[1] = shrincs_block_word(block, 4u);
    ring[2] = shrincs_block_word(block, 8u);
    ring[3] = shrincs_block_word(block, 12u);
    ring[4] = shrincs_block_word(block, 16u);
    ring[5] = shrincs_block_word(block, 20u);
    ring[6] = shrincs_block_word(block, 24u);
    ring[7] = shrincs_block_word(block, 28u);
    ring[8] = shrincs_block_word(block, 32u);
    ring[9] = shrincs_block_word(block, 36u);
    ring[10] = shrincs_block_word(block, 40u);
    ring[11] = shrincs_block_word(block, 44u);
    ring[12] = shrincs_block_word(block, 48u);
    ring[13] = shrincs_block_word(block, 52u);
    ring[14] = shrincs_block_word(block, 56u);
    ring[15] = shrincs_block_word(block, 60u);
}

/* W_t from the four words it depends on (section 6.2.2, step 1). */
static inline uint32_t shrincs_next_word(uint32_t sixteen_back, uint32_t fifteen_back, uint32_t seven_back,
                                         uint32_t two_back) {
    return shrincs_small_sigma_one(two_back) + seven_back + shrincs_small_sigma_zero(fifteen_back) + sixteen_back;
}

/* The next sixteen words of the schedule replace the sixteen before them. */
SHRINCS_ALWAYS_INLINE void shrincs_next_sixteen_words(uint32_t ring[SHRINCS_BLOCK_WORDS]) {
    ring[0] = shrincs_next_word(ring[0], ring[1], ring[9], ring[14]);
    ring[1] = shrincs_next_word(ring[1], ring[2], ring[10], ring[15]);
    ring[2] = shrincs_next_word(ring[2], ring[3], ring[11], ring[0]);
    ring[3] = shrincs_next_word(ring[3], ring[4], ring[12], ring[1]);
    ring[4] = shrincs_next_word(ring[4], ring[5], ring[13], ring[2]);
    ring[5] = shrincs_next_word(ring[5], ring[6], ring[14], ring[3]);
    ring[6] = shrincs_next_word(ring[6], ring[7], ring[15], ring[4]);
    ring[7] = shrincs_next_word(ring[7], ring[8], ring[0], ring[5]);
    ring[8] = shrincs_next_word(ring[8], ring[9], ring[1], ring[6]);
    ring[9] = shrincs_next_word(ring[9], ring[10], ring[2], ring[7]);
    ring[10] = shrincs_next_word(ring[10], ring[11], ring[3], ring[8]);
    ring[11] = shrincs_next_word(ring[11], ring[12], ring[4], ring[9]);
    ring[12] = shrincs_next_word(ring[12], ring[13], ring[5], ring[10]);
    ring[13] = shrincs_next_word(ring[13], ring[14], ring[6], ring[11]);
    ring[14] = shrincs_next_word(ring[14], ring[15], ring[7], ring[12]);
    ring[15] = shrincs_next_word(ring[15], ring[0], ring[8], ring[13]);
}

/* T1 of section 6.2.2, step 3, `constant_plus_word` being K_t + W_t. */
static inline uint32_t shrincs_temporary_one(uint32_t word_e, uint32_t word_f, uint32_t word_g, uint32_t word_h,
                                             uint32_t constant_plus_word) {
    return word_h + shrincs_big_sigma_one(word_e) + shrincs_choose(word_e, word_f, word_g) + constant_plus_word;
}

/* T2 of section 6.2.2, step 3. */
static inline uint32_t shrincs_temporary_two(uint32_t word_a, uint32_t word_b, uint32_t word_c) {
    return shrincs_big_sigma_zero(word_a) + shrincs_majority(word_a, word_b, word_c);
}

/* Eight rounds from round `first_round`, on the words of the ring from `first_word`. A round writes only
 * two variables, d (the next e) and h (the next a): the others change name, and after eight rounds every
 * one is back in its place. */
SHRINCS_ALWAYS_INLINE void shrincs_eight_rounds(uint32_t working[SHRINCS_STATE_WORDS],
                                                const uint32_t ring[SHRINCS_BLOCK_WORDS], size_t first_word,
                                                size_t first_round) {
    uint32_t a = working[0];
    uint32_t b = working[1];
    uint32_t c = working[2];
    uint32_t d = working[3];
    uint32_t e = working[4];
    uint32_t f = working[5];
    uint32_t g = working[6];
    uint32_t h = working[7];
    uint32_t temporary_one = shrincs_temporary_one(e, f, g, h, ring[first_word] + SHRINCS_ROUND_CONSTANTS[first_round]);
    d += temporary_one;
    h = temporary_one + shrincs_temporary_two(a, b, c);
    temporary_one =
        shrincs_temporary_one(d, e, f, g, ring[first_word + 1u] + SHRINCS_ROUND_CONSTANTS[first_round + 1u]);
    c += temporary_one;
    g = temporary_one + shrincs_temporary_two(h, a, b);
    temporary_one =
        shrincs_temporary_one(c, d, e, f, ring[first_word + 2u] + SHRINCS_ROUND_CONSTANTS[first_round + 2u]);
    b += temporary_one;
    f = temporary_one + shrincs_temporary_two(g, h, a);
    temporary_one =
        shrincs_temporary_one(b, c, d, e, ring[first_word + 3u] + SHRINCS_ROUND_CONSTANTS[first_round + 3u]);
    a += temporary_one;
    e = temporary_one + shrincs_temporary_two(f, g, h);
    temporary_one =
        shrincs_temporary_one(a, b, c, d, ring[first_word + 4u] + SHRINCS_ROUND_CONSTANTS[first_round + 4u]);
    h += temporary_one;
    d = temporary_one + shrincs_temporary_two(e, f, g);
    temporary_one =
        shrincs_temporary_one(h, a, b, c, ring[first_word + 5u] + SHRINCS_ROUND_CONSTANTS[first_round + 5u]);
    g += temporary_one;
    c = temporary_one + shrincs_temporary_two(d, e, f);
    temporary_one =
        shrincs_temporary_one(g, h, a, b, ring[first_word + 6u] + SHRINCS_ROUND_CONSTANTS[first_round + 6u]);
    f += temporary_one;
    b = temporary_one + shrincs_temporary_two(c, d, e);
    temporary_one =
        shrincs_temporary_one(f, g, h, a, ring[first_word + 7u] + SHRINCS_ROUND_CONSTANTS[first_round + 7u]);
    e += temporary_one;
    a = temporary_one + shrincs_temporary_two(b, c, d);
    working[0] = a;
    working[1] = b;
    working[2] = c;
    working[3] = d;
    working[4] = e;
    working[5] = f;
    working[6] = g;
    working[7] = h;
}

/* Sixteen rounds from round `first_round`, on the sixteen words of the ring. */
SHRINCS_ALWAYS_INLINE void shrincs_sixteen_rounds(uint32_t working[SHRINCS_STATE_WORDS],
                                                  const uint32_t ring[SHRINCS_BLOCK_WORDS], size_t first_round) {
    shrincs_eight_rounds(working, ring, 0, first_round);
    shrincs_eight_rounds(working, ring, 8u, first_round + 8u);
}

/* The working variables start as the hash value (section 6.2.2, step 2). */
SHRINCS_ALWAYS_INLINE void shrincs_start_working(uint32_t working[SHRINCS_STATE_WORDS],
                                                 const shrincs_sha256_state *state) {
    working[0] = state->words[0];
    working[1] = state->words[1];
    working[2] = state->words[2];
    working[3] = state->words[3];
    working[4] = state->words[4];
    working[5] = state->words[5];
    working[6] = state->words[6];
    working[7] = state->words[7];
}

/* Adds the working variables to the hash value (section 6.2.2, step 4). */
SHRINCS_ALWAYS_INLINE void shrincs_add_working(shrincs_sha256_state *state,
                                               const uint32_t working[SHRINCS_STATE_WORDS]) {
    state->words[0] += working[0];
    state->words[1] += working[1];
    state->words[2] += working[2];
    state->words[3] += working[3];
    state->words[4] += working[4];
    state->words[5] += working[5];
    state->words[6] += working[6];
    state->words[7] += working[7];
}

/* Section 6.2.2: compresses one block into `state`. */
static void shrincs_compress_block_portable(shrincs_sha256_state *state, const shrincs_block *block) {
    uint32_t ring[SHRINCS_BLOCK_WORDS];
    uint32_t working[SHRINCS_STATE_WORDS];
    shrincs_block_words(ring, block);
    shrincs_start_working(working, state);
    shrincs_sixteen_rounds(working, ring, 0);
    shrincs_next_sixteen_words(ring);
    shrincs_sixteen_rounds(working, ring, 16u);
    shrincs_next_sixteen_words(ring);
    shrincs_sixteen_rounds(working, ring, 32u);
    shrincs_next_sixteen_words(ring);
    shrincs_sixteen_rounds(working, ring, 48u);
    shrincs_add_working(state, working);
}

/* Sixteen rounds of two blocks from round `first_round`, eight of one, then eight of the other. */
SHRINCS_ALWAYS_INLINE void shrincs_sixteen_rounds_of_both(uint32_t first_working[SHRINCS_STATE_WORDS],
                                                          uint32_t second_working[SHRINCS_STATE_WORDS],
                                                          const uint32_t first_ring[SHRINCS_BLOCK_WORDS],
                                                          const uint32_t second_ring[SHRINCS_BLOCK_WORDS],
                                                          size_t first_round) {
    shrincs_eight_rounds(first_working, first_ring, 0, first_round);
    shrincs_eight_rounds(second_working, second_ring, 0, first_round);
    shrincs_eight_rounds(first_working, first_ring, 8u, first_round + 8u);
    shrincs_eight_rounds(second_working, second_ring, 8u, first_round + 8u);
}

/* Two independent blocks into two states, their rounds side by side. */
static void shrincs_compress_two_blocks_portable(shrincs_sha256_state *first_state, shrincs_sha256_state *second_state,
                                                 const shrincs_block *first_block, const shrincs_block *second_block) {
    uint32_t first_ring[SHRINCS_BLOCK_WORDS];
    uint32_t second_ring[SHRINCS_BLOCK_WORDS];
    uint32_t first_working[SHRINCS_STATE_WORDS];
    uint32_t second_working[SHRINCS_STATE_WORDS];
    shrincs_block_words(first_ring, first_block);
    shrincs_block_words(second_ring, second_block);
    shrincs_start_working(first_working, first_state);
    shrincs_start_working(second_working, second_state);
    shrincs_sixteen_rounds_of_both(first_working, second_working, first_ring, second_ring, 0);
    shrincs_next_sixteen_words(first_ring);
    shrincs_next_sixteen_words(second_ring);
    shrincs_sixteen_rounds_of_both(first_working, second_working, first_ring, second_ring, 16u);
    shrincs_next_sixteen_words(first_ring);
    shrincs_next_sixteen_words(second_ring);
    shrincs_sixteen_rounds_of_both(first_working, second_working, first_ring, second_ring, 32u);
    shrincs_next_sixteen_words(first_ring);
    shrincs_next_sixteen_words(second_ring);
    shrincs_sixteen_rounds_of_both(first_working, second_working, first_ring, second_ring, 48u);
    shrincs_add_working(first_state, first_working);
    shrincs_add_working(second_state, second_working);
}

#endif
