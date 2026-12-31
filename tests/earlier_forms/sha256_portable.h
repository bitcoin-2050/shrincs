/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The SHA-256 compression function of FIPS 180-4 (August 2015), in plain C. Section numbers
 * refer to FIPS 180-4.
 *
 * It is the reference every faster engine is compared with, and the engine of every target
 * without the ARM SHA-2 instructions. The 64 rounds are written out by macros, the working
 * variables renamed instead of moved, and the message schedule computed sixteen words at
 * a time in a ring of sixteen named words. The two-block form writes the rounds of two
 * independent blocks side by side, so that a wide out-of-order processor runs both at once.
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

/* The block's 16 big-endian words (section 3.1, item 2). */
static inline uint32_t shrincs_block_word(const shrincs_block *block, size_t word_index) {
    const unsigned char *word_bytes = &block->bytes[SHRINCS_WORD_SIZE_BYTES * word_index];
    return ((uint32_t)word_bytes[0] << 24) | ((uint32_t)word_bytes[1] << 16) | ((uint32_t)word_bytes[2] << 8) |
           (uint32_t)word_bytes[3];
}

/* One round (section 6.2.2, step 3) on eight named variables, K_t + W_t given: only d (the
 * next e) and h (the next a) are written. The caller names the variables in their roles for
 * this round, so the 64 rounds rename instead of moving values. */
#define SHRINCS_ROUND(a, b, c, d, e, f, g, h, constant_plus_word)                                                      \
    do {                                                                                                               \
        uint32_t temporary_one =                                                                                       \
            (h) + shrincs_big_sigma_one(e) + shrincs_choose((e), (f), (g)) + (constant_plus_word);                     \
        uint32_t temporary_two = shrincs_big_sigma_zero(a) + shrincs_majority((a), (b), (c));                          \
        (d) += temporary_one;                                                                                          \
        (h) = temporary_one + temporary_two;                                                                           \
    } while (0)

/* Eight rounds from round `first`, on the schedule words w0 to w7, the roles renamed one
 * slot per round. */
#define SHRINCS_EIGHT_ROUNDS(first, w0, w1, w2, w3, w4, w5, w6, w7, a, b, c, d, e, f, g, h)                            \
    do {                                                                                                               \
        SHRINCS_ROUND(a, b, c, d, e, f, g, h, (w0) + SHRINCS_ROUND_CONSTANTS[(first)]);                                \
        SHRINCS_ROUND(h, a, b, c, d, e, f, g, (w1) + SHRINCS_ROUND_CONSTANTS[(first) + 1u]);                           \
        SHRINCS_ROUND(g, h, a, b, c, d, e, f, (w2) + SHRINCS_ROUND_CONSTANTS[(first) + 2u]);                           \
        SHRINCS_ROUND(f, g, h, a, b, c, d, e, (w3) + SHRINCS_ROUND_CONSTANTS[(first) + 3u]);                           \
        SHRINCS_ROUND(e, f, g, h, a, b, c, d, (w4) + SHRINCS_ROUND_CONSTANTS[(first) + 4u]);                           \
        SHRINCS_ROUND(d, e, f, g, h, a, b, c, (w5) + SHRINCS_ROUND_CONSTANTS[(first) + 5u]);                           \
        SHRINCS_ROUND(c, d, e, f, g, h, a, b, (w6) + SHRINCS_ROUND_CONSTANTS[(first) + 6u]);                           \
        SHRINCS_ROUND(b, c, d, e, f, g, h, a, (w7) + SHRINCS_ROUND_CONSTANTS[(first) + 7u]);                           \
    } while (0)

/* W_t replaces W_t-16 in the 16-word ring (section 6.2.2, step 1). */
#define SHRINCS_EXTEND(sixteen_back, fifteen_back, seven_back, two_back)                                               \
    (sixteen_back) =                                                                                                   \
        shrincs_small_sigma_one(two_back) + (seven_back) + shrincs_small_sigma_zero(fifteen_back) + (sixteen_back)

/* Sixteen schedule words computed in the ring, in order, before the rounds that use them. */
#define SHRINCS_EXTEND_SIXTEEN(w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15)                   \
    do {                                                                                                               \
        SHRINCS_EXTEND(w0, w1, w9, w14);                                                                               \
        SHRINCS_EXTEND(w1, w2, w10, w15);                                                                              \
        SHRINCS_EXTEND(w2, w3, w11, w0);                                                                               \
        SHRINCS_EXTEND(w3, w4, w12, w1);                                                                               \
        SHRINCS_EXTEND(w4, w5, w13, w2);                                                                               \
        SHRINCS_EXTEND(w5, w6, w14, w3);                                                                               \
        SHRINCS_EXTEND(w6, w7, w15, w4);                                                                               \
        SHRINCS_EXTEND(w7, w8, w0, w5);                                                                                \
        SHRINCS_EXTEND(w8, w9, w1, w6);                                                                                \
        SHRINCS_EXTEND(w9, w10, w2, w7);                                                                               \
        SHRINCS_EXTEND(w10, w11, w3, w8);                                                                              \
        SHRINCS_EXTEND(w11, w12, w4, w9);                                                                              \
        SHRINCS_EXTEND(w12, w13, w5, w10);                                                                             \
        SHRINCS_EXTEND(w13, w14, w6, w11);                                                                             \
        SHRINCS_EXTEND(w14, w15, w7, w12);                                                                             \
        SHRINCS_EXTEND(w15, w0, w8, w13);                                                                              \
    } while (0)

/* Declares the sixteen schedule words of a block, with a name prefix. */
#define SHRINCS_LOAD_SCHEDULE(prefix, block)                                                                           \
    uint32_t prefix##_0 = shrincs_block_word((block), 0);                                                              \
    uint32_t prefix##_1 = shrincs_block_word((block), 1);                                                              \
    uint32_t prefix##_2 = shrincs_block_word((block), 2);                                                              \
    uint32_t prefix##_3 = shrincs_block_word((block), 3);                                                              \
    uint32_t prefix##_4 = shrincs_block_word((block), 4);                                                              \
    uint32_t prefix##_5 = shrincs_block_word((block), 5);                                                              \
    uint32_t prefix##_6 = shrincs_block_word((block), 6);                                                              \
    uint32_t prefix##_7 = shrincs_block_word((block), 7);                                                              \
    uint32_t prefix##_8 = shrincs_block_word((block), 8);                                                              \
    uint32_t prefix##_9 = shrincs_block_word((block), 9);                                                              \
    uint32_t prefix##_10 = shrincs_block_word((block), 10);                                                            \
    uint32_t prefix##_11 = shrincs_block_word((block), 11);                                                            \
    uint32_t prefix##_12 = shrincs_block_word((block), 12);                                                            \
    uint32_t prefix##_13 = shrincs_block_word((block), 13);                                                            \
    uint32_t prefix##_14 = shrincs_block_word((block), 14);                                                            \
    uint32_t prefix##_15 = shrincs_block_word((block), 15)

/* Declares the eight working variables of a state, with a name prefix. */
#define SHRINCS_LOAD_WORKING(prefix, state)                                                                            \
    uint32_t prefix##_a = (state)->words[0];                                                                           \
    uint32_t prefix##_b = (state)->words[1];                                                                           \
    uint32_t prefix##_c = (state)->words[2];                                                                           \
    uint32_t prefix##_d = (state)->words[3];                                                                           \
    uint32_t prefix##_e = (state)->words[4];                                                                           \
    uint32_t prefix##_f = (state)->words[5];                                                                           \
    uint32_t prefix##_g = (state)->words[6];                                                                           \
    uint32_t prefix##_h = (state)->words[7]

/* Adds the working variables into the state (section 6.2.2, step 4). */
#define SHRINCS_ADD_WORKING(prefix, state)                                                                             \
    do {                                                                                                               \
        (state)->words[0] += prefix##_a;                                                                               \
        (state)->words[1] += prefix##_b;                                                                               \
        (state)->words[2] += prefix##_c;                                                                               \
        (state)->words[3] += prefix##_d;                                                                               \
        (state)->words[4] += prefix##_e;                                                                               \
        (state)->words[5] += prefix##_f;                                                                               \
        (state)->words[6] += prefix##_g;                                                                               \
        (state)->words[7] += prefix##_h;                                                                               \
    } while (0)

/* The rounds `first` to `first + 15` of one block, named by its prefixes. */
#define SHRINCS_SIXTEEN_ROUNDS(first, schedule, working)                                                               \
    do {                                                                                                               \
        SHRINCS_EIGHT_ROUNDS((first), schedule##_0, schedule##_1, schedule##_2, schedule##_3, schedule##_4,            \
                             schedule##_5, schedule##_6, schedule##_7, working##_a, working##_b, working##_c,          \
                             working##_d, working##_e, working##_f, working##_g, working##_h);                         \
        SHRINCS_EIGHT_ROUNDS((first) + 8u, schedule##_8, schedule##_9, schedule##_10, schedule##_11, schedule##_12,    \
                             schedule##_13, schedule##_14, schedule##_15, working##_a, working##_b, working##_c,       \
                             working##_d, working##_e, working##_f, working##_g, working##_h);                         \
    } while (0)

/* The next sixteen schedule words of one block. */
#define SHRINCS_EXTEND_SCHEDULE(schedule)                                                                              \
    SHRINCS_EXTEND_SIXTEEN(schedule##_0, schedule##_1, schedule##_2, schedule##_3, schedule##_4, schedule##_5,         \
                           schedule##_6, schedule##_7, schedule##_8, schedule##_9, schedule##_10, schedule##_11,       \
                           schedule##_12, schedule##_13, schedule##_14, schedule##_15)

/* Section 6.2.2: compresses one block into `state`. Written out by the macros above, on
 * purpose: one straight line of 64 rounds, no loop and no array. */
static void shrincs_compress_block_portable(shrincs_sha256_state *state, const shrincs_block *block) {
    SHRINCS_LOAD_SCHEDULE(schedule, block);
    SHRINCS_LOAD_WORKING(working, state);
    SHRINCS_SIXTEEN_ROUNDS(0u, schedule, working);
    SHRINCS_EXTEND_SCHEDULE(schedule);
    SHRINCS_SIXTEEN_ROUNDS(16u, schedule, working);
    SHRINCS_EXTEND_SCHEDULE(schedule);
    SHRINCS_SIXTEEN_ROUNDS(32u, schedule, working);
    SHRINCS_EXTEND_SCHEDULE(schedule);
    SHRINCS_SIXTEEN_ROUNDS(48u, schedule, working);
    SHRINCS_ADD_WORKING(working, state);
}

/* The rounds `first` to `first + 15` of both blocks, eight of one, eight of the other. */
#define SHRINCS_SIXTEEN_ROUNDS_OF_BOTH(first)                                                                          \
    do {                                                                                                               \
        SHRINCS_EIGHT_ROUNDS((first), first_word_0, first_word_1, first_word_2, first_word_3, first_word_4,            \
                             first_word_5, first_word_6, first_word_7, first_a, first_b, first_c, first_d, first_e,    \
                             first_f, first_g, first_h);                                                               \
        SHRINCS_EIGHT_ROUNDS((first), second_word_0, second_word_1, second_word_2, second_word_3, second_word_4,       \
                             second_word_5, second_word_6, second_word_7, second_a, second_b, second_c, second_d,      \
                             second_e, second_f, second_g, second_h);                                                  \
        SHRINCS_EIGHT_ROUNDS((first) + 8u, first_word_8, first_word_9, first_word_10, first_word_11, first_word_12,    \
                             first_word_13, first_word_14, first_word_15, first_a, first_b, first_c, first_d, first_e, \
                             first_f, first_g, first_h);                                                               \
        SHRINCS_EIGHT_ROUNDS((first) + 8u, second_word_8, second_word_9, second_word_10, second_word_11,               \
                             second_word_12, second_word_13, second_word_14, second_word_15, second_a, second_b,       \
                             second_c, second_d, second_e, second_f, second_g, second_h);                              \
    } while (0)

/* Two independent blocks into two states, the rounds of the two written side by side. */
static void shrincs_compress_two_blocks_portable(shrincs_sha256_state *first_state, shrincs_sha256_state *second_state,
                                                 const shrincs_block *first_block, const shrincs_block *second_block) {
    SHRINCS_LOAD_SCHEDULE(first_word, first_block);
    SHRINCS_LOAD_SCHEDULE(second_word, second_block);
    SHRINCS_LOAD_WORKING(first, first_state);
    SHRINCS_LOAD_WORKING(second, second_state);
    SHRINCS_SIXTEEN_ROUNDS_OF_BOTH(0u);
    SHRINCS_EXTEND_SCHEDULE(first_word);
    SHRINCS_EXTEND_SCHEDULE(second_word);
    SHRINCS_SIXTEEN_ROUNDS_OF_BOTH(16u);
    SHRINCS_EXTEND_SCHEDULE(first_word);
    SHRINCS_EXTEND_SCHEDULE(second_word);
    SHRINCS_SIXTEEN_ROUNDS_OF_BOTH(32u);
    SHRINCS_EXTEND_SCHEDULE(first_word);
    SHRINCS_EXTEND_SCHEDULE(second_word);
    SHRINCS_SIXTEEN_ROUNDS_OF_BOTH(48u);
    SHRINCS_ADD_WORKING(first, first_state);
    SHRINCS_ADD_WORKING(second, second_state);
}

#endif
