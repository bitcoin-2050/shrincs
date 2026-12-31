/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * F, PRF and H of BIP 363 on the SHA-2 instructions of ARMv8, from vectors to vectors: a hash value stays
 * in a register from one hash to the next.
 *
 * sha256_arm_lanes.h compresses the blocks that it is given. The functions here also give fewer rounds to
 * the SHA unit, which is what every hash waits for: on the processors measured, it takes two cycles for each
 * SHA256H and SHA256H2, 32 of them for a block, while the other vector units have little to do. A block takes
 * 27 of them here:
 *
 * - the rounds 0 to 3 take the first 16 bytes of the address, the same for all the chains of a key and for
 *   all the nodes of a tree: they are done once (shrincs_arm_head);
 * - the rounds 4 to 7 are done on the other vector units, four hashes at a time, each vector holding one word
 *   of the four. The first two of them cost two additions, since most of their input is constant
 *   (shrincs_arm_group);
 * - the last SHA256H2 gives the half of the state that no 16-byte output shows: it is not run.
 *
 * Compiled under the same condition as sha256_arm_lanes.h, and for the same processors only.
 */
#ifndef SHRINCS_ARM_ONE_BLOCK_H
#define SHRINCS_ARM_ONE_BLOCK_H

#include "sha256_arm_lanes.h"

#if SHRINCS_HAS_ARM_LANES

#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>

#include "address.h"
#include "constructions.h"
#include "params.h"
#include "sha256_portable.h"
#include "sha256_stream.h"

/* The helpers become part of the functions that hash, where their values are registers. Without optimisation, the
 * compiler would give each variable of each of them a place of its own on the stack, 160 KiB in all: they stay
 * calls. */
#if defined(__OPTIMIZE__)
#define SHRINCS_ARM_HELPER SHRINCS_TARGET_SHA2
#else
#define SHRINCS_ARM_HELPER SHRINCS_SHA2_ATTRIBUTE inline
#endif

/* Where the end of an address stands in its vector: its last three halves, before the value. */
#define SHRINCS_HALVES_BEFORE_VALUE 5
/* The byte 0x80 that ends a message (FIPS 180-4, section 5.1.1), as the first half of what follows it. */
#define SHRINCS_PADDING_START_HALF ((uint32_t)SHRINCS_PADDING_START_BYTE << 8)

SHRINCS_STATIC_ASSERT(SHRINCS_ADDRESS_SIZE_BYTES == SHRINCS_VECTOR_SIZE_BYTES + 6u, an_address_ends_with_three_halves);

/* The state after the block of pk_seed. */
typedef struct shrincs_arm_start {
    uint32x4_t abcd;
    uint32x4_t efgh;
} shrincs_arm_start;

/* The first 16 bytes of an address, and the state after the four rounds that take them. */
typedef struct shrincs_arm_head {
    uint32x4_t words;
    uint32x4_t abcd;
    uint32x4_t efgh;
} shrincs_arm_head;

/* Four hashes under one head: the word 4 of each, and what the rounds 4 and 5 make of it. One word of the
 * four hashes in each vector. */
typedef struct shrincs_arm_group {
    uint32x4_t word_4;
    uint32x4_t a_after_4;
    uint32x4_t e_after_4;
    /* Added to the word 5: a and e after the round 5. */
    uint32x4_t a_after_5_without_word;
    uint32x4_t e_after_5_without_word;
} shrincs_arm_group;

/* ---- Vectors. */

/* A hash value as four big-endian words. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_load_value(const unsigned char value[SHRINCS_HASH_SIZE_BYTES]) {
    return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(value)));
}

static SHRINCS_ARM_HELPER void shrincs_arm_store_value(unsigned char value[SHRINCS_HASH_SIZE_BYTES], uint32x4_t words) {
    vst1q_u8(value, vrev32q_u8(vreinterpretq_u8_u32(words)));
}

/* The constants of the rounds 4 * group to 4 * group + 3. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_round_constants(size_t group) {
    return vld1q_u32(&SHRINCS_ROUND_CONSTANTS[SHRINCS_WORDS_PER_VECTOR * group]);
}

/* From one word of four hashes in each vector to four words of one hash in each, or the other way round. */
static SHRINCS_ARM_HELPER void shrincs_arm_transpose(uint32x4_t vectors[SHRINCS_ARM_MAX_LANES]) {
    uint64x2_t even_words_01 = vreinterpretq_u64_u32(vtrn1q_u32(vectors[0], vectors[1]));
    uint64x2_t odd_words_01 = vreinterpretq_u64_u32(vtrn2q_u32(vectors[0], vectors[1]));
    uint64x2_t even_words_23 = vreinterpretq_u64_u32(vtrn1q_u32(vectors[2], vectors[3]));
    uint64x2_t odd_words_23 = vreinterpretq_u64_u32(vtrn2q_u32(vectors[2], vectors[3]));
    vectors[0] = vreinterpretq_u32_u64(vtrn1q_u64(even_words_01, even_words_23));
    vectors[1] = vreinterpretq_u32_u64(vtrn1q_u64(odd_words_01, odd_words_23));
    vectors[2] = vreinterpretq_u32_u64(vtrn2q_u64(even_words_01, even_words_23));
    vectors[3] = vreinterpretq_u32_u64(vtrn2q_u64(odd_words_01, odd_words_23));
}

/* The low half of each word of `high`, then the high half of each word of `low`. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_straddling(uint32x4_t high, uint32x4_t low) {
    return vsliq_n_u32(vshrq_n_u32(low, SHRINCS_HALF_WORD_BITS), high, SHRINCS_HALF_WORD_BITS);
}

/* ---- The functions of FIPS 180-4, section 4.1.2, on one word of four hashes. */

static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_choose(uint32x4_t e, uint32x4_t f, uint32x4_t g) {
    return vbslq_u32(e, f, g);
}

static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_majority(uint32x4_t a, uint32x4_t b, uint32x4_t c) {
    return vbslq_u32(veorq_u32(a, b), c, b);
}

static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_big_sigma_0(uint32x4_t a) {
    uint32x4_t rotated_by_2 = vsriq_n_u32(vshlq_n_u32(a, 30), a, 2);
    uint32x4_t rotated_by_13 = vsriq_n_u32(vshlq_n_u32(a, 19), a, 13);
    uint32x4_t rotated_by_22 = vsriq_n_u32(vshlq_n_u32(a, 10), a, 22);
    return veorq_u32(veorq_u32(rotated_by_2, rotated_by_13), rotated_by_22);
}

static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_big_sigma_1(uint32x4_t e) {
    uint32x4_t rotated_by_6 = vsriq_n_u32(vshlq_n_u32(e, 26), e, 6);
    uint32x4_t rotated_by_11 = vsriq_n_u32(vshlq_n_u32(e, 21), e, 11);
    uint32x4_t rotated_by_25 = vsriq_n_u32(vshlq_n_u32(e, 7), e, 25);
    return veorq_u32(veorq_u32(rotated_by_6, rotated_by_11), rotated_by_25);
}

/* What a round adds to d, and then to the two functions of a, b and c: h, the function of e, f and g, and
 * `word_and_constant`, W_t + K_t (section 6.2.2, step 3, T1). */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_first_sum(uint32x4_t e, uint32x4_t f, uint32x4_t g, uint32x4_t h,
                                                           uint32x4_t word_and_constant) {
    uint32x4_t of_e_f_g = vaddq_u32(shrincs_arm_big_sigma_1(e), shrincs_arm_choose(e, f, g));
    return vaddq_u32(vaddq_u32(h, word_and_constant), of_e_f_g);
}

/* The other sum of the round (T2). */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_second_sum(uint32x4_t a, uint32x4_t b, uint32x4_t c) {
    return vaddq_u32(shrincs_arm_big_sigma_0(a), shrincs_arm_majority(a, b, c));
}

/* ---- The rounds on the SHA unit. `place` says which vector of the schedule holds the oldest four words. It is
 * a constant in each call: the words stay where they are, and no register is copied. */

/* Four rounds on the words at `place`. SHA256H2 needs the abcd from before them. */
static SHRINCS_ARM_HELPER void shrincs_arm_rounds_at(shrincs_lane_vectors *lane, size_t place, uint32x4_t constants) {
    uint32x4_t round_input = vaddq_u32(lane->schedule[place], constants);
    uint32x4_t abcd_after = vsha256hq_u32(lane->abcd, lane->efgh, round_input);
    lane->efgh = vsha256h2q_u32(lane->efgh, lane->abcd, round_input);
    lane->abcd = abcd_after;
}

/* Replaces the words at `place` by the next four: SHA256SU0 adds sigma0, SHA256SU1 adds W_t-7 and sigma1. */
static SHRINCS_ARM_HELPER void shrincs_arm_extend_at(shrincs_lane_vectors *lane, size_t place) {
    uint32x4_t second = lane->schedule[(place + 1u) % SHRINCS_VECTORS_PER_BLOCK];
    uint32x4_t third = lane->schedule[(place + 2u) % SHRINCS_VECTORS_PER_BLOCK];
    uint32x4_t fourth = lane->schedule[(place + 3u) % SHRINCS_VECTORS_PER_BLOCK];
    lane->schedule[place] = vsha256su1q_u32(vsha256su0q_u32(lane->schedule[place], second), third, fourth);
}

/* Four rounds of one lane, then its next four words. */
static SHRINCS_ARM_HELPER void shrincs_arm_extending_rounds_at(shrincs_lane_vectors *lane, size_t place,
                                                               uint32x4_t constants) {
    shrincs_arm_rounds_at(lane, place, constants);
    shrincs_arm_extend_at(lane, place);
}

/* The rounds of `group` on every lane, then the next four words of each. `lane_count` is a constant in each call:
 * the lanes are written one by one, since not every compiler unrolls a loop over them. */
static SHRINCS_ARM_HELPER void shrincs_arm_extending_group(shrincs_lane_vectors *lanes, size_t lane_count,
                                                           size_t group) {
    uint32x4_t constants = shrincs_arm_round_constants(group);
    size_t place = group % SHRINCS_VECTORS_PER_BLOCK;
    shrincs_arm_extending_rounds_at(&lanes[0], place, constants);
    if (lane_count > 1u) {
        shrincs_arm_extending_rounds_at(&lanes[1], place, constants);
    }
    if (lane_count > 2u) {
        shrincs_arm_extending_rounds_at(&lanes[2], place, constants);
    }
    if (lane_count > 3u) {
        shrincs_arm_extending_rounds_at(&lanes[3], place, constants);
    }
}

/* The same for the last groups, after which no word is needed (FIPS 180-4, section 6.2.2, step 1). */
static SHRINCS_ARM_HELPER void shrincs_arm_last_group(shrincs_lane_vectors *lanes, size_t lane_count, size_t group) {
    uint32x4_t constants = shrincs_arm_round_constants(group);
    size_t place = group % SHRINCS_VECTORS_PER_BLOCK;
    shrincs_arm_rounds_at(&lanes[0], place, constants);
    if (lane_count > 1u) {
        shrincs_arm_rounds_at(&lanes[1], place, constants);
    }
    if (lane_count > 2u) {
        shrincs_arm_rounds_at(&lanes[2], place, constants);
    }
    if (lane_count > 3u) {
        shrincs_arm_rounds_at(&lanes[3], place, constants);
    }
}

/* The rounds 12 to 59 of every lane. */
static SHRINCS_ARM_HELPER void shrincs_arm_rounds_12_to_59(shrincs_lane_vectors *lanes, size_t lane_count) {
    shrincs_arm_extending_group(lanes, lane_count, 3u);
    shrincs_arm_extending_group(lanes, lane_count, 4u);
    shrincs_arm_extending_group(lanes, lane_count, 5u);
    shrincs_arm_extending_group(lanes, lane_count, 6u);
    shrincs_arm_extending_group(lanes, lane_count, 7u);
    shrincs_arm_extending_group(lanes, lane_count, 8u);
    shrincs_arm_extending_group(lanes, lane_count, 9u);
    shrincs_arm_extending_group(lanes, lane_count, 10u);
    shrincs_arm_extending_group(lanes, lane_count, 11u);
    shrincs_arm_last_group(lanes, lane_count, 12u);
    shrincs_arm_last_group(lanes, lane_count, 13u);
    shrincs_arm_last_group(lanes, lane_count, 14u);
}

/* The rounds 60 to 63 of a lane, then the first half of its state added to that of the start: the 16 bytes of
 * output. SHA256H2 would give the other half. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_output(const shrincs_lane_vectors *lane,
                                                        const shrincs_arm_start *start) {
    uint32x4_t round_input = vaddq_u32(lane->schedule[3], shrincs_arm_round_constants(SHRINCS_ROUND_GROUPS - 1u));
    return vaddq_u32(vsha256hq_u32(lane->abcd, lane->efgh, round_input), start->abcd);
}

/* The rounds 12 to 63 of every lane, and their outputs. */
static SHRINCS_ARM_HELPER void shrincs_arm_finish_from_round_12(const shrincs_arm_start *start,
                                                                shrincs_lane_vectors *lanes, size_t lane_count,
                                                                uint32x4_t *outputs) {
    shrincs_arm_rounds_12_to_59(lanes, lane_count);
    outputs[0] = shrincs_arm_output(&lanes[0], start);
    if (lane_count > 1u) {
        outputs[1] = shrincs_arm_output(&lanes[1], start);
    }
    if (lane_count > 2u) {
        outputs[2] = shrincs_arm_output(&lanes[2], start);
    }
    if (lane_count > 3u) {
        outputs[3] = shrincs_arm_output(&lanes[3], start);
    }
}

/* ---- The words of a message. */

/* The first 16 bytes of an address. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_first_words(const shrincs_address *address) {
    return shrincs_arm_load_value(address->bytes);
}

/* Four words as eight halves in the order of the message. */
static SHRINCS_ARM_HELPER uint16x8_t shrincs_arm_halves_of(uint32x4_t words) {
    return vrev32q_u16(vreinterpretq_u16_u32(words));
}

/* Four words of a message, whose first three halves end `before` and whose others begin `after`. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_joined(uint16x8_t before, uint16x8_t after) {
    return vreinterpretq_u32_u16(vrev32q_u16(vextq_u16(before, after, SHRINCS_HALVES_BEFORE_VALUE)));
}

/* The last three halves of an address, before the value: `word_4`, then the high half of `index_word`. */
static SHRINCS_ARM_HELPER uint16x8_t shrincs_arm_end_of(uint32_t word_4, uint32_t index_word) {
    uint64_t first_half = word_4 >> SHRINCS_HALF_WORD_BITS;
    uint64_t second_half = word_4 & UINT32_C(0xffff);
    uint64_t third_half = index_word >> SHRINCS_HALF_WORD_BITS;
    uint64_t last_four_halves = (first_half << 16) | (second_half << 32) | (third_half << 48);
    return vcombine_u16(vdup_n_u16(0), vcreate_u16(last_four_halves));
}

/* The byte 0x80, then zeros, as what follows the last value of a message. */
static SHRINCS_ARM_HELPER uint16x8_t shrincs_arm_padding_start(void) {
    return vsetq_lane_u16((uint16_t)SHRINCS_PADDING_START_HALF, vdupq_n_u16(0), 0);
}

/* The last four words of a message of `tail_bytes` after the block of pk_seed: zeros and its length, which fits the
 * last word. */
static SHRINCS_ARM_HELPER uint32x4_t shrincs_arm_last_words(size_t tail_bytes) {
    return vsetq_lane_u32(shrincs_length_in_bits(tail_bytes), vdupq_n_u32(0), 3);
}

/* ---- The rounds 0 to 7. */

static SHRINCS_ARM_HELPER shrincs_arm_start shrincs_arm_start_from(const shrincs_sha256_state *state) {
    shrincs_arm_start start = {vld1q_u32(&state->words[0]), vld1q_u32(&state->words[SHRINCS_WORDS_PER_VECTOR])};
    return start;
}

/* The rounds 0 to 3 of every hash whose address starts as `address`. */
static SHRINCS_ARM_HELPER shrincs_arm_head shrincs_arm_head_of(const shrincs_arm_start *start,
                                                               const shrincs_address *address) {
    shrincs_arm_head head;
    head.words = shrincs_arm_first_words(address);
    uint32x4_t round_input = vaddq_u32(head.words, shrincs_arm_round_constants(0));
    head.abcd = vsha256hq_u32(start->abcd, start->efgh, round_input);
    head.efgh = vsha256h2q_u32(start->efgh, start->abcd, round_input);
    return head;
}

/* The rounds 4 and 5 of four hashes under `head`, as far as they go without the word 5. */
static SHRINCS_ARM_HELPER shrincs_arm_group shrincs_arm_group_of(const shrincs_arm_head *head, uint32x4_t word_4) {
    uint32x4_t a = vdupq_laneq_u32(head->abcd, 0);
    uint32x4_t b = vdupq_laneq_u32(head->abcd, 1);
    uint32x4_t c = vdupq_laneq_u32(head->abcd, 2);
    uint32x4_t d = vdupq_laneq_u32(head->abcd, 3);
    uint32x4_t e = vdupq_laneq_u32(head->efgh, 0);
    uint32x4_t f = vdupq_laneq_u32(head->efgh, 1);
    uint32x4_t g = vdupq_laneq_u32(head->efgh, 2);
    uint32x4_t h = vdupq_laneq_u32(head->efgh, 3);
    shrincs_arm_group group;
    group.word_4 = word_4;
    uint32x4_t round_4 = shrincs_arm_first_sum(e, f, g, h, vaddq_u32(word_4, vdupq_n_u32(SHRINCS_ROUND_CONSTANTS[4])));
    group.a_after_4 = vaddq_u32(round_4, shrincs_arm_second_sum(a, b, c));
    group.e_after_4 = vaddq_u32(d, round_4);
    uint32x4_t round_5 = shrincs_arm_first_sum(group.e_after_4, e, f, g, vdupq_n_u32(SHRINCS_ROUND_CONSTANTS[5]));
    group.a_after_5_without_word = vaddq_u32(round_5, shrincs_arm_second_sum(group.a_after_4, a, b));
    group.e_after_5_without_word = vaddq_u32(c, round_5);
    return group;
}

/* The rounds 4 to 7 of four hashes, on vectors that hold one word of the four: the state of each lane after
 * them. */
static SHRINCS_ARM_HELPER void shrincs_arm_rounds_4_to_7(const shrincs_arm_head *head, const shrincs_arm_group *group,
                                                         uint32x4_t word_5, uint32x4_t word_6, uint32x4_t word_7,
                                                         shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES]) {
    uint32x4_t a = vdupq_laneq_u32(head->abcd, 0);
    uint32x4_t b = vdupq_laneq_u32(head->abcd, 1);
    uint32x4_t e = vdupq_laneq_u32(head->efgh, 0);
    uint32x4_t f = vdupq_laneq_u32(head->efgh, 1);
    uint32x4_t a_after_4 = group->a_after_4;
    uint32x4_t e_after_4 = group->e_after_4;
    uint32x4_t a_after_5 = vaddq_u32(group->a_after_5_without_word, word_5);
    uint32x4_t e_after_5 = vaddq_u32(group->e_after_5_without_word, word_5);
    /* What is constant is added first: the compiler takes it out of the loops. */
    uint32x4_t f_and_constant = vaddq_u32(f, vdupq_n_u32(SHRINCS_ROUND_CONSTANTS[6]));
    uint32x4_t round_6 = shrincs_arm_first_sum(e_after_5, e_after_4, e, f_and_constant, word_6);
    uint32x4_t a_after_6 = vaddq_u32(round_6, shrincs_arm_second_sum(a_after_5, a_after_4, a));
    uint32x4_t e_after_6 = vaddq_u32(b, round_6);
    uint32x4_t e_and_constant = vaddq_u32(e, vdupq_n_u32(SHRINCS_ROUND_CONSTANTS[7]));
    uint32x4_t round_7 = shrincs_arm_first_sum(e_after_6, e_after_5, e_after_4, e_and_constant, word_7);
    uint32x4_t a_after_7 = vaddq_u32(round_7, shrincs_arm_second_sum(a_after_6, a_after_5, a_after_4));
    uint32x4_t e_after_7 = vaddq_u32(a, round_7);
    uint32x4_t abcd[SHRINCS_ARM_MAX_LANES] = {a_after_7, a_after_6, a_after_5, a_after_4};
    uint32x4_t efgh[SHRINCS_ARM_MAX_LANES] = {e_after_7, e_after_6, e_after_5, e_after_4};
    shrincs_arm_transpose(abcd);
    shrincs_arm_transpose(efgh);
    lanes[0].abcd = abcd[0];
    lanes[0].efgh = efgh[0];
    lanes[1].abcd = abcd[1];
    lanes[1].efgh = efgh[1];
    lanes[2].abcd = abcd[2];
    lanes[2].efgh = efgh[2];
    lanes[3].abcd = abcd[3];
    lanes[3].efgh = efgh[3];
}

/* ---- One-block hashes, four at a time. */

/* The sixteen words of a lane, then those that the rounds 0 to 7 make place for: the words 16 to 23. */
static SHRINCS_ARM_HELPER void shrincs_arm_give_words_after_round_7(shrincs_lane_vectors *lane, uint32x4_t words_0_to_3,
                                                                    uint32x4_t words_4_to_7, uint32x4_t words_8_to_11,
                                                                    uint32x4_t words_12_to_15) {
    lane->schedule[0] = words_0_to_3;
    lane->schedule[1] = words_4_to_7;
    lane->schedule[2] = words_8_to_11;
    lane->schedule[3] = words_12_to_15;
    shrincs_arm_extend_at(lane, 0);
    shrincs_arm_extend_at(lane, 1u);
}

/* The rounds 8 to 63 of four lanes, and their outputs. */
static SHRINCS_ARM_HELPER void shrincs_arm_finish_four_from_round_8(const shrincs_arm_start *start,
                                                                    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES],
                                                                    uint32x4_t outputs[SHRINCS_ARM_MAX_LANES]) {
    shrincs_arm_extending_group(lanes, SHRINCS_ARM_MAX_LANES, 2u);
    shrincs_arm_finish_from_round_12(start, lanes, SHRINCS_ARM_MAX_LANES, outputs);
}

/* F or PRF on four values, each replaced by its hash. `index_word` holds, for each, the last half of its address
 * in the high half of a word. */
static SHRINCS_ARM_HELPER void shrincs_arm_hash_four_values(const shrincs_arm_start *start,
                                                            const shrincs_arm_head *head,
                                                            const shrincs_arm_group *group, uint32x4_t index_word,
                                                            uint32x4_t values[SHRINCS_ARM_MAX_LANES]) {
    uint32x4_t value_words[SHRINCS_ARM_MAX_LANES] = {values[0], values[1], values[2], values[3]};
    shrincs_arm_transpose(value_words);
    uint32x4_t zero = vdupq_n_u32(0);
    uint32x4_t word_5 = vsriq_n_u32(index_word, value_words[0], SHRINCS_HALF_WORD_BITS);
    uint32x4_t word_6 = shrincs_arm_straddling(value_words[0], value_words[1]);
    uint32x4_t word_7 = shrincs_arm_straddling(value_words[1], value_words[2]);
    uint32x4_t word_8 = shrincs_arm_straddling(value_words[2], value_words[3]);
    uint32x4_t word_9 = vsliq_n_u32(vdupq_n_u32(SHRINCS_PADDING_START_HALF), value_words[3], SHRINCS_HALF_WORD_BITS);
    uint32x4_t words_4_to_7[SHRINCS_ARM_MAX_LANES] = {group->word_4, word_5, word_6, word_7};
    uint32x4_t words_8_to_11[SHRINCS_ARM_MAX_LANES] = {word_8, word_9, zero, zero};
    shrincs_arm_transpose(words_4_to_7);
    shrincs_arm_transpose(words_8_to_11);
    uint32x4_t words_12_to_15 = shrincs_arm_last_words(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES);
    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
    shrincs_arm_rounds_4_to_7(head, group, word_5, word_6, word_7, lanes);
    shrincs_arm_give_words_after_round_7(&lanes[0], head->words, words_4_to_7[0], words_8_to_11[0], words_12_to_15);
    shrincs_arm_give_words_after_round_7(&lanes[1], head->words, words_4_to_7[1], words_8_to_11[1], words_12_to_15);
    shrincs_arm_give_words_after_round_7(&lanes[2], head->words, words_4_to_7[2], words_8_to_11[2], words_12_to_15);
    shrincs_arm_give_words_after_round_7(&lanes[3], head->words, words_4_to_7[3], words_8_to_11[3], words_12_to_15);
    shrincs_arm_finish_four_from_round_8(start, lanes, values);
}

/* H on four pairs of children. */
static SHRINCS_ARM_HELPER void shrincs_arm_hash_four_pairs(const shrincs_arm_start *start, const shrincs_arm_head *head,
                                                           const shrincs_arm_group *group, uint32x4_t index_word,
                                                           const uint32x4_t lefts[SHRINCS_ARM_MAX_LANES],
                                                           const uint32x4_t rights[SHRINCS_ARM_MAX_LANES],
                                                           uint32x4_t parents[SHRINCS_ARM_MAX_LANES]) {
    uint32x4_t left[SHRINCS_ARM_MAX_LANES] = {lefts[0], lefts[1], lefts[2], lefts[3]};
    uint32x4_t right[SHRINCS_ARM_MAX_LANES] = {rights[0], rights[1], rights[2], rights[3]};
    shrincs_arm_transpose(left);
    shrincs_arm_transpose(right);
    uint32x4_t word_5 = vsriq_n_u32(index_word, left[0], SHRINCS_HALF_WORD_BITS);
    uint32x4_t word_6 = shrincs_arm_straddling(left[0], left[1]);
    uint32x4_t word_7 = shrincs_arm_straddling(left[1], left[2]);
    uint32x4_t length = vdupq_n_u32(shrincs_length_in_bits(SHRINCS_ADDRESS_SIZE_BYTES + 2u * SHRINCS_HASH_SIZE_BYTES));
    uint32x4_t words_4_to_7[SHRINCS_ARM_MAX_LANES] = {group->word_4, word_5, word_6, word_7};
    uint32x4_t words_8_to_11[SHRINCS_ARM_MAX_LANES] = {
        shrincs_arm_straddling(left[2], left[3]), shrincs_arm_straddling(left[3], right[0]),
        shrincs_arm_straddling(right[0], right[1]), shrincs_arm_straddling(right[1], right[2])};
    uint32x4_t words_12_to_15[SHRINCS_ARM_MAX_LANES] = {
        shrincs_arm_straddling(right[2], right[3]),
        vsliq_n_u32(vdupq_n_u32(SHRINCS_PADDING_START_HALF), right[3], SHRINCS_HALF_WORD_BITS), vdupq_n_u32(0), length};
    shrincs_arm_transpose(words_4_to_7);
    shrincs_arm_transpose(words_8_to_11);
    shrincs_arm_transpose(words_12_to_15);
    shrincs_lane_vectors lanes[SHRINCS_ARM_MAX_LANES];
    shrincs_arm_rounds_4_to_7(head, group, word_5, word_6, word_7, lanes);
    shrincs_arm_give_words_after_round_7(&lanes[0], head->words, words_4_to_7[0], words_8_to_11[0], words_12_to_15[0]);
    shrincs_arm_give_words_after_round_7(&lanes[1], head->words, words_4_to_7[1], words_8_to_11[1], words_12_to_15[1]);
    shrincs_arm_give_words_after_round_7(&lanes[2], head->words, words_4_to_7[2], words_8_to_11[2], words_12_to_15[2]);
    shrincs_arm_give_words_after_round_7(&lanes[3], head->words, words_4_to_7[3], words_8_to_11[3], words_12_to_15[3]);
    shrincs_arm_finish_four_from_round_8(start, lanes, parents);
}

/* ---- Fewer than four at a time: all the rounds after the head on the SHA unit. */

/* A lane after the head, with the twelve words that follow it. */
static SHRINCS_ARM_HELPER void shrincs_arm_lane_after_head(shrincs_lane_vectors *lane, const shrincs_arm_head *head,
                                                           uint32x4_t words_4_to_7, uint32x4_t words_8_to_11,
                                                           uint32x4_t words_12_to_15) {
    lane->abcd = head->abcd;
    lane->efgh = head->efgh;
    lane->schedule[0] = head->words;
    lane->schedule[1] = words_4_to_7;
    lane->schedule[2] = words_8_to_11;
    lane->schedule[3] = words_12_to_15;
    shrincs_arm_extend_at(lane, 0);
}

/* The lane of F on one value, whose address ends with `end`. */
static SHRINCS_ARM_HELPER void shrincs_arm_value_lane(shrincs_lane_vectors *lane, const shrincs_arm_head *head,
                                                      uint16x8_t end, uint32x4_t value) {
    uint16x8_t halves = shrincs_arm_halves_of(value);
    shrincs_arm_lane_after_head(lane, head, shrincs_arm_joined(end, halves),
                                shrincs_arm_joined(halves, shrincs_arm_padding_start()),
                                shrincs_arm_last_words(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES));
}

/* The lane of H on one pair of children. */
static SHRINCS_ARM_HELPER void shrincs_arm_pair_lane(shrincs_lane_vectors *lane, const shrincs_arm_head *head,
                                                     uint16x8_t end, uint32x4_t left, uint32x4_t right) {
    uint16x8_t left_halves = shrincs_arm_halves_of(left);
    uint16x8_t right_halves = shrincs_arm_halves_of(right);
    uint32x4_t length = shrincs_arm_last_words(SHRINCS_ADDRESS_SIZE_BYTES + 2u * SHRINCS_HASH_SIZE_BYTES);
    shrincs_arm_lane_after_head(lane, head, shrincs_arm_joined(end, left_halves),
                                shrincs_arm_joined(left_halves, right_halves),
                                vaddq_u32(shrincs_arm_joined(right_halves, shrincs_arm_padding_start()), length));
}

/* The rounds 4 to 63 of one, two or three lanes, and their outputs. */
static SHRINCS_ARM_HELPER void shrincs_arm_finish_from_round_4(const shrincs_arm_start *start,
                                                               shrincs_lane_vectors *lanes, size_t lane_count,
                                                               uint32x4_t *outputs) {
    shrincs_arm_extending_group(lanes, lane_count, 1u);
    shrincs_arm_extending_group(lanes, lane_count, 2u);
    shrincs_arm_finish_from_round_12(start, lanes, lane_count, outputs);
}

#endif

#endif
